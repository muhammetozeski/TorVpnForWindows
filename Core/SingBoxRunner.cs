using System.Diagnostics;
using System.Text;
using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Owns the sing-box process, which creates the TUN adapter, takes over the default route and
/// forwards everything to Tor.
/// </summary>
public sealed class SingBoxRunner : IAsyncDisposable
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 1, Max = 120, Order = 1)]
    public static TimeSpan AdapterGoneTimeout = TimeSpan.FromSeconds(15);

    [ShowInUI(Min = 3, Max = 180, Order = 2)]
    public static TimeSpan AdapterUpTimeout = TimeSpan.FromSeconds(30);

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 50, Max = 5000, Order = 3)]
    public static TimeSpan AdapterPollInterval = TimeSpan.FromMilliseconds(250);

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 0, Max = 5000, Order = 4)]
    public static TimeSpan AdapterAddressSettleDelay = TimeSpan.FromMilliseconds(500);

    [ShowInUI(Min = 1, Max = 16, Order = 5)]
    public static int MaxRecoveryAttempts = 6;
    private readonly JobObject _job;
    private Process? _process;
    private volatile bool _stopRequested;
    private TaskCompletionSource? _started;
    private volatile bool _suppressExitNotifications;

    /// <summary>Notifies VpnService when sing-box switches from a faulty PATH binary to the bundled executable.</summary>
    public Action<Binaries>? BinariesUpdated { get; set; }

    /// <summary>Set when sing-box reports that it could not put an IPv6 address on the adapter.</summary>
    private volatile bool _ipv6ConfigurationFailed;

    /// <summary>Set when sing-box reports an IPv4 address collision or assignment failure on the TUN adapter.</summary>
    private volatile bool _ipv4ConfigurationFailed;

    /// <summary>Set when Wintun fails to create or open the named TUN adapter.</summary>
    private volatile bool _adapterCreationFailed;

    /// <summary>The actual Wintun adapter name brought up for this session.</summary>
    public string? ActiveInterfaceName { get; private set; }

    /// <summary>The actual IPv4 CIDR assigned to the TUN adapter for this session.</summary>
    public string? ActiveTunIpv4 { get; private set; }

    private readonly Lock _interfaceNamesGate = new();
    private readonly HashSet<string> _sessionInterfaceNames = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Every tunnel adapter name attempted or active during this session, for route/watcher exclusion.</summary>
    public IReadOnlySet<string> SessionInterfaceNames
    {
        get
        {
            lock (_interfaceNamesGate)
            {
                return new HashSet<string>(_sessionInterfaceNames, StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    private void RecordInterfaceName(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        lock (_interfaceNamesGate)
        {
            _sessionInterfaceNames.Add(name);
        }
    }

    /// <summary>
    /// How many times sing-box has said it has nowhere to send a connection since this was last
    /// read. It says so once per attempt, so a machine that has lost its address produces hundreds
    /// of these a minute while the adapter still looks connected and Tor still reports a circuit.
    /// </summary>
    private int _routeFailures;

    /// <summary>Reads the count and clears it, so each caller sees only what happened on its watch.</summary>
    public int TakeRouteFailures() => Interlocked.Exchange(ref _routeFailures, 0);

    public SingBoxRunner(JobObject job) => _job = job;

    public bool IsRunning => _process is { HasExited: false };

    /// <summary>Raised when sing-box exits without being asked to.</summary>
    public event Action<int>? Exited;

    public async Task StartAsync(
        SettingsValues settings,
        Binaries binaries,
        SessionEndpoints endpoints,
        IReadOnlyList<string> upstreamDnsServers,
        string? defaultInterface,
        CancellationToken cancellationToken)
    {
        var activeBinaries = binaries;
        var singBoxExe = activeBinaries.SingBox.Path;

        if (!File.Exists(singBoxExe))
        {
            throw new FileNotFoundException($"sing-box.exe is missing at {singBoxExe}.", singBoxExe);
        }

        var activeInterfaceName = settings.TunInterfaceName;
        RecordInterfaceName(activeInterfaceName);
        var rejectedInterfaces = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rejectedIpv4Cidrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rejectedIpv6Cidrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var forceIpv4Only = false;

        // A leftover adapter from a previous session makes the address configuration fail, so give
        // Wintun a chance to finish removing it before asking for a new one with the same name.
        if (!await NetworkProbe.WaitForAdapterGoneAsync(
                activeInterfaceName, AdapterGoneTimeout, cancellationToken).ConfigureAwait(false))
        {
            var fallbackInterface = NetworkProbe.SelectFallbackInterfaceName(activeInterfaceName, rejectedInterfaces);
            Log(
                $"An adapter named {activeInterfaceName} is still present after {AdapterGoneTimeout.TotalSeconds:0.#} s; " +
                $"switching this session to clean adapter name '{fallbackInterface}'",
                isRun: IsLogEnabled);
            rejectedInterfaces.Add(activeInterfaceName);
            activeInterfaceName = fallbackInterface;
            RecordInterfaceName(activeInterfaceName);
        }

        var maxRecoveryAttempts = Math.Clamp(MaxRecoveryAttempts, 1, 16);
        for (var attempt = 1; attempt <= maxRecoveryAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Exclude ONLY activeInterfaceName from occupied-subnet scanning so any wedged prior
            // adapter (e.g. TorVPN when rotating to TorVPN2) keeps its bound subnet marked occupied.
            var selectedIpv4 = NetworkProbe.SelectConflictFreeTunIpv4Cidr(
                SingBoxConfigBuilder.TunIpv4,
                activeInterfaceName,
                rejectedIpv4Cidrs,
                occupiedOverride: NetworkProbe.GetOccupiedIpv4Subnets(
                    activeInterfaceName,
                    includeOnionMapRange: true,
                    activeOnionMapRange: endpoints.EffectiveOnionMapRange,
                    additionalExcludedNames: null),
                activeOnionMapRange: endpoints.EffectiveOnionMapRange);
            var selectedIpv6 = NetworkProbe.SelectConflictFreeTunIpv6Cidr(
                SingBoxConfigBuilder.TunIpv6,
                activeInterfaceName,
                rejectedIpv6Cidrs,
                occupiedOverride: NetworkProbe.GetOccupiedIpv6Subnets(activeInterfaceName, additionalExcludedNames: null));

            _ipv4ConfigurationFailed = false;
            _ipv6ConfigurationFailed = false;
            _adapterCreationFailed = false;
            _suppressExitNotifications = true;
            ActiveInterfaceName = activeInterfaceName;

            try
            {
                await StartOnceAsync(
                    settings,
                    activeBinaries,
                    endpoints,
                    upstreamDnsServers,
                    defaultInterface,
                    forceIpv4Only,
                    activeInterfaceName,
                    selectedIpv4,
                    selectedIpv6,
                    cancellationToken).ConfigureAwait(false);

                ActiveInterfaceName = activeInterfaceName;
                ActiveTunIpv4 = selectedIpv4;
                return;
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested && attempt < maxRecoveryAttempts &&
                                       (_ipv4ConfigurationFailed || _ipv6ConfigurationFailed || _adapterCreationFailed ||
                                        activeBinaries.SingBox.Source == BinarySource.SystemPath))
            {
                var previousInterfaceName = activeInterfaceName;
                await StopAsync().ConfigureAwait(false);

                var canFallbackFromPath = activeBinaries.SingBox.Source == BinarySource.SystemPath &&
                                          File.Exists(AppPaths.BundledSingBoxExe);

                if (canFallbackFromPath &&
                    ((!_ipv4ConfigurationFailed && !_ipv6ConfigurationFailed && !_adapterCreationFailed) || attempt >= 2))
                {
                    Binaries.MarkFaulty(activeBinaries.SingBox);
                    activeBinaries = activeBinaries.WithBundledSingBoxFallback(AppPaths.BundledSingBoxExe);
                    BinariesUpdated?.Invoke(activeBinaries);
                    if (_adapterCreationFailed)
                    {
                        rejectedInterfaces.Add(activeInterfaceName);
                        activeInterfaceName = NetworkProbe.SelectFallbackInterfaceName(settings.TunInterfaceName, rejectedInterfaces);
                        RecordInterfaceName(activeInterfaceName);
                    }

                    if (_ipv4ConfigurationFailed)
                    {
                        rejectedIpv4Cidrs.Add(selectedIpv4);
                    }

                    if (_ipv6ConfigurationFailed && !forceIpv4Only)
                    {
                        rejectedIpv6Cidrs.Add(selectedIpv6);
                        forceIpv4Only = true;
                    }

                    Log($"PATH sing-box failed ({ex.Message}); retrying in-place with bundled sing-box.exe", isRun: IsLogEnabled);
                }
                else if (_ipv4ConfigurationFailed)
                {
                    rejectedIpv4Cidrs.Add(selectedIpv4);
                    Log($"TUN IPv4 assignment failed for '{selectedIpv4}' ({ex.GetType().Name}); retrying immediately with a new conflict-free subnet", isRun: IsLogEnabled);
                }
                else if (_ipv6ConfigurationFailed)
                {
                    if (!forceIpv4Only)
                    {
                        rejectedIpv6Cidrs.Add(selectedIpv6);
                        forceIpv4Only = true;
                        Log($"The adapter refused IPv6 address '{selectedIpv6}' ({ex.GetType().Name}); retrying in IPv4-only mode", isRun: IsLogEnabled);
                    }
                }
                else if (_adapterCreationFailed)
                {
                    rejectedInterfaces.Add(activeInterfaceName);
                    var nextInterface = NetworkProbe.SelectFallbackInterfaceName(settings.TunInterfaceName, rejectedInterfaces);
                    Log($"Wintun could not open '{activeInterfaceName}'; retrying immediately with adapter name '{nextInterface}'", isRun: IsLogEnabled);
                    activeInterfaceName = nextInterface;
                    RecordInterfaceName(activeInterfaceName);
                }

                // Wait for the previous adapter instance to finish tearing down when reusing the same name.
                if (string.Equals(previousInterfaceName, activeInterfaceName, StringComparison.OrdinalIgnoreCase))
                {
                    var retryWait = TimeSpan.FromMilliseconds(Math.Clamp(AdapterGoneTimeout.TotalMilliseconds, 1000, 5000));
                    await NetworkProbe.WaitForAdapterGoneAsync(
                        previousInterfaceName, retryWait, cancellationToken).ConfigureAwait(false);
                }
            }
            catch
            {
                await StopAsync().ConfigureAwait(false);
                throw;
            }
            finally
            {
                _suppressExitNotifications = false;
            }
        }
    }

    private async Task StartOnceAsync(
        SettingsValues settings,
        Binaries binaries,
        SessionEndpoints endpoints,
        IReadOnlyList<string> upstreamDnsServers,
        string? defaultInterface,
        bool forceIpv4Only,
        string activeInterfaceName,
        string selectedIpv4,
        string selectedIpv6,
        CancellationToken cancellationToken)
    {
        var singBoxExe = binaries.SingBox.Path;

        var config = SingBoxConfigBuilder.Build(
            settings,
            endpoints,
            new NetworkPolicy(settings, binaries),
            upstreamDnsServers,
            forceIpv4Only,
            defaultInterface,
            tunIpv4Override: selectedIpv4,
            tunIpv6Override: selectedIpv6,
            interfaceNameOverride: activeInterfaceName,
            excludedTunnelNames: SessionInterfaceNames);

        AtomicFile.WriteAllText(AppPaths.SingBoxConfigFile, config);

        Log($"Tunnel configuration written to {AppPaths.SingBoxConfigFile} (adapter={activeInterfaceName}, ipv4={selectedIpv4})", isRun: IsLogEnabled);

        var startInfo = new ProcessStartInfo
        {
            FileName = singBoxExe,

            // The working directory matters: sing-box loads wintun.dll from next to its own
            // executable, and the bundled copy sits there.
            WorkingDirectory = Path.GetDirectoryName(singBoxExe)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        startInfo.ArgumentList.Add("run");
        startInfo.ArgumentList.Add("-c");
        startInfo.ArgumentList.Add(AppPaths.SingBoxConfigFile);

        _stopRequested = false;
        _started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        _process = ChildProcess.Start(_job, startInfo, OnOutput, OnExited);

        Log($"sing-box.exe started, PID {_process.Id}", isRun: IsLogEnabled);

        await WaitUntilServingAsync(activeInterfaceName, selectedIpv4, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Waits until the tunnel adapter is actually up, or until sing-box gives up.
    ///
    /// The adapter is the thing being waited for, so the adapter is what is checked. This used to
    /// watch for the line "sing-box started" on standard output, which broke silently the moment the
    /// log level was lowered to warn: that line is written at info, so it never arrived, and every
    /// single connection failed on a thirty second timeout with nothing in the log to explain it.
    /// A readiness check that depends on the verbosity setting is not a readiness check.
    ///
    /// The log line is still honoured when it happens to appear, because it arrives a moment before
    /// the adapter finishes coming up.
    /// </summary>
    private async Task WaitUntilServingAsync(string adapterName, string expectedIpv4Cidr, CancellationToken cancellationToken)
    {
        var started = _started ?? throw new InvalidOperationException("The process was not started.");
        var timeout = AdapterUpTimeout;
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (_process is { } checkEarly && HasProcessExited(checkEarly, out var earlyCode))
            {
                // Flush pending asynchronous stdout/stderr lines so failure flags set in OnOutput
                // are guaranteed visible before the recovery filter inspects them.
                try { checkEarly.WaitForExit(); } catch { }
                throw new InvalidOperationException(
                    $"sing-box.exe exited with code {earlyCode} while creating the tunnel. " +
                    "The log pane holds the reason it reported.");
            }

            if (started.Task.IsCompletedSuccessfully || NetworkProbe.AdapterHasIpv4Address(adapterName, expectedIpv4Cidr))
            {
                // The adapter can report up a fraction before its routes settle, or exit moments
                // after creating the adapter if route installation fails. Re-verify after the delay.
                if (AdapterAddressSettleDelay > TimeSpan.Zero)
                {
                    await Task.Delay(AdapterAddressSettleDelay, cancellationToken).ConfigureAwait(false);
                }

                if (_process is { } checkDuring && HasProcessExited(checkDuring, out var setupCode))
                {
                    try { checkDuring.WaitForExit(); } catch { }
                    throw new InvalidOperationException(
                        $"sing-box.exe exited with code {setupCode} during tunnel address setup.");
                }

                if (!NetworkProbe.AdapterHasIpv4Address(adapterName, expectedIpv4Cidr))
                {
                    await Task.Delay(AdapterPollInterval, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                // Verify process liveness and drain async stdout/stderr while exit notifications are still
                // suppressed so late IPv6/route errors participate in StartAsync's in-place recovery loop.
                var preEnableCode = -1;
                if (_process is not { } preCheckProc || HasProcessExited(preCheckProc, out preEnableCode))
                {
                    try { _process?.WaitForExit(); } catch { }
                    throw new InvalidOperationException(
                        $"sing-box.exe exited (code {preEnableCode}) right as tunnel setup completed.");
                }

                // Enable live exit notifications BEFORE the final liveness check so no crash can
                // ever fall silently into the gap between readiness verification and VpnState.Connected.
                _suppressExitNotifications = false;
                var lateCode = -1;
                if (_process is not { } finalProc || HasProcessExited(finalProc, out lateCode))
                {
                    try { _process?.WaitForExit(); } catch { }
                    throw new InvalidOperationException(
                        $"sing-box.exe exited (code {lateCode}) right as tunnel setup completed.");
                }

                Log($"The tunnel adapter {adapterName} is up ({expectedIpv4Cidr})", isRun: IsLogEnabled);
                return;
            }

            await Task.Delay(AdapterPollInterval, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            $"The tunnel adapter {adapterName} did not come up within {timeout.TotalSeconds:0.#} seconds.");
    }

    /// <summary>
    /// Kills the tunnel now.
    ///
    /// Taking the adapter down is what stops traffic reaching it, so this runs before the kill
    /// switch is touched: at no point is there a working route without a working tunnel.
    /// </summary>
    public void RequestImmediateStop()
    {
        _stopRequested = true;

        var process = _process;
        if (process is null)
        {
            return;
        }

        try
        {
            if (!process.HasExited)
            {
                Log("Killing sing-box.exe immediately", isRun: IsLogEnabled);
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex)
        {
            Log("Killing sing-box.exe immediately failed", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Stops the tunnel. Safe to call more than once and from more than one thread: the first
    /// caller takes the process handle, so a later call has nothing left to dispose twice.
    /// </summary>
    public async Task StopAsync()
    {
        _stopRequested = true;

        var process = Interlocked.Exchange(ref _process, null);

        await ChildProcess.StopAsync(_job, process).ConfigureAwait(false);
    }

    private void OnOutput(object sender, DataReceivedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(e.Data))
        {
            return;
        }

        Log(e.Data, source: LogSource.SingBox, isRun: IsLogEnabled);

        if (e.Data.Contains("no route to internet", StringComparison.OrdinalIgnoreCase))
        {
            Interlocked.Increment(ref _routeFailures);
        }

        if (e.Data.Contains("set ipv4 address", StringComparison.OrdinalIgnoreCase))
        {
            _ipv4ConfigurationFailed = true;
        }

        if (e.Data.Contains("set ipv6 address", StringComparison.OrdinalIgnoreCase))
        {
            _ipv6ConfigurationFailed = true;
        }

        if (e.Data.Contains("create tun", StringComparison.OrdinalIgnoreCase) ||
            e.Data.Contains("wintun", StringComparison.OrdinalIgnoreCase) ||
            e.Data.Contains("Cannot create a file when that file already exists", StringComparison.OrdinalIgnoreCase) ||
            (e.Data.Contains("configure tun interface", StringComparison.OrdinalIgnoreCase) &&
             !e.Data.Contains("set ipv4 address", StringComparison.OrdinalIgnoreCase) &&
             !e.Data.Contains("set ipv6 address", StringComparison.OrdinalIgnoreCase)))
        {
            _adapterCreationFailed = true;
        }

        if (e.Data.Contains("sing-box started", StringComparison.OrdinalIgnoreCase))
        {
            _started?.TrySetResult();
        }
    }

    private void OnExited(object? sender, EventArgs e)
    {
        var code = -1;
        try
        {
            code = (sender as Process)?.ExitCode ?? -1;
        }
        catch (Exception ex)
        {
            Log("Could not read the sing-box exit code", ex, isRun: IsLogEnabled);
        }

        Log($"sing-box.exe exited with code {code}", isRun: IsLogEnabled);

        if (_started is { } started &&
            started.TrySetException(new InvalidOperationException($"sing-box.exe exited with code {code}.")))
        {
            // Once the tunnel is up nobody waits on this any more, and an exception no one reads is
            // reported as an unobserved task exception when the task is collected. It is read here,
            // which marks it observed; the exit itself is reported through Exited.
            _ = started.Task.Exception;
        }

        if (_stopRequested || _suppressExitNotifications)
        {
            return;
        }

        try
        {
            Exited?.Invoke(code);
        }
        catch (Exception ex)
        {
            Log("An Exited handler threw", ex, isRun: IsLogEnabled);
        }
    }

    private static bool HasProcessExited(Process process, out int exitCode)
    {
        exitCode = -1;
        try
        {
            if (!process.HasExited)
            {
                return false;
            }

            exitCode = process.ExitCode;
            return true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
        {
            return true;
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}
