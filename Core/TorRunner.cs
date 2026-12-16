using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.RegularExpressions;
using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Thrown when the configured pluggable-transport helper (<c>lyrebird.exe</c>) crashes or fails to launch,
/// allowing immediate bundled fallback without penalizing the active bridge stage budget.
/// </summary>
public sealed class PluggableTransportFailureException(string message) : IOException(message);

/// <summary>
/// Owns the tor.exe process: writes its configuration, starts it, follows its bootstrap and keeps a
/// control connection open for the lifetime of the session.
/// </summary>
public sealed partial class TorRunner : IAsyncDisposable
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 0.2, Max = 30, Order = 1)]
    public static TimeSpan BootstrapPollInterval = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Tor emits 5% (<c>conn_pt</c>) and 10% (<c>conn_done_pt</c>) upon connecting to the local loopback
    /// socket of <c>lyrebird.exe</c> BEFORE dialing any remote bridge; remote TLS/OR handshake completion
    /// is 15% (<c>handshake_done</c>). Defaulting to 15 ensures dead PT bridges still fail fast once all
    /// configured bridges report dial/OR errors.
    /// </summary>
    [ShowInUI(Min = 1, Max = 100, UnitKey = nameof(Localization.Strings.AdvUnitPercent), Order = 2)]
    public static int EarlyBridgeFailureMaxProgress = 15;

    [ShowInUI(Min = 3, Max = 180, Order = 3)]
    public static TimeSpan ControlPortTimeout = TimeSpan.FromSeconds(30);

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 20, Max = 2000, Order = 4)]
    public static TimeSpan ControlPortPollInterval = TimeSpan.FromMilliseconds(100);
    private readonly JobObject _job;
    private Process? _process;
    private TorControlClient? _control;

    public TorRunner(JobObject job) => _job = job;

    public SessionEndpoints? Endpoints { get; private set; }

    /// <summary>Identifier of the process that was started, which may be a launcher rather than Tor itself.</summary>
    public int? ProcessId => _process?.Id;

    public TorControlClient? Control => _control;

    /// <summary>The bridge lines this Tor was started with; empty when it uses no bridges.</summary>
    public IReadOnlyList<string> BridgeLines { get; private set; } = [];

    public bool IsRunning => _process is { HasExited: false };

    public event Action<BootstrapStatus>? BootstrapChanged;

    /// <summary>Raised right after the process starts, before Tor is expected to reach the network.</summary>
    public Func<int, Task>? ProcessStarted { get; set; }

    /// <summary>Raised when tor.exe exits without being asked to.</summary>
    public event Action<int>? Exited;

    /// <summary>True once tor.exe has opened and authenticated its local control port during this StartAsync call.</summary>
    public bool ControlPortAuthenticated { get; private set; }

    private sealed record ConfiguredBridgeDescriptor(
        int Index,
        bool HasMultiFronts,
        string? AddrPort,
        string? Fingerprint,
        HashSet<string> UrlEndpoints,
        HashSet<string> UrlHosts);

    private readonly Lock _bridgeFailureGate = new();
    private readonly Lock _progressGate = new();
    private readonly HashSet<int> _failedBridgeIndices = [];
    private IReadOnlyList<ConfiguredBridgeDescriptor> _bridgeDescriptors = [];
    private TaskCompletionSource<string>? _earlyBridgeFailure;
    private TaskCompletionSource<string>? _fatalTransportFailure;
    private Binaries? _activeBinaries;
    private volatile bool _portBindFailed;
    private volatile bool _stateFileCorrupt;
    private volatile bool _pathLyrebirdFailed;
    private volatile bool _stopRequested;
    private volatile bool _suppressExitNotifications;
    private volatile int _lastReportedProgress = -1;

    /// <summary>The effective bridge mode this Tor process was started with.</summary>
    public BridgeMode EffectiveBridgeMode { get; private set; }

    public async Task StartAsync(
        SettingsValues settings,
        Binaries binaries,
        CancellationToken cancellationToken,
        int fallbackAttempt = 0,
        BridgeMode? explicitMode = null,
        TimeSpan? dohLookupBudget = null)
    {
        _activeBinaries = binaries;
        ControlPortAuthenticated = false;
        var torExe = binaries.Tor.Path;

        if (!File.Exists(torExe))
        {
            throw new FileNotFoundException($"tor.exe is missing at {torExe}.", torExe);
        }

        AppPaths.EnsureDirectories();
        foreach (string directory in new[] { AppPaths.TorData, AppPaths.TorCache, AppPaths.SessionDir })
            Directory.CreateDirectory(directory);

        // A cookie from a previous run would be read before the new Tor overwrites it, and the
        // authentication would then fail with a confusing message.
        var cookiePath = Path.Combine(AppPaths.TorData, "control_auth_cookie");
        TryDeleteStaleCookie(cookiePath);

        var bridges = await BridgeProvider.ResolveAsync(settings, cancellationToken, fallbackAttempt, explicitMode).ConfigureAwait(false);
        EffectiveBridgeMode = bridges.EffectiveMode;

        if (bridges.Lines.Count > 0)
        {
            Log($"Using {bridges.Lines.Count} bridge line(s) ({bridges.EffectiveMode}), source: {bridges.Origin}", isRun: IsLogEnabled);

            // Resolve bridge names over encrypted HTTPS first, filtering out any dead single front,
            // dead STUN helper, or dead custom bridge domain without exposing plaintext DNS or
            // discarding healthy sibling bridges.
            CancellationTokenSource? dohBudgetCts = null;
            try
            {
                var dohToken = cancellationToken;
                if (dohLookupBudget is { } maxDoh && maxDoh > TimeSpan.Zero)
                {
                    dohBudgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    dohBudgetCts.CancelAfter(maxDoh);
                    dohToken = dohBudgetCts.Token;
                }

                var (usableLines, _) = await BridgeNameResolver.PrepareFilteredAsync(
                    bridges.Lines,
                    dohToken,
                    outerCancellationToken: cancellationToken).ConfigureAwait(false);
                bridges = bridges with { Lines = usableLines };
            }
            finally
            {
                dohBudgetCts?.Dispose();
            }
        }

        BridgeLines = bridges.Lines;
        var descriptors = BuildBridgeDescriptors(BridgeLines);
        lock (_bridgeFailureGate)
        {
            _bridgeDescriptors = descriptors;
            _failedBridgeIndices.Clear();
            _earlyBridgeFailure = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            _fatalTransportFailure = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        // Allocate loopback ports immediately before launching tor.exe (after DoH lookups finish)
        // so another process cannot claim an ephemeral port during network resolution.
        Endpoints = ResolveEndpoints(settings);
        Log($"Tor ports: socks={Endpoints.SocksPort} dns={Endpoints.DnsPort} control={Endpoints.ControlPort}, onionRange={Endpoints.EffectiveOnionMapRange}", isRun: IsLogEnabled);

        var activeLyrebirdPath = binaries.Lyrebird.Path;
        string? torTransportPath = null;
        if (bridges.Lines.Count > 0)
        {
            torTransportPath = TorRcBuilder.ExecutablePathForTor(activeLyrebirdPath);
            binaries.RegisterInfrastructurePath(torTransportPath);
        }

        var torrc = TorRcBuilder.Build(settings, Endpoints, bridges.Lines, activeLyrebirdPath, torTransportPath);
        AtomicFile.WriteAllText(AppPaths.TorRcFile, torrc);

        _portBindFailed = false;
        _stateFileCorrupt = false;
        _pathLyrebirdFailed = false;

        try
        {
            _suppressExitNotifications = true;
            await LaunchAndConnectControlAsync(torExe, cookiePath, cancellationToken).ConfigureAwait(false);
            _suppressExitNotifications = false;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await StopAsync().ConfigureAwait(false);
            throw;
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Flush pending stdout lines if Tor exited early so _portBindFailed / _stateFileCorrupt are set.
            var earlyExitNonZero = false;
            try
            {
                if (_process is { HasExited: true } exited)
                {
                    exited.WaitForExit();
                    earlyExitNonZero = exited.ExitCode != 0;
                }
            }
            catch { }

            var failedPorts = Endpoints is { } prev
                ? new HashSet<int> { prev.SocksPort, prev.DnsPort, prev.ControlPort }
                : null;

            var wasPathTor = binaries.Tor.Source == BinarySource.SystemPath && File.Exists(AppPaths.BundledTorExe);
            if (wasPathTor && !_portBindFailed && !_stateFileCorrupt)
            {
                Binaries.MarkFaulty(binaries.Tor);
                torExe = AppPaths.BundledTorExe;
                binaries.RegisterInfrastructurePath(torExe);
            }

            if (_pathLyrebirdFailed && binaries.Lyrebird.Source == BinarySource.SystemPath && File.Exists(AppPaths.BundledLyrebirdExe))
            {
                Binaries.MarkFaulty(binaries.Lyrebird);
                activeLyrebirdPath = AppPaths.BundledLyrebirdExe;
                torTransportPath = TorRcBuilder.ExecutablePathForTor(activeLyrebirdPath);
                binaries.RegisterInfrastructurePath(torTransportPath);
            }

            Log($"Tor failed during initial startup ({ex.GetType().Name}: {ex.Message}); clearing transient Tor cache and retrying once", isRun: IsLogEnabled);
            await StopAsync().ConfigureAwait(false);
            PurgeTransientTorCache(includeCorruptStateFile: _stateFileCorrupt || (earlyExitNonZero && !_portBindFailed));
            TryDeleteStaleCookie(cookiePath);
            Endpoints = ResolveEndpoints(settings, forceDynamicPorts: _portBindFailed, rejectedPorts: _portBindFailed ? failedPorts : null);
            var freshTorrc = TorRcBuilder.Build(settings, Endpoints, bridges.Lines, activeLyrebirdPath, torTransportPath);
            AtomicFile.WriteAllText(AppPaths.TorRcFile, freshTorrc);

            lock (_bridgeFailureGate)
            {
                _failedBridgeIndices.Clear();
                _earlyBridgeFailure = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                _fatalTransportFailure = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            }

            _portBindFailed = false;
            _stateFileCorrupt = false;
            _pathLyrebirdFailed = false;
            _suppressExitNotifications = true;
            try
            {
                await LaunchAndConnectControlAsync(torExe, cookiePath, cancellationToken).ConfigureAwait(false);
                _suppressExitNotifications = false;
            }
            catch
            {
                await StopAsync().ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            _suppressExitNotifications = false;
        }
    }

    private async Task LaunchAndConnectControlAsync(string torExe, string cookiePath, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = torExe,
            WorkingDirectory = Path.GetDirectoryName(torExe)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        startInfo.ArgumentList.Add("-f");
        startInfo.ArgumentList.Add(AppPaths.TorRcFile);

        _stopRequested = false;
        _lastReportedProgress = -1;

        _process = ChildProcess.Start(_job, startInfo, OnOutput, OnExited);

        Log($"tor.exe started, PID {_process.Id}", isRun: IsLogEnabled);

        // Give the caller a chance to permit whatever this actually launched before Tor needs the
        // network. A launcher on PATH starts the real binary as a separate process, and only that
        // one talks to the network.
        if (ProcessStarted is not null)
        {
            await ProcessStarted(_process.Id).ConfigureAwait(false);
        }

        await WaitForControlPortAsync(Endpoints!.ControlPort, cancellationToken).ConfigureAwait(false);

        _control = new TorControlClient();
        _control.BootstrapChanged += status => ReportBootstrap(status);
        _control.NoticeReceived += line =>
        {
            if (line.Contains("BOOTSTRAP", StringComparison.Ordinal) ||
                line.Contains("DANGEROUS_SOCKS", StringComparison.Ordinal))
            {
                return;
            }

            Log(line, source: LogSource.Tor, isRun: IsLogEnabled);
        };

        await _control.ConnectAsync(Endpoints.ControlPort, cookiePath, cancellationToken).ConfigureAwait(false);
        ControlPortAuthenticated = true;
    }

    /// <summary>
    /// Clears disposable Tor consensus/descriptor caches and stale lock/temp state files without
    /// touching user settings, custom bridges, or the Moat bridge fallback cache.
    /// </summary>
    public static void PurgeTransientTorCache(bool includeCorruptStateFile = false)
    {
        try
        {
            if (Directory.Exists(AppPaths.TorCache))
            {
                foreach (var file in Directory.EnumerateFiles(AppPaths.TorCache))
                {
                    try { File.Delete(file); } catch { }
                }
            }

            if (Directory.Exists(AppPaths.TorData))
            {
                foreach (var staleName in new[] { "lock", "control_auth_cookie", "state.tmp" })
                {
                    var path = Path.Combine(AppPaths.TorData, staleName);
                    try { if (File.Exists(path)) File.Delete(path); } catch { }
                }

                foreach (var badState in Directory.EnumerateFiles(AppPaths.TorData, "state.bad*"))
                {
                    try { File.Delete(badState); } catch { }
                }

                // Remove the Tor state file if truncated to 0 bytes, contains NUL corruption, or explicitly reported corrupt by Tor.
                var statePath = Path.Combine(AppPaths.TorData, "state");
                if (File.Exists(statePath))
                {
                    var removeState = includeCorruptStateFile;
                    if (!removeState)
                    {
                        var info = new FileInfo(statePath);
                        if (info.Length == 0)
                        {
                            removeState = true;
                        }
                        else if (info.Length <= 262144)
                        {
                            try
                            {
                                var bytes = File.ReadAllBytes(statePath);
                                removeState = bytes.AsSpan().IndexOf((byte)0) >= 0;
                            }
                            catch { }
                        }
                    }

                    if (removeState)
                    {
                        try { File.Delete(statePath); } catch { }
                    }
                }
            }

            Log("Cleared transient Tor directory cache and stale lock files", isRun: IsLogEnabled);
        }
        catch (Exception ex)
        {
            Log("Could not fully clear transient Tor cache", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>Blocks until Tor reports 100% bootstrap, it exits, or the caller cancels.</summary>
    public async Task WaitForBootstrapAsync(CancellationToken cancellationToken)
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        void OnProgress(BootstrapStatus status)
        {
            if (status.Progress >= 100)
            {
                completion.TrySetResult();
            }
        }

        BootstrapChanged += OnProgress;

        try
        {
            // The 100% event can arrive before this method is called, so poll once up front.
            if (await IsBootstrappedAsync(cancellationToken).ConfigureAwait(false))
            {
                return;
            }

            using var registration = cancellationToken.Register(static state =>
                ((TaskCompletionSource)state!).TrySetCanceled(), completion);

            // Tor occasionally finishes without a final event reaching us; poll as a backstop
            // rather than waiting forever on an event that already fired.
            var earlyFailure = _earlyBridgeFailure?.Task;
            var fatalTransport = _fatalTransportFailure?.Task;
            while (!completion.Task.IsCompleted)
            {
                var waitTargets = new List<Task>(4)
                {
                    completion.Task,
                    Task.Delay(BootstrapPollInterval, cancellationToken)
                };
                if (earlyFailure is not null) waitTargets.Add(earlyFailure);
                if (fatalTransport is not null) waitTargets.Add(fatalTransport);

                var finished = await Task.WhenAny(waitTargets).ConfigureAwait(false);

                if (finished == completion.Task)
                {
                    break;
                }

                if (fatalTransport is not null && finished == fatalTransport)
                {
                    var transportError = await fatalTransport.ConfigureAwait(false);
                    throw new PluggableTransportFailureException(transportError);
                }

                if (earlyFailure is not null && finished == earlyFailure)
                {
                    var reason = await earlyFailure.ConfigureAwait(false);
                    if (_lastReportedProgress < EarlyBridgeFailureMaxProgress)
                    {
                        throw new TimeoutException(reason);
                    }

                    earlyFailure = null;
                }

                if (_process is { } currentProc)
                {
                    bool exited = false;
                    int exitCode = -1;
                    try
                    {
                        exited = currentProc.HasExited;
                        if (exited) exitCode = currentProc.ExitCode;
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
                    {
                        exited = true;
                    }

                    if (exited)
                    {
                        throw new InvalidOperationException(
                            $"tor.exe exited with code {exitCode} before finishing its bootstrap.");
                    }
                }

                if (await IsBootstrappedAsync(cancellationToken).ConfigureAwait(false))
                {
                    return;
                }
            }

            await completion.Task.ConfigureAwait(false);
        }
        finally
        {
            BootstrapChanged -= OnProgress;
        }
    }

    private async Task<bool> IsBootstrappedAsync(CancellationToken cancellationToken)
    {
        if (_control is null)
        {
            return false;
        }

        var phase = await _control.GetInfoAsync("status/bootstrap-phase", cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(phase))
        {
            return false;
        }

        var match = BootstrapProgressPattern().Match(phase);
        if (!match.Success)
        {
            return false;
        }

        var progress = int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture);
        var summaryMatch = SummaryPattern().Match(phase);
        ReportBootstrap(new BootstrapStatus(progress, string.Empty, summaryMatch.Success ? summaryMatch.Groups[1].Value : string.Empty));

        return progress >= 100;
    }

    /// <summary>
    /// Kills Tor now, without the clean shutdown handshake.
    ///
    /// Used when a session is being abandoned rather than ended: waiting several seconds for a
    /// process that is already failing only delays the retry, and anything still awaiting it fails
    /// immediately instead of hanging on.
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
                Log("Killing tor.exe immediately", isRun: IsLogEnabled);
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex)
        {
            Log("Killing tor.exe immediately failed", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Stops Tor. Safe to call more than once and from more than one thread: the fields are taken
    /// over by the first caller, so a second one finds nothing left to do rather than tripping over
    /// a half-disposed connection.
    /// </summary>
    public async Task StopAsync()
    {
        _stopRequested = true;

        var control = Interlocked.Exchange(ref _control, null);
        var process = Interlocked.Exchange(ref _process, null);
        var halted = false;

        if (control is not null)
        {
            if (control.IsConnected && process is { HasExited: false })
            {
                try
                {
                    // A clean shutdown lets Tor flush its state; the process exits on its own.
                    using var haltCts = new CancellationTokenSource(ChildProcess.GracefulStopTimeout);
                    var reply = await control.SendAsync("SIGNAL HALT", haltCts.Token).ConfigureAwait(false);
                    halted = reply.IsOk;
                }
                catch (Exception ex)
                {
                    Log($"SIGNAL HALT did not go through ({ex.GetType().Name}), terminating instead", isRun: IsLogEnabled);
                }
            }

            try
            {
                await control.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log("Closing the control connection failed", ex, isRun: IsLogEnabled);
            }
        }

        await ChildProcess.StopAsync(_job, process, halted).ConfigureAwait(false);
    }

    private static SessionEndpoints ResolveEndpoints(
        SettingsValues settings,
        bool forceDynamicPorts = false,
        IReadOnlySet<int>? rejectedPorts = null)
    {
        var chosen = rejectedPorts is not null ? new HashSet<int>(rejectedPorts) : new HashSet<int>();
        var socks = NetworkProbe.FindFreeTcpPort(forceDynamicPorts ? 0 : settings.TorSocksPort, chosen);
        chosen.Add(socks);

        var control = NetworkProbe.FindFreeTcpPort(forceDynamicPorts ? 0 : settings.TorControlPort, chosen);
        chosen.Add(control);

        var dns = NetworkProbe.FindFreeTcpPort(forceDynamicPorts ? 0 : settings.TorDnsPort, chosen);
        chosen.Add(dns);

        var onionRange = NetworkProbe.SelectConflictFreeOnionMapRange(
            SessionEndpoints.OnionMapRange,
            settings.TunInterfaceName);

        return new SessionEndpoints(socks, dns, control, onionRange);
    }

    private static void TryDeleteStaleCookie(string cookiePath)
    {
        try
        {
            if (File.Exists(cookiePath))
            {
                File.Delete(cookiePath);
            }
        }
        catch (Exception ex)
        {
            // Tor rewrites it on startup anyway; the retry loop in the control client copes.
            Log($"Could not remove the previous control cookie ({ex.GetType().Name})", isRun: IsLogEnabled);
        }
    }

    private async Task WaitForControlPortAsync(int port, CancellationToken cancellationToken)
    {
        var timeout = ControlPortTimeout;
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (_process is { } currentProc)
            {
                bool exited = false;
                int exitCode = -1;
                try
                {
                    exited = currentProc.HasExited;
                    if (exited) exitCode = currentProc.ExitCode;
                }
                catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
                {
                    exited = true;
                }

                if (exited)
                {
                    throw new InvalidOperationException(
                        $"tor.exe exited with code {exitCode} before opening its control port on 127.0.0.1:{port}.");
                }
            }

            var listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
            foreach (var listener in listeners)
            {
                if (listener.Port == port &&
                    (listener.Address.Equals(IPAddress.Loopback) || listener.Address.Equals(IPAddress.Any)))
                {
                    return;
                }
            }

            await Task.Delay(ControlPortPollInterval, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException($"Tor did not open its control port on 127.0.0.1:{port} within {timeout.TotalSeconds:0.#} seconds.");
    }

    private void ReportBootstrap(BootstrapStatus status)
    {
        lock (_progressGate)
        {
            if (status.Progress <= _lastReportedProgress)
            {
                return;
            }

            _lastReportedProgress = status.Progress;
        }

        try
        {
            BootstrapChanged?.Invoke(status);
        }
        catch (Exception ex)
        {
            Log("A BootstrapChanged handler threw", ex, isRun: IsLogEnabled);
        }
    }

    private void OnOutput(object sender, DataReceivedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(e.Data))
        {
            return;
        }

        Log(e.Data, source: LogSource.Tor, isRun: IsLogEnabled);

        if (e.Data.Contains("Could not bind to ", StringComparison.OrdinalIgnoreCase))
        {
            _portBindFailed = true;
        }

        if (e.Data.Contains("state file", StringComparison.OrdinalIgnoreCase) &&
            (e.Data.Contains("Unable to parse", StringComparison.OrdinalIgnoreCase) ||
             e.Data.Contains("corrupt", StringComparison.OrdinalIgnoreCase) ||
             e.Data.Contains("Couldn't read", StringComparison.OrdinalIgnoreCase) ||
             e.Data.Contains("Could not read", StringComparison.OrdinalIgnoreCase)))
        {
            _stateFileCorrupt = true;
        }

        if ((e.Data.Contains("Managed proxy", StringComparison.OrdinalIgnoreCase) &&
             (e.Data.Contains("has failed", StringComparison.OrdinalIgnoreCase) ||
              e.Data.Contains("exited", StringComparison.OrdinalIgnoreCase) ||
              e.Data.Contains("could not launch", StringComparison.OrdinalIgnoreCase) ||
              e.Data.Contains("broken", StringComparison.OrdinalIgnoreCase))) ||
            e.Data.Contains("Failed to spawn background process", StringComparison.OrdinalIgnoreCase))
        {
            _pathLyrebirdFailed = true;
            if (_activeBinaries?.Lyrebird is { Source: BinarySource.SystemPath } pathLyrebird)
            {
                Binaries.MarkFaulty(pathLyrebird);
                _fatalTransportFailure?.TrySetResult("System PATH pluggable transport failed; falling back to bundled transport.");
            }
            else
            {
                _fatalTransportFailure?.TrySetResult($"Pluggable transport helper failed during bootstrap: {e.Data}");
            }
        }

        // The control connection is the primary source of progress, but stdout still carries it
        // during the window before the control port is authenticated.
        var match = StdoutBootstrapPattern().Match(e.Data);
        if (match.Success)
        {
            var progress = int.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture);
            var summary = match.Groups[2].Success ? match.Groups[2].Value : string.Empty;
            ReportBootstrap(new BootstrapStatus(progress, string.Empty, summary));
            return;
        }

        NoteBridgeFailure(e.Data);
    }

    private void NoteBridgeFailure(string line)
    {
        var totalBridges = BridgeLines.Count;
        var maxProgress = EarlyBridgeFailureMaxProgress;
        if (totalBridges == 0 || _lastReportedProgress >= maxProgress)
        {
            return;
        }

        if (line.Contains("(No running bridges)", StringComparison.OrdinalIgnoreCase))
        {
            int recordedFailures;
            lock (_bridgeFailureGate)
            {
                recordedFailures = _failedBridgeIndices.Count;
            }

            if (recordedFailures > 0)
            {
                _earlyBridgeFailure?.TrySetResult(
                    $"All {totalBridges} configured bridge(s) are unreachable (stuck at {Math.Max(0, _lastReportedProgress)}%).");
            }

            return;
        }

        int failedCount;
        lock (_bridgeFailureGate)
        {
            if (!RecordBridgeFailureOnDescriptors(_bridgeDescriptors, _failedBridgeIndices, line))
            {
                return;
            }

            failedCount = _failedBridgeIndices.Count;
        }

        if (failedCount >= totalBridges && _lastReportedProgress < maxProgress)
        {
            _earlyBridgeFailure?.TrySetResult(
                $"All {totalBridges} configured bridge(s) failed to connect (stuck at {Math.Max(0, _lastReportedProgress)}%).");
        }
    }

    /// <summary>
    /// Evaluates a sequence of Tor/pluggable-transport log lines against <paramref name="bridgeLines"/>
    /// and returns the distinct 0-based bridge line indices confirmed to have failed.
    /// </summary>
    public static HashSet<int> MatchFailedBridgeIndices(IReadOnlyList<string> bridgeLines, IEnumerable<string> logLines)
    {
        var descriptors = BuildBridgeDescriptors(bridgeLines);
        var failed = new HashSet<int>();
        foreach (var line in logLines)
        {
            RecordBridgeFailureOnDescriptors(descriptors, failed, line);
        }

        return failed;
    }

    private static IReadOnlyList<ConfiguredBridgeDescriptor> BuildBridgeDescriptors(IReadOnlyList<string> bridgeLines)
    {
        var list = new List<ConfiguredBridgeDescriptor>(bridgeLines.Count);
        for (var i = 0; i < bridgeLines.Count; i++)
        {
            var clean = BridgeProvider.StripBridgeDirective(bridgeLines[i]);
            var tokens = clean.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0)
            {
                continue;
            }

            var hasTransport = tokens.Length > 1 && !tokens[0].Contains(':');
            var addrToken = hasTransport ? tokens[1] : tokens[0];
            var fingerprint = tokens.FirstOrDefault(static t => t.Length == 40 && t.All(Uri.IsHexDigit));

            var hasMultiFronts = false;
            var urlEndpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var urlHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var token in tokens)
            {
                if (token.StartsWith("url=", StringComparison.OrdinalIgnoreCase) &&
                    Uri.TryCreate(token[4..], UriKind.Absolute, out var parsedUrl) &&
                    !string.IsNullOrWhiteSpace(parsedUrl.Host))
                {
                    var defaultPort = parsedUrl.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) ? 80 : 443;
                    var port = parsedUrl.IsDefaultPort ? defaultPort : parsedUrl.Port;
                    var hostFormatted = parsedUrl.HostNameType == UriHostNameType.IPv6 && !parsedUrl.Host.StartsWith('[')
                        ? $"[{parsedUrl.Host}]"
                        : parsedUrl.Host;
                    urlEndpoints.Add($"{hostFormatted}:{port}");
                    urlHosts.Add(parsedUrl.Host.Trim('[', ']'));
                }
                else if (token.StartsWith("targets=", StringComparison.OrdinalIgnoreCase))
                {
                    var val = token["targets=".Length..];
                    if (val.Contains('+') || val.Contains(','))
                    {
                        hasMultiFronts = true;
                    }
                    else
                    {
                        var pipe = val.IndexOf('|');
                        var targetUrlText = pipe >= 0 ? val[..pipe] : val;
                        if (Uri.TryCreate(targetUrlText, UriKind.Absolute, out var targetUrl) &&
                            !string.IsNullOrWhiteSpace(targetUrl.Host))
                        {
                            var defaultPort = targetUrl.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) ? 80 : 443;
                            var port = targetUrl.IsDefaultPort ? defaultPort : targetUrl.Port;
                            var hostFormatted = targetUrl.HostNameType == UriHostNameType.IPv6 && !targetUrl.Host.StartsWith('[')
                                ? $"[{targetUrl.Host}]"
                                : targetUrl.Host;
                            urlEndpoints.Add($"{hostFormatted}:{port}");
                            urlHosts.Add(targetUrl.Host.Trim('[', ']'));
                        }

                        if (pipe >= 0 && pipe + 1 < val.Length)
                        {
                            var singleFront = val[(pipe + 1)..].Trim().Trim('[', ']');
                            if (singleFront.Length > 0)
                            {
                                urlEndpoints.Add($"{singleFront}:443");
                                urlHosts.Add(singleFront);
                            }
                        }
                    }
                }
                else if ((token.StartsWith("fronts=", StringComparison.OrdinalIgnoreCase) ||
                          token.StartsWith("front=", StringComparison.OrdinalIgnoreCase)) &&
                         token.Contains(','))
                {
                    hasMultiFronts = true;
                }
            }

            list.Add(new ConfiguredBridgeDescriptor(i, hasMultiFronts, addrToken, fingerprint, urlEndpoints, urlHosts));
        }

        return list;
    }

    private static bool RecordBridgeFailureOnDescriptors(
        IReadOnlyList<ConfiguredBridgeDescriptor> descriptors,
        HashSet<int> failedIndices,
        string line)
    {
        if (descriptors.Count == 0)
        {
            return false;
        }

        var dial = DialFailurePattern().Match(line);
        if (dial.Success)
        {
            var endpoint = dial.Groups[1].Value;
            var hostOnly = ExtractHostPart(endpoint);
            var matchedAny = false;

            // 1. Prefer exact url= endpoint/host or direct non-multi-front AddrPort matches.
            // Multi-front Meek/Snowflake lines rotate through sibling fronts inside lyrebird on a
            // single dial failure, so a single front dial failure must not abort the bridge line.
            var candidates = descriptors
                .Where(d => !d.HasMultiFronts &&
                            (string.Equals(d.AddrPort, endpoint, StringComparison.OrdinalIgnoreCase) ||
                             d.UrlEndpoints.Contains(endpoint) ||
                             (hostOnly.Length > 0 && d.UrlHosts.Contains(hostOnly))))
                .ToList();

            foreach (var c in candidates)
            {
                failedIndices.Add(c.Index);
                matchedAny = true;
            }

            return matchedAny;
        }

        var orConn = OrProxyFailurePattern().Match(line);
        if (orConn.Success)
        {
            var endpoint = orConn.Groups[1].Value;
            var fpMatch = OrIdentityFingerprintPattern().Match(line);
            if (fpMatch.Success)
            {
                var fp = fpMatch.Groups[1].Value;
                var byFp = descriptors.Where(d => string.Equals(d.Fingerprint, fp, StringComparison.OrdinalIgnoreCase)).ToList();
                if (byFp.Count > 0)
                {
                    foreach (var d in byFp) failedIndices.Add(d.Index);
                    return true;
                }
            }

            var byAddr = descriptors
                .Where(d => string.Equals(d.AddrPort, endpoint, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (byAddr.Count == 1)
            {
                failedIndices.Add(byAddr[0].Index);
                return true;
            }

            if (byAddr.Count > 1)
            {
                // Several WebTunnel/Snowflake bridges share the same dummy placeholder IP (e.g. 192.0.2.3:1)
                // and ID=<none>. If one of those lines was already recorded via lyrebird's URL dial error,
                // this Tor OR notice is the second half of that same failure and must not mark a healthy sibling.
                if (byAddr.Any(d => failedIndices.Contains(d.Index)))
                {
                    return true;
                }

                failedIndices.Add(byAddr[0].Index);
                return true;
            }
        }

        return false;
    }

    private static string ExtractHostPart(string endpoint)
    {
        if (NetworkProbe.TrySplitHostPort(endpoint, out var parsedHost, out _))
        {
            return parsedHost;
        }

        if (endpoint.StartsWith('['))
        {
            var close = endpoint.IndexOf(']');
            return close > 1 ? endpoint[1..close] : string.Empty;
        }

        return endpoint;
    }

    public static string? TryExtractFailedBridgeKey(string line)
    {
        var dial = DialFailurePattern().Match(line);
        if (dial.Success)
        {
            return dial.Groups[1].Value;
        }

        var orConn = OrProxyFailurePattern().Match(line);
        if (orConn.Success)
        {
            return orConn.Groups[1].Value;
        }

        return null;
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
            Log("Could not read the tor.exe exit code", ex, isRun: IsLogEnabled);
        }

        Log($"tor.exe exited with code {code}", isRun: IsLogEnabled);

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

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
    }

    [GeneratedRegex(@"Bootstrapped (\d+)%(?:\s*\([^)]*\))?(?::\s*(.*))?")]
    private static partial Regex StdoutBootstrapPattern();

    [GeneratedRegex(@"PROGRESS=(\d+)")]
    private static partial Regex BootstrapProgressPattern();

    [GeneratedRegex("SUMMARY=\"([^\"]*)\"")]
    private static partial Regex SummaryPattern();

    [GeneratedRegex(@"error dialing\s+(\[[0-9a-fA-F:]+\]:\d+|[^\s:]+:\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex DialFailurePattern();

    [GeneratedRegex(@"unable to connect OR connection\b.*?\bwith\s+([^\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex OrProxyFailurePattern();

    [GeneratedRegex(@"\b(?:RSA_)?ID=([0-9A-Fa-f]{40})\b")]
    private static partial Regex OrIdentityFingerprintPattern();
}
