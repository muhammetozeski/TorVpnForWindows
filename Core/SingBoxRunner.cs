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
    private readonly JobObject _job;
    private Process? _process;
    private bool _stopRequested;
    private TaskCompletionSource? _started;

    /// <summary>Set when sing-box reports that it could not put an IPv6 address on the adapter.</summary>
    private bool _ipv6ConfigurationFailed;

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
        IReadOnlyList<string> tunnelPaths,
        IReadOnlyList<string> upstreamDnsServers,
        string? defaultInterface,
        CancellationToken cancellationToken)
    {
        var singBoxExe = binaries.SingBox.Path;

        if (!File.Exists(singBoxExe))
        {
            throw new FileNotFoundException($"sing-box.exe is missing at {singBoxExe}.", singBoxExe);
        }

        // A leftover adapter from a previous session makes the address configuration fail, so give
        // Wintun a chance to finish removing it before asking for a new one with the same name.
        if (!await NetworkProbe.WaitForAdapterGoneAsync(
                settings.TunInterfaceName, AdapterGoneTimeout, cancellationToken).ConfigureAwait(false))
        {
            Log(
                $"An adapter named {settings.TunInterfaceName} is still present after {AdapterGoneTimeout.TotalSeconds:0.#} s. " +
                "Starting anyway; if this fails, the previous adapter has to be removed first.", isRun: IsLogEnabled);
        }

        // Some machines refuse an IPv6 address on a freshly created adapter, and that aborts the
        // whole start. Rather than deciding up front, the full configuration is tried first and the
        // IPv4-only one is used only when that specific step is what failed.
        try
        {
            await StartOnceAsync(settings, binaries, endpoints, tunnelPaths, upstreamDnsServers, defaultInterface,
                forceIpv4Only: false, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (_ipv6ConfigurationFailed && !cancellationToken.IsCancellationRequested)
        {
            Log($"The adapter refused an IPv6 address ({ex.GetType().Name}); retrying without it", isRun: IsLogEnabled);

            await StopAsync().ConfigureAwait(false);
            _ipv6ConfigurationFailed = false;

            await NetworkProbe.WaitForAdapterGoneAsync(
                settings.TunInterfaceName, AdapterGoneTimeout, cancellationToken).ConfigureAwait(false);

            await StartOnceAsync(settings, binaries, endpoints, tunnelPaths, upstreamDnsServers, defaultInterface,
                forceIpv4Only: true, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task StartOnceAsync(
        SettingsValues settings,
        Binaries binaries,
        SessionEndpoints endpoints,
        IReadOnlyList<string> tunnelPaths,
        IReadOnlyList<string> upstreamDnsServers,
        string? defaultInterface,
        bool forceIpv4Only,
        CancellationToken cancellationToken)
    {
        var singBoxExe = binaries.SingBox.Path;

        var config = SingBoxConfigBuilder.Build(
            settings, endpoints, new NetworkPolicy(settings, binaries), upstreamDnsServers, forceIpv4Only, defaultInterface);
        await File.WriteAllTextAsync(AppPaths.SingBoxConfigFile, config, new UTF8Encoding(false), cancellationToken)
            .ConfigureAwait(false);

        Log($"Tunnel configuration written to {AppPaths.SingBoxConfigFile}", isRun: IsLogEnabled);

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

        await WaitUntilServingAsync(settings.TunInterfaceName, cancellationToken).ConfigureAwait(false);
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
    private async Task WaitUntilServingAsync(string adapterName, CancellationToken cancellationToken)
    {
        var started = _started ?? throw new InvalidOperationException("The process was not started.");
        var timeout = AdapterUpTimeout;
        var deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (_process is { HasExited: true })
            {
                throw new InvalidOperationException(
                    $"sing-box.exe exited with code {_process.ExitCode} while creating the tunnel. " +
                    "The log pane holds the reason it reported.");
            }

            if (started.Task.IsCompletedSuccessfully || NetworkProbe.AdapterExists(adapterName))
            {
                // The adapter can report up a fraction before its addresses are usable.
                if (AdapterAddressSettleDelay > TimeSpan.Zero)
                {
                    await Task.Delay(AdapterAddressSettleDelay, cancellationToken).ConfigureAwait(false);
                }

                Log($"The tunnel adapter {adapterName} is up", isRun: IsLogEnabled);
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

        if (e.Data.Contains("set ipv6 address", StringComparison.OrdinalIgnoreCase))
        {
            _ipv6ConfigurationFailed = true;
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

        if (_stopRequested)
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

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}
