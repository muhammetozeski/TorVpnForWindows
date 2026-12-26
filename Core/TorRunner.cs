using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Core;

/// <summary>
/// Thrown when the configured pluggable-transport helper (<c>lyrebird.exe</c>) crashes or fails to launch,
/// allowing immediate bundled fallback without penalizing the active bridge stage budget.
/// </summary>
/// <param name="message">Diagnostic description of the pluggable-transport failure.</param>
public sealed class PluggableTransportFailureException(string message) : IOException(message);

/// <summary>
/// Manages the lifecycle of <c>tor.exe</c>: resolves bridges and ports, writes <c>torrc</c>, starts
/// the job-contained process, authenticates <see cref="TorControlClient"/>, tracks bootstrap progress,
/// and correlates early bridge failures via <see cref="TorBridgeLine"/>.
/// </summary>
[ShowInUISection(AdvancedSection.TorAndBridges, Order = 10)]
public sealed partial class TorRunner : IAsyncDisposable
{
    const bool IsLogEnabled = true;
    const string ControlCookieFileName = "control_auth_cookie";
    const string TorStateFileName = "state";
    const string TorLabel = "tor.exe";
    const long MaxStateFileInspectionBytes = 262144;
    const int FullBootstrapProgress = 100;

    static readonly string[] StaleTorDataFiles = ["lock", ControlCookieFileName, "state.tmp"];

    /// <summary>Backstop polling interval for bootstrap status when control events lag or are missed.</summary>
    [ShowInUI(Min = 0.2, Max = 30, Order = 1)]
    public static TimeSpan BootstrapPollInterval = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Maximum bootstrap percentage under which simultaneous failure of every configured bridge aborts
    /// the stage early (5% and 10% represent local loopback connection to <c>lyrebird.exe</c>, 15% is remote handshake).
    /// </summary>
    [ShowInUI(Min = 1, Max = 100, UnitKey = nameof(Strings.AdvUnitPercent), Order = 2)]
    public static int EarlyBridgeFailureMaxProgress = 15;

    /// <summary>Maximum time waited for <c>tor.exe</c> to open its loopback control port after launch.</summary>
    [ShowInUI(Min = 3, Max = 180, Order = 3)]
    public static TimeSpan ControlPortTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Polling interval while waiting for <c>tor.exe</c> to bind its loopback control port.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 20, Max = 2000, Order = 4)]
    public static TimeSpan ControlPortPollInterval = TimeSpan.FromMilliseconds(100);

    readonly JobObject Job;
    readonly Lock BridgeFailureGate = new();
    readonly Lock ProgressGate = new();
    readonly HashSet<int> FailedBridgeIndices = [];

    Process? ActiveProcess;
    TorControlClient? ActiveControl;
    IReadOnlyList<BridgeFailureDescriptor> BridgeDescriptors = [];
    TaskCompletionSource<string>? EarlyBridgeFailure;
    TaskCompletionSource<string>? FatalTransportFailure;
    Binaries? ActiveBinaries;
    volatile bool PortBindFailed;
    volatile bool StateFileCorrupt;
    volatile bool PathLyrebirdFailed;
    volatile bool StopRequested;
    volatile bool ImmediateStopRequested;
    volatile bool SuppressExitNotifications;
    volatile int LastReportedProgress = -1;

    /// <summary>Initializes a runner bound to <paramref name="job"/>.</summary>
    /// <param name="job">Windows Job object containing the spawned Tor process tree.</param>
    public TorRunner(JobObject job) => Job = job;

    /// <summary>Allocated loopback ports and virtual onion mapping range for this Tor instance.</summary>
    public SessionEndpoints? Endpoints { get; private set; }

    /// <summary>OS process identifier of the launched <c>tor.exe</c>, or <c>null</c> when stopped.</summary>
    public int? ProcessId
    {
        get
        {
            try
            {
                return ActiveProcess?.Id;
            }
            catch (Exception exception) when (exception is InvalidOperationException or ObjectDisposedException)
            {
                return null;
            }
        }
    }

    /// <summary>Authenticated Tor control client, or <c>null</c> prior to authentication or after stop.</summary>
    public TorControlClient? Control => ActiveControl;

    /// <summary>Bridge lines active for this Tor process, or empty when running without bridges.</summary>
    public IReadOnlyList<string> BridgeLines { get; private set; } = [];

    /// <summary>Effective bridge transport mode started by this instance.</summary>
    public BridgeMode EffectiveBridgeMode { get; private set; }

    /// <summary>Whether the spawned <c>tor.exe</c> process is currently alive.</summary>
    public bool IsRunning => !ChildProcess.TryGetExitCode(ActiveProcess, out _);

    /// <summary>Whether <see cref="StartAsync"/> successfully authenticated to the local control port.</summary>
    public bool ControlPortAuthenticated { get; private set; }

    /// <summary>Raised whenever Tor reports monotonically increasing bootstrap progress.</summary>
    public event Action<BootstrapStatus>? BootstrapChanged;

    /// <summary>Optional async hook invoked right after <c>tor.exe</c> spawns so WFP permits can cover descendant images.</summary>
    public Func<int, Task>? ProcessStarted { get; set; }

    /// <summary>Raised when <c>tor.exe</c> terminates unexpectedly.</summary>
    public event Action<int>? Exited;

    /// <summary>
    /// Resolves bridges and encrypted DNS mappings, writes <c>torrc</c>, launches <c>tor.exe</c>, and
    /// authenticates the control connection (performing one automatic cache-purge/bundled fallback retry on local failure).
    /// </summary>
    /// <param name="settings">Effective profile preferences.</param>
    /// <param name="binaries">Resolved session binaries.</param>
    /// <param name="cancellationToken">Cancellation token aborting startup.</param>
    /// <param name="fallbackAttempt">Retry counter within the current stage.</param>
    /// <param name="explicitMode">Explicit stage bridge mode.</param>
    /// <param name="dohLookupBudget">Optional time cap for pre-Tor encrypted bridge DNS lookups.</param>
    public async Task StartAsync(
        SettingsValues settings,
        Binaries binaries,
        CancellationToken cancellationToken,
        int fallbackAttempt = 0,
        BridgeMode? explicitMode = null,
        TimeSpan? dohLookupBudget = null)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            ActiveBinaries = binaries;
            ControlPortAuthenticated = false;
            string torExecutable = binaries.Tor.Path;

            if (!File.Exists(torExecutable))
            {
                throw new FileNotFoundException($"tor.exe is missing at {torExecutable}.", torExecutable);
            }

            foreach (string directory in (string[])[AppPaths.TorData, AppPaths.TorCache, AppPaths.SessionDir])
            {
                Directory.CreateDirectory(directory);
            }

            string cookiePath = Path.Combine(AppPaths.TorData, ControlCookieFileName);
            TryDeleteStaleCookie(cookiePath);

            BridgeSet bridges = await BridgeProvider
                .ResolveAsync(settings, cancellationToken, fallbackAttempt, explicitMode)
                .ConfigureAwait(false);
            EffectiveBridgeMode = bridges.EffectiveMode;

            if (bridges.Lines.Count > 0)
            {
                Log($"Using {bridges.Lines.Count} bridge line(s) ({bridges.EffectiveMode}), source: {bridges.Origin}", isRun: IsLogEnabled);

                CancellationTokenSource? dohBudgetCancellation = null;
                try
                {
                    CancellationToken dohToken = cancellationToken;
                    if (dohLookupBudget is { } maxDohDuration && maxDohDuration > TimeSpan.Zero)
                    {
                        dohBudgetCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        dohBudgetCancellation.CancelAfter(maxDohDuration);
                        dohToken = dohBudgetCancellation.Token;
                    }

                    (IReadOnlyList<string> usableLines, _) = await BridgeNameResolver.PrepareFilteredAsync(
                        bridges.Lines,
                        dohToken,
                        outerCancellationToken: cancellationToken).ConfigureAwait(false);
                    bridges = bridges with { Lines = usableLines };
                }
                finally
                {
                    dohBudgetCancellation?.Dispose();
                }
            }

            BridgeLines = bridges.Lines;
            IReadOnlyList<BridgeFailureDescriptor> descriptors = BuildBridgeDescriptors(BridgeLines);
            lock (BridgeFailureGate)
            {
                BridgeDescriptors = descriptors;
                FailedBridgeIndices.Clear();
                EarlyBridgeFailure = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                FatalTransportFailure = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            }

            Endpoints = ResolveEndpoints(settings);
            Log($"Tor ports: socks={Endpoints.SocksPort} dns={Endpoints.DnsPort} control={Endpoints.ControlPort}, onionRange={Endpoints.EffectiveOnionMapRange}", isRun: IsLogEnabled);

            string activeLyrebirdPath = binaries.Lyrebird.Path;
            string? torTransportPath = null;
            if (bridges.Lines.Count > 0)
            {
                torTransportPath = TorRcBuilder.ExecutablePathForTor(activeLyrebirdPath);
                binaries.RegisterInfrastructurePath(torTransportPath);
            }

            string torrcContent = TorRcBuilder.Build(settings, Endpoints, bridges.Lines, activeLyrebirdPath, torTransportPath);
            AtomicFile.WriteAllText(AppPaths.TorRcFile, torrcContent);

            PortBindFailed = false;
            StateFileCorrupt = false;
            PathLyrebirdFailed = false;

            try
            {
                SuppressExitNotifications = true;
                await LaunchAndConnectControlAsync(torExecutable, cookiePath, cancellationToken).ConfigureAwait(false);
                SuppressExitNotifications = false;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                await StopAsync().ConfigureAwait(false);
                throw;
            }
            catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
            {
                bool earlyExitNonZero = false;
                try
                {
                    if (ActiveProcess is { HasExited: true } exitedProcess)
                    {
                        exitedProcess.WaitForExit();
                        earlyExitNonZero = exitedProcess.ExitCode != 0;
                    }
                }
                catch
                {
                    // Continue recovery with observed flags.
                }

                HashSet<int>? failedPorts = Endpoints is { } previousEndpoints
                    ? [previousEndpoints.SocksPort, previousEndpoints.DnsPort, previousEndpoints.ControlPort]
                    : null;

                bool wasPathTor = binaries.Tor.Source == BinarySource.SystemPath && File.Exists(AppPaths.BundledTorExe);
                if (wasPathTor && !PortBindFailed && !StateFileCorrupt)
                {
                    Binaries.MarkFaulty(binaries.Tor);
                    torExecutable = AppPaths.BundledTorExe;
                    binaries.RegisterInfrastructurePath(torExecutable);
                }

                if (PathLyrebirdFailed &&
                    binaries.Lyrebird.Source == BinarySource.SystemPath &&
                    File.Exists(AppPaths.BundledLyrebirdExe))
                {
                    Binaries.MarkFaulty(binaries.Lyrebird);
                    activeLyrebirdPath = AppPaths.BundledLyrebirdExe;
                    torTransportPath = TorRcBuilder.ExecutablePathForTor(activeLyrebirdPath);
                    binaries.RegisterInfrastructurePath(torTransportPath);
                }

                Log($"Tor failed during initial startup ({exception.GetType().Name}: {exception.Message}); clearing transient Tor cache and retrying once", isRun: IsLogEnabled);
                await StopAsync().ConfigureAwait(false);
                PurgeTransientTorCache(includeCorruptStateFile: StateFileCorrupt || (earlyExitNonZero && !PortBindFailed));
                TryDeleteStaleCookie(cookiePath);
                Endpoints = ResolveEndpoints(settings, forceDynamicPorts: PortBindFailed, rejectedPorts: PortBindFailed ? failedPorts : null);
                string freshTorrc = TorRcBuilder.Build(settings, Endpoints, bridges.Lines, activeLyrebirdPath, torTransportPath);
                AtomicFile.WriteAllText(AppPaths.TorRcFile, freshTorrc);

                lock (BridgeFailureGate)
                {
                    FailedBridgeIndices.Clear();
                    EarlyBridgeFailure = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                    FatalTransportFailure = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                }

                PortBindFailed = false;
                StateFileCorrupt = false;
                PathLyrebirdFailed = false;
                SuppressExitNotifications = true;
                try
                {
                    await LaunchAndConnectControlAsync(torExecutable, cookiePath, cancellationToken).ConfigureAwait(false);
                    SuppressExitNotifications = false;
                }
                catch
                {
                    await StopAsync().ConfigureAwait(false);
                    throw;
                }
            }
            finally
            {
                SuppressExitNotifications = false;
            }
        }
        finally
        {
            stopwatch.Stop();
            Log(
                $"TorRunner.StartAsync finished; authenticated={ControlPortAuthenticated}; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}",
                isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Clears disposable Tor consensus/descriptor caches and stale lock/cookie files without touching
    /// user settings, custom bridges, or the Moat bridge cache.
    /// </summary>
    /// <param name="includeCorruptStateFile">Whether to also remove <c>UserData\tor-data\state</c> after a corrupt-state crash.</param>
    public static void PurgeTransientTorCache(bool includeCorruptStateFile = false)
    {
        try
        {
            if (Directory.Exists(AppPaths.TorCache))
            {
                foreach (string file in Directory.EnumerateFiles(AppPaths.TorCache))
                {
                    try { File.Delete(file); } catch { }
                }
            }

            if (Directory.Exists(AppPaths.TorData))
            {
                foreach (string staleName in StaleTorDataFiles)
                {
                    string path = Path.Combine(AppPaths.TorData, staleName);
                    try { if (File.Exists(path)) File.Delete(path); } catch { }
                }

                foreach (string badState in Directory.EnumerateFiles(AppPaths.TorData, "state.bad*"))
                {
                    try { File.Delete(badState); } catch { }
                }

                string statePath = Path.Combine(AppPaths.TorData, TorStateFileName);
                if (File.Exists(statePath))
                {
                    bool removeState = includeCorruptStateFile;
                    if (!removeState)
                    {
                        var info = new FileInfo(statePath);
                        if (info.Length == 0)
                        {
                            removeState = true;
                        }
                        else if (info.Length <= MaxStateFileInspectionBytes)
                        {
                            try
                            {
                                byte[] bytes = File.ReadAllBytes(statePath);
                                removeState = bytes.AsSpan().IndexOf((byte)0) >= 0;
                            }
                            catch
                            {
                                // Keep readable state intact if locked.
                            }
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
        catch (Exception exception)
        {
            Log("Could not fully clear transient Tor cache", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Awaits 100% Tor bootstrap, failing fast on unexpected exit, fatal transport failure, or total bridge failure.</summary>
    /// <param name="cancellationToken">Cancellation token aborting the wait.</param>
    public async Task WaitForBootstrapAsync(CancellationToken cancellationToken)
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        void OnProgress(BootstrapStatus status)
        {
            if (status.Progress >= FullBootstrapProgress)
            {
                completion.TrySetResult();
            }
        }

        BootstrapChanged += OnProgress;

        try
        {
            if (await IsBootstrappedAsync(cancellationToken).ConfigureAwait(false))
            {
                return;
            }

            using CancellationTokenRegistration registration = cancellationToken.Register(
                () => completion.TrySetCanceled(cancellationToken));

            Task<string>? earlyFailure = EarlyBridgeFailure?.Task;
            Task<string>? fatalTransport = FatalTransportFailure?.Task;
            while (!completion.Task.IsCompleted)
            {
                List<Task> waitTargets = [completion.Task, Task.Delay(BootstrapPollInterval, cancellationToken)];
                if (earlyFailure is not null)
                {
                    waitTargets.Add(earlyFailure);
                }

                if (fatalTransport is not null)
                {
                    waitTargets.Add(fatalTransport);
                }

                Task finished = await Task.WhenAny(waitTargets).ConfigureAwait(false);

                if (finished == completion.Task)
                {
                    break;
                }

                if (fatalTransport is not null && finished == fatalTransport)
                {
                    string transportError = await fatalTransport.ConfigureAwait(false);
                    throw new PluggableTransportFailureException(transportError);
                }

                if (earlyFailure is not null && finished == earlyFailure)
                {
                    string reason = await earlyFailure.ConfigureAwait(false);
                    if (LastReportedProgress < EarlyBridgeFailureMaxProgress)
                    {
                        throw new TimeoutException(reason);
                    }

                    earlyFailure = null;
                }

                if (ChildProcess.TryGetExitCode(ActiveProcess, out int exitCode))
                {
                    throw new InvalidOperationException(
                        $"tor.exe exited with code {exitCode} before finishing its bootstrap.");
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

    /// <summary>Forcefully kills <c>tor.exe</c> immediately without waiting for a graceful <c>SIGNAL HALT</c>.</summary>
    public void RequestImmediateStop()
    {
        StopRequested = true;
        ImmediateStopRequested = true;
        ChildProcess.KillImmediately(ActiveProcess, TorLabel);
    }

    /// <summary>Stops <c>tor.exe</c> cleanly via <c>SIGNAL HALT</c> when connected, otherwise terminates its process tree.</summary>
    public async Task StopAsync()
    {
        StopRequested = true;

        TorControlClient? control = Interlocked.Exchange(ref ActiveControl, null);
        Process? process = Interlocked.Exchange(ref ActiveProcess, null);
        if (control is null && process is null)
        {
            return;
        }

        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            bool halted = false;
            if (control is not null)
            {
                if (!ImmediateStopRequested && control.IsConnected && !ChildProcess.TryGetExitCode(process, out _))
                {
                    using var haltCancellation = new CancellationTokenSource(ChildProcess.GracefulStopTimeout);
                    halted = await control.SignalHaltAsync(haltCancellation.Token).ConfigureAwait(false);
                }

                try
                {
                    await control.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    Log("Closing the control connection failed", exception, isRun: IsLogEnabled);
                }
            }

            await ChildProcess.StopAsync(Job, process, halted).ConfigureAwait(false);
        }
        finally
        {
            stopwatch.Stop();
            Log($"TorRunner.StopAsync finished; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}", isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Evaluates Tor and <c>lyrebird</c> log lines against <paramref name="bridgeLines"/> and returns
    /// the distinct 0-based bridge indices confirmed to have failed.
    /// </summary>
    /// <param name="bridgeLines">Configured bridge lines for the session.</param>
    /// <param name="logLines">Stdout/stderr lines emitted by Tor or <c>lyrebird</c>.</param>
    /// <returns>Zero-based indices of bridges with observed dial or OR proxy failures.</returns>
    public static HashSet<int> MatchFailedBridgeIndices(IReadOnlyList<string> bridgeLines, IEnumerable<string> logLines)
    {
        IReadOnlyList<BridgeFailureDescriptor> descriptors = BuildBridgeDescriptors(bridgeLines);
        HashSet<int> failed = [];
        foreach (string line in logLines)
        {
            RecordBridgeFailureOnDescriptors(descriptors, failed, line);
        }

        return failed;
    }

    /// <summary>Extracts the failed bridge endpoint token from a Tor or <c>lyrebird</c> failure log line.</summary>
    /// <param name="line">Single log line to inspect.</param>
    /// <returns>Matched <c>host:port</c> / <c>[ipv6]:port</c> key, or <c>null</c> when unmatched.</returns>
    public static string? TryExtractFailedBridgeKey(string line)
    {
        Match dialMatch = DialFailurePattern().Match(line);
        if (dialMatch.Success)
        {
            return dialMatch.Groups[1].Value;
        }

        Match orMatch = OrProxyFailurePattern().Match(line);
        return orMatch.Success ? TrimEndpointPunctuation(orMatch.Groups[1].Value) : null;
    }

    /// <summary>Stops <c>tor.exe</c> and releases the control connection.</summary>
    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    #region Internal Launch And Failure Correlation

    /// <summary>Spawns <paramref name="torExecutable"/>, waits for its control port listener, and authenticates <see cref="ActiveControl"/>.</summary>
    /// <param name="torExecutable">Resolved <c>tor.exe</c> path to execute.</param>
    /// <param name="cookiePath">Path to <c>control_auth_cookie</c> written by Tor.</param>
    /// <param name="cancellationToken">Cancellation token aborting startup.</param>
    async Task LaunchAndConnectControlAsync(string torExecutable, string cookiePath, CancellationToken cancellationToken)
    {
        ProcessStartInfo startInfo = ChildProcess.CreateHeadlessStartInfo(torExecutable, "-f", AppPaths.TorRcFile);

        StopRequested = false;
        ImmediateStopRequested = false;
        LastReportedProgress = -1;
        ActiveProcess = ChildProcess.Start(Job, startInfo, OnOutput, OnExited);

        Log($"tor.exe started, PID {ActiveProcess.Id}", isRun: IsLogEnabled);

        if (ProcessStarted is not null)
        {
            await ProcessStarted(ActiveProcess.Id).ConfigureAwait(false);
        }

        SessionEndpoints endpoints = Endpoints
            ?? throw new InvalidOperationException("Tor session endpoints were not allocated.");
        await WaitForControlPortAsync(endpoints.ControlPort, cancellationToken).ConfigureAwait(false);

        ActiveControl = new TorControlClient();
        ActiveControl.BootstrapChanged += ReportBootstrap;
        ActiveControl.NoticeReceived += static line =>
        {
            if (line.Contains("BOOTSTRAP", StringComparison.Ordinal) ||
                line.Contains("DANGEROUS_SOCKS", StringComparison.Ordinal))
            {
                return;
            }

            Log(line, source: LogSource.Tor, isRun: IsLogEnabled);
        };

        await ActiveControl.ConnectAsync(endpoints.ControlPort, cookiePath, cancellationToken).ConfigureAwait(false);
        ControlPortAuthenticated = true;
    }

    /// <summary>Polls <c>GETINFO status/bootstrap-phase</c> and returns <c>true</c> once progress reaches 100%.</summary>
    /// <param name="cancellationToken">Cancellation token aborting the control query.</param>
    /// <returns><c>true</c> when Tor reports 100% bootstrap progress; otherwise <c>false</c>.</returns>
    async Task<bool> IsBootstrappedAsync(CancellationToken cancellationToken)
    {
        if (ActiveControl is null)
        {
            return false;
        }

        string? phase = await ActiveControl.GetBootstrapPhaseAsync(cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(phase))
        {
            return false;
        }

        Match progressMatch = BootstrapProgressPattern().Match(phase);
        if (!progressMatch.Success)
        {
            return false;
        }

        int progress = int.Parse(progressMatch.Groups[1].Value, CultureInfo.InvariantCulture);
        Match summaryMatch = SummaryPattern().Match(phase);
        ReportBootstrap(new BootstrapStatus(
            progress,
            string.Empty,
            summaryMatch.Success ? summaryMatch.Groups[1].Value : string.Empty));

        return progress >= FullBootstrapProgress;
    }

    /// <summary>Allocates three distinct free loopback ports and a conflict-free virtual onion IPv4 range.</summary>
    /// <param name="settings">Profile port preferences and TUN adapter name.</param>
    /// <param name="forceDynamicPorts">Whether to ignore configured static ports after a bind conflict.</param>
    /// <param name="rejectedPorts">Optional ports that failed to bind on an earlier attempt.</param>
    /// <returns>Allocated <see cref="SessionEndpoints"/> for this Tor launch.</returns>
    static SessionEndpoints ResolveEndpoints(
        SettingsValues settings,
        bool forceDynamicPorts = false,
        IReadOnlySet<int>? rejectedPorts = null)
    {
        HashSet<int> chosenPorts = rejectedPorts is not null ? [.. rejectedPorts] : [];
        int socksPort = NetworkProbe.FindFreeTcpPort(forceDynamicPorts ? 0 : settings.TorSocksPort, chosenPorts);
        chosenPorts.Add(socksPort);

        int controlPort = NetworkProbe.FindFreeTcpPort(forceDynamicPorts ? 0 : settings.TorControlPort, chosenPorts);
        chosenPorts.Add(controlPort);

        int dnsPort = NetworkProbe.FindFreeTcpPort(forceDynamicPorts ? 0 : settings.TorDnsPort, chosenPorts);
        chosenPorts.Add(dnsPort);

        string onionRange = NetworkProbe.SelectConflictFreeOnionMapRange(
            SessionEndpoints.OnionMapRange,
            settings.TunInterfaceName);

        return new SessionEndpoints(socksPort, dnsPort, controlPort, onionRange);
    }

    /// <summary>Deletes a leftover <c>control_auth_cookie</c> file before launching a new Tor instance.</summary>
    /// <param name="cookiePath">Cookie file path to remove if present.</param>
    static void TryDeleteStaleCookie(string cookiePath)
    {
        try
        {
            if (File.Exists(cookiePath))
            {
                File.Delete(cookiePath);
            }
        }
        catch (Exception exception)
        {
            Log($"Could not remove the previous control cookie ({exception.GetType().Name})", isRun: IsLogEnabled);
        }
    }

    /// <summary>Polls active OS TCP listeners until Tor opens its loopback <paramref name="port"/> or exits prematurely.</summary>
    /// <param name="port">Expected loopback control port.</param>
    /// <param name="cancellationToken">Cancellation token aborting the poll.</param>
    async Task WaitForControlPortAsync(int port, CancellationToken cancellationToken)
    {
        TimeSpan timeout = ControlPortTimeout;
        DateTime deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (ChildProcess.TryGetExitCode(ActiveProcess, out int exitCode))
            {
                throw new InvalidOperationException(
                    $"tor.exe exited with code {exitCode} before opening its control port on {AppConstants.LoopbackIpv4}:{port}.");
            }

            IPEndPoint[] listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
            foreach (IPEndPoint listener in listeners)
            {
                if (listener.Port == port &&
                    (listener.Address.Equals(IPAddress.Loopback) || listener.Address.Equals(IPAddress.Any)))
                {
                    return;
                }
            }

            await Task.Delay(ControlPortPollInterval, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            $"Tor did not open its control port on {AppConstants.LoopbackIpv4}:{port} within {timeout.TotalSeconds:0.#} seconds.");
    }

    /// <summary>Publishes strictly increasing bootstrap percentages to <see cref="BootstrapChanged"/> subscribers.</summary>
    /// <param name="status">Observed bootstrap status snapshot.</param>
    void ReportBootstrap(BootstrapStatus status)
    {
        lock (ProgressGate)
        {
            if (status.Progress <= LastReportedProgress)
            {
                return;
            }

            LastReportedProgress = status.Progress;
        }

        try
        {
            BootstrapChanged?.Invoke(status);
        }
        catch (Exception exception)
        {
            Log("A BootstrapChanged handler threw", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Processes stdout/stderr lines from <c>tor.exe</c> to detect bind/state/transport errors and early bridge failures.</summary>
    /// <param name="sender">Originating <see cref="Process"/> instance.</param>
    /// <param name="eventArgs">Received line payload.</param>
    void OnOutput(object sender, DataReceivedEventArgs eventArgs)
    {
        if (string.IsNullOrWhiteSpace(eventArgs.Data))
        {
            return;
        }

        string line = eventArgs.Data;
        Log(line, source: LogSource.Tor, isRun: IsLogEnabled);

        if (StopRequested)
        {
            return;
        }

        if (line.Contains("Could not bind to ", StringComparison.OrdinalIgnoreCase))
        {
            PortBindFailed = true;
        }

        if (line.Contains("state file", StringComparison.OrdinalIgnoreCase) &&
            (line.Contains("Unable to parse", StringComparison.OrdinalIgnoreCase) ||
             line.Contains("corrupt", StringComparison.OrdinalIgnoreCase) ||
             line.Contains("Couldn't read", StringComparison.OrdinalIgnoreCase) ||
             line.Contains("Could not read", StringComparison.OrdinalIgnoreCase)))
        {
            StateFileCorrupt = true;
        }

        if ((line.Contains("Managed proxy", StringComparison.OrdinalIgnoreCase) &&
             (line.Contains("has failed", StringComparison.OrdinalIgnoreCase) ||
              line.Contains("exited", StringComparison.OrdinalIgnoreCase) ||
              line.Contains("could not launch", StringComparison.OrdinalIgnoreCase) ||
              line.Contains("broken", StringComparison.OrdinalIgnoreCase))) ||
            line.Contains("Failed to spawn background process", StringComparison.OrdinalIgnoreCase))
        {
            PathLyrebirdFailed = true;
            if (ActiveBinaries?.Lyrebird is { Source: BinarySource.SystemPath } pathLyrebird)
            {
                Binaries.MarkFaulty(pathLyrebird);
                FatalTransportFailure?.TrySetResult("System PATH pluggable transport failed; falling back to bundled transport.");
            }
            else
            {
                FatalTransportFailure?.TrySetResult($"Pluggable transport helper failed during bootstrap: {line}");
            }
        }

        Match stdoutMatch = StdoutBootstrapPattern().Match(line);
        if (stdoutMatch.Success)
        {
            int progress = int.Parse(stdoutMatch.Groups[1].Value, CultureInfo.InvariantCulture);
            string summary = stdoutMatch.Groups[2].Success ? stdoutMatch.Groups[2].Value : string.Empty;
            ReportBootstrap(new BootstrapStatus(progress, string.Empty, summary));
            return;
        }

        NoteBridgeFailure(line);
    }

    /// <summary>Records bridge dial and OR proxy failure lines and signals <see cref="EarlyBridgeFailure"/> when all configured bridges fail early.</summary>
    /// <param name="line">Single Tor or pluggable-transport output line.</param>
    void NoteBridgeFailure(string line)
    {
        int totalBridges = BridgeLines.Count;
        int maxProgress = EarlyBridgeFailureMaxProgress;
        if (totalBridges == 0 || LastReportedProgress >= maxProgress)
        {
            return;
        }

        if (line.Contains("(No running bridges)", StringComparison.OrdinalIgnoreCase))
        {
            int recordedFailures;
            lock (BridgeFailureGate)
            {
                recordedFailures = FailedBridgeIndices.Count;
            }

            if (recordedFailures > 0)
            {
                EarlyBridgeFailure?.TrySetResult(
                    $"All {totalBridges} configured bridge(s) are unreachable (stuck at {Math.Max(0, LastReportedProgress)}%).");
            }

            return;
        }

        int failedCount;
        lock (BridgeFailureGate)
        {
            if (!RecordBridgeFailureOnDescriptors(BridgeDescriptors, FailedBridgeIndices, line))
            {
                return;
            }

            failedCount = FailedBridgeIndices.Count;
        }

        if (failedCount >= totalBridges && LastReportedProgress < maxProgress)
        {
            EarlyBridgeFailure?.TrySetResult(
                $"All {totalBridges} configured bridge(s) failed to connect (stuck at {Math.Max(0, LastReportedProgress)}%).");
        }
    }

    /// <summary>Parses <paramref name="bridgeLines"/> into indexed <see cref="BridgeFailureDescriptor"/> entries for log correlation.</summary>
    /// <param name="bridgeLines">Active session bridge lines.</param>
    /// <returns>Parsed failure descriptors for valid bridge lines.</returns>
    static IReadOnlyList<BridgeFailureDescriptor> BuildBridgeDescriptors(IReadOnlyList<string> bridgeLines)
    {
        List<BridgeFailureDescriptor> descriptors = new(bridgeLines.Count);
        for (int index = 0; index < bridgeLines.Count; index++)
        {
            if (TorBridgeLine.TryParse(bridgeLines[index], out TorBridgeLine? parsed) && parsed is not null)
            {
                descriptors.Add(parsed.BuildFailureDescriptor(index));
            }
        }

        return descriptors;
    }

    /// <summary>Matches one Tor or <c>lyrebird</c> failure line against <paramref name="descriptors"/> and records matching indices.</summary>
    /// <param name="descriptors">Precomputed bridge failure descriptors.</param>
    /// <param name="failedIndices">Set receiving 0-based failed bridge indices.</param>
    /// <param name="line">Log line to evaluate.</param>
    /// <returns><c>true</c> when <paramref name="line"/> matched at least one configured bridge; otherwise <c>false</c>.</returns>
    static bool RecordBridgeFailureOnDescriptors(
        IReadOnlyList<BridgeFailureDescriptor> descriptors,
        HashSet<int> failedIndices,
        string line)
    {
        if (descriptors.Count == 0)
        {
            return false;
        }

        Match dialMatch = DialFailurePattern().Match(line);
        if (dialMatch.Success)
        {
            string endpoint = dialMatch.Groups[1].Value;
            string hostOnly = ExtractHostPart(endpoint);
            bool matchedAny = false;

            foreach (BridgeFailureDescriptor descriptor in descriptors)
            {
                if (descriptor.HasMultiFronts)
                {
                    continue;
                }

                if (string.Equals(descriptor.Endpoint, endpoint, StringComparison.OrdinalIgnoreCase) ||
                    descriptor.UrlEndpoints.Contains(endpoint) ||
                    (hostOnly.Length > 0 && descriptor.UrlHosts.Contains(hostOnly)))
                {
                    failedIndices.Add(descriptor.Index);
                    matchedAny = true;
                }
            }

            return matchedAny;
        }

        Match orMatch = OrProxyFailurePattern().Match(line);
        if (orMatch.Success)
        {
            string endpoint = TrimEndpointPunctuation(orMatch.Groups[1].Value);
            Match fingerprintMatch = OrIdentityFingerprintPattern().Match(line);
            if (fingerprintMatch.Success)
            {
                string fingerprint = fingerprintMatch.Groups[1].Value;
                List<BridgeFailureDescriptor> byFingerprint = descriptors
                    .Where(descriptor => string.Equals(descriptor.Fingerprint, fingerprint, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                if (byFingerprint.Count > 0)
                {
                    foreach (BridgeFailureDescriptor descriptor in byFingerprint)
                    {
                        failedIndices.Add(descriptor.Index);
                    }

                    return true;
                }
            }

            List<BridgeFailureDescriptor> byEndpoint = descriptors
                .Where(descriptor => string.Equals(descriptor.Endpoint, endpoint, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (byEndpoint.Count == 1)
            {
                failedIndices.Add(byEndpoint[0].Index);
                return true;
            }

            if (byEndpoint.Count > 1)
            {
                if (byEndpoint.Any(descriptor => failedIndices.Contains(descriptor.Index)))
                {
                    return true;
                }

                failedIndices.Add(byEndpoint[0].Index);
                return true;
            }
        }

        return false;
    }

    /// <summary>Strips trailing sentence punctuation from an extracted OR connection endpoint token without corrupting port numbers.</summary>
    /// <param name="rawEndpoint">Captured endpoint token.</param>
    /// <returns>Clean <c>host:port</c> or <c>[ipv6]:port</c> token.</returns>
    static string TrimEndpointPunctuation(string rawEndpoint) =>
        rawEndpoint.TrimEnd(',', '.', ';', ')');

    /// <summary>Extracts the unbracketed host portion from a <c>host:port</c> or <c>[ipv6]:port</c> endpoint string.</summary>
    /// <param name="endpoint">Endpoint token to split.</param>
    /// <returns>Unbracketed host literal.</returns>
    static string ExtractHostPart(string endpoint)
    {
        if (NetworkProbe.TrySplitHostPort(endpoint, out string parsedHost, out _))
        {
            return parsedHost;
        }

        if (endpoint.StartsWith('['))
        {
            int closeBracket = endpoint.IndexOf(']');
            return closeBracket > 1 ? endpoint[1..closeBracket] : string.Empty;
        }

        return endpoint;
    }

    /// <summary>Logs <c>tor.exe</c> termination and notifies <see cref="Exited"/> unless shutdown or startup retry suppressed it.</summary>
    /// <param name="sender">Terminated <see cref="Process"/> instance.</param>
    /// <param name="eventArgs">Process exit event arguments.</param>
    void OnExited(object? sender, EventArgs eventArgs)
    {
        int exitCode = -1;
        try
        {
            exitCode = (sender as Process)?.ExitCode ?? -1;
        }
        catch (Exception exception)
        {
            Log("Could not read the tor.exe exit code", exception, isRun: IsLogEnabled);
        }

        Log($"tor.exe exited with code {exitCode}", isRun: IsLogEnabled);

        if (StopRequested || SuppressExitNotifications)
        {
            return;
        }

        try
        {
            Exited?.Invoke(exitCode);
        }
        catch (Exception exception)
        {
            Log("An Exited handler threw", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Matches stdout <c>Bootstrapped N%: summary</c> notices printed by Tor.</summary>
    /// <returns>Compiled bootstrap stdout regular expression.</returns>
    [GeneratedRegex(@"Bootstrapped (\d+)%(?:\s*\([^)]*\))?(?::\s*(.*))?")]
    private static partial Regex StdoutBootstrapPattern();

    /// <summary>Matches <c>PROGRESS=N</c> fields in control-port bootstrap responses.</summary>
    /// <returns>Compiled progress-percentage regular expression.</returns>
    [GeneratedRegex(@"PROGRESS=(\d+)")]
    private static partial Regex BootstrapProgressPattern();

    /// <summary>Matches <c>SUMMARY="..."</c> fields in control-port bootstrap responses.</summary>
    /// <returns>Compiled summary regular expression.</returns>
    [GeneratedRegex("SUMMARY=\"([^\"]*)\"")]
    private static partial Regex SummaryPattern();

    /// <summary>Matches <c>lyrebird</c> <c>error dialing host:port</c> log lines including bracketed IPv6 literals.</summary>
    /// <returns>Compiled dial-error regular expression.</returns>
    [GeneratedRegex(@"error dialing\s+(\[[0-9a-fA-F:]+\]:\d+|[^\s:]+:\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex DialFailurePattern();

    /// <summary>Matches Tor <c>unable to connect OR connection ... with endpoint</c> failure lines.</summary>
    /// <returns>Compiled OR-connection failure regular expression.</returns>
    [GeneratedRegex(@"unable to connect OR connection\b.*?\bwith\s+([^\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex OrProxyFailurePattern();

    /// <summary>Matches 40-hex <c>ID=</c> or <c>RSA_ID=</c> relay identity tokens in Tor OR connection warnings.</summary>
    /// <returns>Compiled relay-fingerprint regular expression.</returns>
    [GeneratedRegex(@"\b(?:RSA_)?ID=([0-9A-Fa-f]{40})\b")]
    private static partial Regex OrIdentityFingerprintPattern();

    #endregion
}
