using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

public enum VpnState
{
    Disconnected,

    /// <summary>
    /// A connection is wanted but no network is up. Tor is not started until one is, and the block
    /// stays on meanwhile if the kill switch setting asks for it.
    /// </summary>
    WaitingForNetwork,

    /// <summary>Unpacking the runtime and starting Tor.</summary>
    Preparing,

    /// <summary>Tor is building its first circuits.</summary>
    Bootstrapping,

    /// <summary>Tor is ready; the TUN adapter is being created and the routes moved.</summary>
    EstablishingTunnel,

    Connected,

    Disconnecting,

    /// <summary>
    /// The session broke and is being started over. With the kill switch on, traffic stays blocked
    /// until the new session is up.
    /// </summary>
    Interrupted,

    Failed
}

public sealed record VpnStageStatus(
    BridgeMode Mode,
    bool IsFallback,
    bool IsTerminalStay,
    int StepNumber,
    int TotalSteps,
    DateTimeOffset? StepDeadlineUtc,
    DateTimeOffset? NextRetryUtc);

public sealed record VpnStatus(
    VpnState State,
    int BootstrapProgress,
    string? BootstrapSummary,
    ExitInfo? Exit,
    EntryInfo? Entry,
    string? Message,
    VpnStageStatus? Stage = null);

/// <summary>
/// Traffic Tor has carried this session, and how fast it is moving right now.
///
/// The totals come from Tor's own counters, so they include its protocol overhead rather than only
/// the payload an application sees. The rates are the change between two readings a second apart.
/// </summary>
public sealed record TrafficSnapshot(
    long TotalRead,
    long TotalWritten,
    double ReadPerSecond,
    double WritePerSecond)
{
    public static readonly TrafficSnapshot Empty = new(0, 0, 0, 0);
}

/// <summary>
/// Drives the whole session: Tor first, then the tunnel, then the exit check. Everything the user
/// interface shows comes from here.
///
/// A single supervisor loop owns the session for as long as a connection is wanted. It starts an
/// attempt, and whenever that attempt ends, for whatever reason, it tears it down and starts the
/// next one. Everything that used to restart the session on its own path now asks the supervisor
/// instead: the retry button, a child process exiting, the health check.
///
/// It is built this way because the separate paths fought each other. A retry pressed while Tor was
/// still bootstrapping cancelled the connect, and the connect's own cancellation handler took the
/// kill switch down before the retry put it back up, so for a moment the machine was online without
/// Tor. A disconnect pressed during the same bootstrap waited for the connect to finish, which with
/// no network it never did. With one owner, a restart cancels the attempt and the block is left
/// exactly as it was; only an explicit disconnect removes it.
/// </summary>
public sealed class VpnService : IAsyncDisposable
{
    const bool IsLogEnabled = true;
    private readonly JobObject _torJob = new();
    private readonly JobObject _singBoxJob = new();
    private readonly KillSwitchGuard _killSwitch = new();
    private readonly WindowsConnectivityGuard _connectivityGuard = new();
    private readonly InternetFirewall _firewall = new();
    private readonly NetworkWatcher _network;
    private readonly Lock _tunnelNamesGate = new();
    private readonly HashSet<string> _knownTunnelNames = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Serializes connect, disconnect and retry against each other.</summary>
    private readonly SemaphoreSlim _commandGate = new(1, 1);

    private readonly SemaphoreSlim _teardownGate = new(1, 1);

    /// <summary>Guards the attempt token and the reason it is being ended.</summary>
    private readonly Lock _attemptGate = new();
    private readonly Lock _stateGate = new();
    private readonly Lock _firewallGate = new();
    private int _suppressSettingsEffectDepth;

    private sealed class StageBudgetExpiredException(string message) : TimeoutException(message);

    /// <summary>True while the kill switch is holding traffic back after an unplanned drop.</summary>
    public bool TrafficBlocked => _killSwitch.IsArmed && State != VpnState.Connected;

    private volatile bool _wantConnected;
    private Task? _supervisor;
    private CancellationTokenSource? _attemptCts;
    private AttemptEnd _pendingEnd;
    private string? _pendingReason;

    /// <summary>Failed attempts in a row, which sets how long the supervisor waits before the next.</summary>
    private int _consecutiveFailures;

    /// <summary>
    /// Set once the current attempt has found a usable network and gone on to start Tor, so the
    /// network watcher reporting that same network's arrival a moment later does not start it over.
    /// </summary>
    private volatile bool _attemptHasNetwork;

    private TorRunner? _tor;
    private SingBoxRunner? _singBox;
    private Task? _statsTask;
    private Task? _verificationTask;
    private Task? _bridgeRefreshTask;
    private Binaries? ActiveBinaries;
    private CancellationTokenSource? _infrastructureCts;
    private Task? InfrastructureTask;
    private int _disposed;
    private volatile bool _explicitlyDisconnected;
    private volatile bool _lastKillSwitchPreference;

    private int _bootstrapProgress;
    private string? _bootstrapSummary;
    private ExitInfo? _exit;
    private EntryInfo? _entry;
    private string? _message;
    private VpnStageStatus? _stage;
    private volatile bool _connectedDuringAttempt;
    private volatile bool _torControlConnectedDuringAttempt;
    private volatile bool _torBootstrappedDuringAttempt;

    public VpnState State { get; private set; } = VpnState.Disconnected;

    public AppSettings Settings { get; }

    public long BytesRead { get; private set; }

    public long BytesWritten { get; private set; }

    public TrafficSnapshot Traffic { get; private set; } = TrafficSnapshot.Empty;

    public SessionEndpoints? Endpoints => _tor?.Endpoints;

    public event Action<VpnStatus>? StatusChanged;

    public event Action<TrafficSnapshot>? TrafficChanged;

    public VpnService(AppSettings settings)
    {
        Settings = settings;
        _lastKillSwitchPreference = settings.Values.KillSwitch;

        _network = new NetworkWatcher(GetActiveTunnelNames);
        _network.Changed += OnNetworkChanged;
        Settings.Changed += OnSettingsChanged;
    }

    private IReadOnlySet<string> GetActiveTunnelNames()
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            Settings.Values.TunInterfaceName
        };

        var singBox = _singBox;
        if (singBox is not null)
        {
            if (!string.IsNullOrWhiteSpace(singBox.ActiveInterfaceName))
            {
                result.Add(singBox.ActiveInterfaceName);
            }

            foreach (var name in singBox.SessionInterfaceNames)
            {
                result.Add(name);
            }
        }

        lock (_tunnelNamesGate)
        {
            foreach (var name in _knownTunnelNames)
            {
                result.Add(name);
            }
        }

        return result;
    }

    public VpnStatus CurrentStatus =>
        new(State, _bootstrapProgress, _bootstrapSummary, _exit, _entry, _message, _stage);

    /// <summary>
    /// Whether the user has asked for a connection and not yet asked to disconnect. While this is
    /// true the supervisor keeps working on a connection, whatever state the current attempt is in.
    /// </summary>
    public bool WantsConnection => _wantConnected;

    /// <summary>
    /// How an attempt is being ended. Ordered by precedence: a stop outranks a restart, and a restart
    /// outranks a failure, because what the user asked for is what counts.
    /// </summary>
    private enum AttemptEnd
    {
        None,

        /// <summary>Something went wrong on its own. The next attempt waits a little.</summary>
        Failure,

        /// <summary>Start over now: the retry button, or a change that makes the current attempt stale.</summary>
        Restart,

        /// <summary>Disconnect or exit. No next attempt.</summary>
        Stop
    }

    /// <summary>
    /// Blocks traffic straight away, before anything is connected, and leaves it blocked.
    ///
    /// Called at startup so the intended sequence works: open the application with the network
    /// down, bring the network up, and nothing reaches it until Tor is carrying the traffic.
    /// Arming only when connect is pressed left that whole window open, and a machine that joins a
    /// network before the user presses anything went out in the clear.
    /// </summary>
    public bool ArmStandbyBlock()
    {
        if (!Settings.Values.KillSwitch)
        {
            return false;
        }

        try
        {
            var binaries = ActiveBinaries ??= Binaries.Resolve();
            var tunnel = TunnelListPaths(Settings.Values, binaries);

            if (!_killSwitch.Arm(KillSwitchGuard.BuildPermitList(binaries, tunnel.Bypass), tunnel.KeepToTunnel))
            {
                Log("The kill switch could not be armed at startup; traffic is not being blocked", isRun: IsLogEnabled);
                return false;
            }

            SyncConnectivityGuard();
            Log("Traffic is blocked until Tor is connected", isRun: IsLogEnabled);
            RaiseStatus();
            return true;
        }
        catch (Exception ex)
        {
            Log("Arming the kill switch at startup failed", ex, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>
    /// Puts the internet lists in force as they are in the settings now. Called at startup, whether
    /// or not a connection is wanted, and whenever the lists change. Takes effect at once for new
    /// connections; nothing has to reconnect.
    /// </summary>
    public void ApplyInternetLists()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            lock (_firewallGate)
            {
                _firewall.Apply(Settings.Values.InternetLists, ActiveBinaries ??= Binaries.Resolve());
            }
        }
        catch (Exception ex)
        {
            Log("Applying the internet lists failed", ex, isRun: IsLogEnabled);
            throw;
        }
    }

    /// <summary>
    /// Asks for a connection. Returns as soon as the supervisor is running; the state changes report
    /// how it goes from there.
    /// </summary>
    /// <summary>
    /// Atomically applies an optional profile switch and connection request under <see cref="_commandGate"/>
    /// so secondary CLI activations (<c>--profile X --connect</c>) never race <see cref="OnSettingsChanged"/>
    /// against <see cref="ConnectAsync"/> and cause a double restart.
    /// </summary>
    public async Task SelectProfileAndConnectAsync(string? profile, bool connect)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _commandGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            var profileChanged = false;
            if (!string.IsNullOrWhiteSpace(profile) &&
                !string.Equals(Settings.ActiveProfileName, profile.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _suppressSettingsEffectDepth);
                try
                {
                    Settings.SelectProfile(profile);
                    profileChanged = true;
                }
                finally
                {
                    Interlocked.Decrement(ref _suppressSettingsEffectDepth);
                }
            }

            if (profileChanged)
            {
                try
                {
                    ApplyInternetLists();
                }
                catch
                {
                    // Already logged inside ApplyInternetLists.
                }

                var options = Settings.Values;
                _lastKillSwitchPreference = options.KillSwitch;
                if (_wantConnected || _killSwitch.IsArmed || options.KillSwitch || !_explicitlyDisconnected)
                {
                    if (options.KillSwitch)
                    {
                        _explicitlyDisconnected = false;
                    }

                    try
                    {
                        var binaries = ActiveBinaries ??= Binaries.Resolve();
                        ApplyKillSwitchSetting(binaries, TunnelListPaths(options, binaries), options);
                    }
                    catch (Exception ex)
                    {
                        Log("Applying updated kill switch rules during profile activation failed", ex, isRun: IsLogEnabled);
                    }
                }
            }

            if (connect)
            {
                if (_supervisor is { IsCompleted: false } && _wantConnected)
                {
                    if (profileChanged)
                    {
                        RequestRestart("Profile changed.");
                    }
                }
                else
                {
                    StartSupervisor();
                }
            }
            else if (profileChanged)
            {
                if (_wantConnected)
                {
                    RequestRestart("Profile changed.");
                }
                else
                {
                    RaiseStatus();
                }
            }
        }
        finally
        {
            _commandGate.Release();
        }
    }

    public async Task ConnectAsync()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _commandGate.WaitAsync().ConfigureAwait(false);

        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            StartSupervisor();
        }
        finally
        {
            _commandGate.Release();
        }
    }

    /// <summary>
    /// Stops whatever is happening and starts over from nothing: Tor, its bridges and the tunnel.
    /// Available in every state and as often as it is pressed. With the kill switch on, traffic stays
    /// blocked the whole time; with it off, nothing is blocked.
    /// </summary>
    public async Task RetryAsync()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _commandGate.WaitAsync().ConfigureAwait(false);

        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (_supervisor is { IsCompleted: false } && _wantConnected)
            {
                EndAttempt(AttemptEnd.Restart, "Restarting the connection.");
                return;
            }

            StartSupervisor();
        }
        finally
        {
            _commandGate.Release();
        }
    }

    /// <summary>
    /// Starts the session over if a connection is wanted. Used when something the running session was
    /// built from has changed, so that the change takes effect now instead of on the next connect.
    /// </summary>
    public void RequestRestart(string reason)
    {
        if (!_wantConnected)
        {
            return;
        }

        EndAttempt(AttemptEnd.Restart, reason);
    }

    /// <summary>Applies profile or reset changes to the firewall and restarts a wanted connection.</summary>
    /// <param name="reason">The setting change recorded with a connection restart.</param>
    public void ApplySettingsChanges(string reason) =>
        ApplySettingsChangesAsync(reason).GetAwaiter().GetResult();

    public async Task ApplySettingsChangesAsync(string reason)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _commandGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            var options = Settings.Values;
            var killSwitchTurnedOn = options.KillSwitch && !_lastKillSwitchPreference;
            _lastKillSwitchPreference = options.KillSwitch;

            if (_wantConnected || _killSwitch.IsArmed || killSwitchTurnedOn || !_explicitlyDisconnected)
            {
                if (killSwitchTurnedOn)
                {
                    _explicitlyDisconnected = false;
                }

                try
                {
                    var binaries = ActiveBinaries ??= Binaries.Resolve();
                    ApplyKillSwitchSetting(binaries, TunnelListPaths(options, binaries), options);
                }
                catch (Exception ex)
                {
                    Log("Applying updated kill switch rules failed", ex, isRun: IsLogEnabled);
                }
            }

            if (_wantConnected)
            {
                RequestRestart(reason);
            }
            else
            {
                RaiseStatus();
            }
        }
        finally
        {
            _commandGate.Release();
        }
    }

    public async Task DisconnectAsync()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _commandGate.WaitAsync().ConfigureAwait(false);

        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            _explicitlyDisconnected = true;
            if (!_wantConnected && _supervisor is null && State == VpnState.Disconnected && !_killSwitch.IsArmed)
            {
                return;
            }

            await StopSupervisorAsync().ConfigureAwait(false);

            // An explicit disconnect is the one case where the block comes off.
            _killSwitch.Disarm();
            SyncConnectivityGuard();
            _stage = null;
            SetState(VpnState.Disconnected, null);
        }
        catch (Exception ex)
        {
            _stage = null;
            Log("Disconnect failed", ex, isRun: IsLogEnabled);
            SetState(VpnState.Failed, ex.Message);
        }
        finally
        {
            _commandGate.Release();
        }
    }

    [ShowInUI(Min = 0, Max = 30, Order = 4)]
    public static TimeSpan NewIdentityDelay = TimeSpan.FromSeconds(3);

    /// <summary>Asks Tor for fresh circuits, then re-checks the exit address.</summary>
    public async Task<bool> NewIdentityAsync()
    {
        var control = _tor?.Control;
        if (control is not { IsConnected: true })
        {
            return false;
        }

        var token = CurrentAttemptToken();
        var ok = await control.NewIdentityAsync(token).ConfigureAwait(false);
        if (!ok)
        {
            return false;
        }

        Log("Requested a new circuit", isRun: IsLogEnabled);

        _exit = null;
        RaiseStatus();

        // Existing circuits are kept for connections already open, so the new exit only shows up
        // once a fresh circuit is built. A short pause avoids reporting the old address again.
        try
        {
            await Task.Delay(NewIdentityDelay, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return true;
        }

        await RefreshExitInfoAsync(token).ConfigureAwait(false);
        await RefreshEntryInfoAsync(token).ConfigureAwait(false);
        return true;
    }

    // ------------------------------------------------------------------ supervisor

    private void StartSupervisor()
    {
        _explicitlyDisconnected = false;
        _wantConnected = true;
        SyncConnectivityGuard();

        if (_supervisor is { IsCompleted: false })
        {
            return;
        }

        lock (_attemptGate)
        {
            _pendingEnd = AttemptEnd.None;
            _pendingReason = null;
        }

        _consecutiveFailures = 0;
        _supervisor = Task.Run(SuperviseAsync);
    }

    private async Task StopSupervisorAsync()
    {
        _wantConnected = false;

        var supervisor = _supervisor;

        if (supervisor is not null && !supervisor.IsCompleted)
        {
            SetState(VpnState.Disconnecting, null);
            EndAttempt(AttemptEnd.Stop, null);

            try
            {
                await supervisor.ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log("The connection supervisor failed while stopping", ex, isRun: IsLogEnabled);
            }
        }

        _supervisor = null;

        // Nothing should be left, but a supervisor that died on an unexpected exception may not have
        // reached its own teardown.
        await TearDownSessionAsync().ConfigureAwait(false);
    }

    private async Task SuperviseAsync()
    {
        var delay = TimeSpan.Zero;
        var stageIndex = 0;
        var inTerminalStay = false;
        var stageElapsed = TimeSpan.Zero;
        var stageLogged = false;
        var stageRetries = 0;
        var preControlFailuresOnStage = 0;
        var fullCycles = 0;

        void ResetChainToPrimary()
        {
            stageIndex = 0;
            inTerminalStay = false;
            stageElapsed = TimeSpan.Zero;
            stageLogged = false;
            stageRetries = 0;
            preControlFailuresOnStage = 0;
            fullCycles = 0;
            _consecutiveFailures = 0;
        }

        try
        {
            while (_wantConnected)
            {
                var token = BeginAttempt();
                string? message = null;
                _connectedDuringAttempt = false;
                _torControlConnectedDuringAttempt = false;
                _torBootstrappedDuringAttempt = false;

                var options = Settings.Values;
                var plan = BridgeProvider.BuildPlan(options);
                BridgeMode activeMode;
                TimeSpan? stageBudget = null;
                int stepNumber = 1;
                int totalSteps = plan.Stages.Count;
                bool isFallback = false;

                if (options.BridgeMode == BridgeMode.None)
                {
                    activeMode = BridgeMode.None;
                    stageBudget = plan.Stages[0].Timeout;
                }
                else if (inTerminalStay && plan.TerminalStayMode is { } stayMode)
                {
                    activeMode = stayMode;
                    isFallback = stayMode != options.BridgeMode;
                    stepNumber = totalSteps;
                }
                else
                {
                    inTerminalStay = false;
                    stageIndex = Math.Clamp(stageIndex, 0, plan.Stages.Count - 1);
                    var stage = plan.Stages[stageIndex];
                    activeMode = stage.Mode;
                    stageBudget = stage.Timeout;
                    stepNumber = stage.StepNumber;
                    totalSteps = stage.TotalSteps;
                    isFallback = !stage.IsPrimary;
                }

                try
                {
                    if (delay > TimeSpan.Zero)
                    {
                        var retryAt = DateTimeOffset.UtcNow + delay;
                        _stage = new VpnStageStatus(activeMode, isFallback, inTerminalStay, stepNumber, totalSteps, null, retryAt);
                        RaiseStatus();
                        Log($"Trying again in {delay.TotalSeconds:0} s (next mode: {activeMode}, step {stepNumber}/{totalSteps}, terminalStay={inTerminalStay})", isRun: IsLogEnabled);
                        await Task.Delay(delay, token).ConfigureAwait(false);
                    }

                    await RunSessionAsync(
                        options,
                        activeMode,
                        isFallback,
                        inTerminalStay,
                        stageRetries,
                        stepNumber,
                        totalSteps,
                        stageBudget,
                        stageElapsed,
                        () =>
                        {
                            if (!stageLogged)
                            {
                                stageLogged = true;
                                LogStageStart(activeMode, stepNumber, totalSteps, stageBudget);
                            }
                        },
                        consumed => stageElapsed += consumed,
                        token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    var (end, reason) = TakeAttemptEnd();

                    switch (end)
                    {
                        case AttemptEnd.Stop:
                            delay = TimeSpan.Zero;
                            break;

                        case AttemptEnd.Restart:
                            Log($"Starting the connection over from primary mode ({Settings.Values.BridgeMode}): {reason}", isRun: IsLogEnabled);
                            ResetChainToPrimary();
                            delay = TimeSpan.Zero;
                            message = reason;
                            break;

                        default:
                            message = reason ?? ex.Message;

                            if (reason is not null)
                            {
                                Log($"The session ended: {reason}", isRun: IsLogEnabled);
                            }
                            else
                            {
                                Log("The connection attempt failed", ex, isRun: IsLogEnabled);
                            }

                            // If a previously connected tunnel later broke, always return priority
                            // to the user's primary selection first.
                            if (_connectedDuringAttempt)
                            {
                                Log($"Active session dropped; returning priority to primary selection ({options.BridgeMode})", isRun: IsLogEnabled);
                                ResetChainToPrimary();
                                delay = StageSwitchDelay;
                                break;
                            }

                            if (_torControlConnectedDuringAttempt)
                            {
                                preControlFailuresOnStage = 0;
                            }

                            if (ex is PluggableTransportFailureException &&
                                ActiveBinaries?.Lyrebird.Source == BinarySource.SystemPath &&
                                File.Exists(AppPaths.BundledLyrebirdExe))
                            {
                                Log($"System PATH pluggable transport failed during {activeMode} bootstrap; retrying immediately with bundled transport without charging stage budget", isRun: IsLogEnabled);
                                delay = TimeSpan.Zero;
                                break;
                            }

                            _consecutiveFailures++;

                            // Local failures that happen EITHER after Tor reached 100% bootstrap OR
                            // before tor.exe even opened its local ControlPort (excluding genuine
                            // bridge/DoH/hosts stage blockers, and capped so persistent malformed-config
                            // errors still advance the fallback chain) are local host issues.
                            var isBridgeConfigOrDnsBlocker = ex is EmptyCustomBridgesException or HostsFileLockedException or BridgeDnsResolutionException or StageBudgetExpiredException;
                            var maxPreControlRetries = Math.Clamp(MaxConsecutivePreControlFailures, 1, 10);
                            var preControlCapReached = false;
                            if (!_torBootstrappedDuringAttempt && !_torControlConnectedDuringAttempt && !isBridgeConfigOrDnsBlocker)
                            {
                                preControlFailuresOnStage++;
                                preControlCapReached = preControlFailuresOnStage >= maxPreControlRetries;
                            }

                            if (_torBootstrappedDuringAttempt ||
                                (!_torControlConnectedDuringAttempt && !isBridgeConfigOrDnsBlocker && !preControlCapReached))
                            {
                                Log(
                                    _torBootstrappedDuringAttempt
                                        ? $"Tor reached 100% via {activeMode}, so the failure was local to tunnel setup rather than the bridge; resetting transient session state and keeping {activeMode}"
                                        : $"Tor failed locally before opening its control port ({ex.GetType().Name}, retry {preControlFailuresOnStage}/{maxPreControlRetries}); resetting transient Tor state without penalizing {activeMode} bridge stage",
                                    isRun: IsLogEnabled);
                                PurgeTransientSessionState(includeTorCache: !_torBootstrappedDuringAttempt || _consecutiveFailures >= 3);
                                stageElapsed = TimeSpan.Zero;
                                delay = BackoffFor(Math.Min(_consecutiveFailures, 3));
                                break;
                            }

                            stageRetries++;
                            if (stageRetries >= 2 && _bootstrapProgress == 0)
                            {
                                PurgeTransientSessionState(includeTorCache: true);
                            }

                            var forceImmediateStageAdvance = ex is EmptyCustomBridgesException or HostsFileLockedException or StageBudgetExpiredException || preControlCapReached;
                            if (forceImmediateStageAdvance)
                            {
                                preControlFailuresOnStage = 0;
                            }
                            var nextBackoff = BackoffFor(stageRetries);

                            if (inTerminalStay)
                            {
                                delay = nextBackoff;
                                break;
                            }

                            if (forceImmediateStageAdvance || stageBudget is { })
                            {
                                var budget = stageBudget ?? TimeSpan.Zero;
                                var remaining = forceImmediateStageAdvance
                                    ? TimeSpan.Zero
                                    : budget - stageElapsed;
                                if (forceImmediateStageAdvance || remaining <= nextBackoff + MinStageRemainingSlice)
                                {
                                    // Current step's active bridge time budget is exhausted — advance the conditional chain.
                                    stageElapsed = TimeSpan.Zero;
                                    stageLogged = false;
                                    preControlFailuresOnStage = 0;
                                    stageRetries = 0;

                                    if (stageIndex + 1 < plan.Stages.Count)
                                    {
                                        stageIndex++;
                                        var nextStage = plan.Stages[stageIndex];
                                        delay = StageSwitchDelay;
                                        Log(
                                            $"Fallback rule: {activeMode} did not connect within {budget.TotalSeconds:0}s; " +
                                            $"advancing to step {nextStage.StepNumber}/{nextStage.TotalSteps} ({nextStage.Mode}, budget {nextStage.Timeout.TotalSeconds:0}s)",
                                            isRun: IsLogEnabled);
                                    }
                                    else if (plan.TerminalStayMode is { } stay)
                                    {
                                        inTerminalStay = true;
                                        delay = StageSwitchDelay;
                                        Log(
                                            $"Fallback rule reached end action ({plan.EndAction}): staying on {stay} indefinitely with resilience backoff",
                                            isRun: IsLogEnabled);
                                    }
                                    else
                                    {
                                        inTerminalStay = false;
                                        stageIndex = 0;
                                        fullCycles++;
                                        PurgeTransientSessionState(includeTorCache: true);
                                        delay = BackoffFor(fullCycles);
                                        Log(
                                            $"Fallback rule reached end action ({plan.EndAction}): cleared transient caches and restarting VPN cycle #{fullCycles + 1} " +
                                            $"from primary mode ({options.BridgeMode}) in {delay.TotalSeconds:0}s",
                                            isRun: IsLogEnabled);
                                    }

                                    break;
                                }
                            }

                            delay = nextBackoff;
                            break;
                    }
                }

                // Whatever ended the attempt, everything it started goes now: the statistics loop,
                // the tunnel verification and the bridge refresh all hang off this token.
                CancelCurrentAttempt();
                try
                {
                    await TearDownSessionAsync().ConfigureAwait(false);
                }
                catch (Exception teardownEx)
                {
                    Log("Session teardown encountered an error; continuing supervisor recovery", teardownEx, isRun: IsLogEnabled);
                }

                ClearStaleFailureEnd();

                if (_wantConnected)
                {
                    var nextPlan = BridgeProvider.BuildPlan(Settings.Values);
                    var previewMode = Settings.Values.BridgeMode == BridgeMode.None
                        ? BridgeMode.None
                        : inTerminalStay && nextPlan.TerminalStayMode is { } s
                            ? s
                            : nextPlan.Stages[Math.Clamp(stageIndex, 0, nextPlan.Stages.Count - 1)].Mode;
                    var previewStep = inTerminalStay ? nextPlan.Stages.Count : Math.Clamp(stageIndex + 1, 1, nextPlan.Stages.Count);
                    var nextRetryUtc = delay > TimeSpan.Zero ? DateTimeOffset.UtcNow + delay : (DateTimeOffset?)null;
                    _stage = new VpnStageStatus(
                        previewMode,
                        previewMode != Settings.Values.BridgeMode,
                        inTerminalStay,
                        previewStep,
                        nextPlan.Stages.Count,
                        null,
                        nextRetryUtc);
                    SetState(VpnState.Interrupted, message);
                }
            }
        }
        catch (Exception ex)
        {
            Log("The connection supervisor stopped", ex, isRun: IsLogEnabled);
        }
        finally
        {
            lock (_attemptGate)
            {
                _attemptCts?.Dispose();
                _attemptCts = null;
            }
        }
    }

    private static void LogStageStart(BridgeMode mode, int stepNumber, int totalSteps, TimeSpan? budget)
    {
        Log(
            budget is { } b
                ? $"Fallback chain step {stepNumber}/{totalSteps}: trying {mode} (time budget {b.TotalSeconds:0}s)"
                : $"Connection step {stepNumber}/{totalSteps}: trying {mode}",
            isRun: IsLogEnabled);
    }

    private void ClearStaleFailureEnd()
    {
        lock (_attemptGate)
        {
            if (_pendingEnd == AttemptEnd.Failure)
            {
                _pendingEnd = AttemptEnd.None;
                _pendingReason = null;
            }
        }
    }

    private void PermitInfrastructurePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        _killSwitch.PermitProgram(path);
        _firewall.PermitProgram(path);
    }

    private void PermitAllInfrastructure(Binaries binaries)
    {
        foreach (var path in binaries.InfrastructurePaths)
        {
            PermitInfrastructurePath(path);
        }
    }

    [ShowInUI(Min = 0.5, Max = 600, UnitKey = nameof(Localization.Strings.AdvUnitSeconds), Order = 1)]
    public static double[] RetryBackoffSeconds = [2, 5, 10, 20, 30];

    [ShowInUI(Min = 0, Max = 60, Order = 2)]
    public static TimeSpan StageSwitchDelay = TimeSpan.FromSeconds(1);

    [ShowInUI(Min = 1, Max = 120, Order = 3)]
    public static TimeSpan MinStageRemainingSlice = TimeSpan.FromSeconds(4);

    /// <summary>Standard resilience backoff between retries of the same stage or full chain cycles.</summary>
    private static TimeSpan BackoffFor(int failures)
    {
        var steps = RetryBackoffSeconds;
        if (steps is not { Length: > 0 })
        {
            return TimeSpan.FromSeconds(2);
        }

        var index = Math.Clamp(failures - 1, 0, steps.Length - 1);
        return TimeSpan.FromSeconds(Math.Max(0, steps[index]));
    }

    private CancellationToken BeginAttempt()
    {
        lock (_attemptGate)
        {
            _attemptHasNetwork = false;
            _attemptCts?.Dispose();
            _attemptCts = new CancellationTokenSource();

            // A restart asked for while the previous attempt was being torn down cancelled a token
            // nobody was listening to any more. Honouring it here keeps it from being lost.
            if (_pendingEnd != AttemptEnd.None)
            {
                _attemptCts.Cancel();
            }

            return _attemptCts.Token;
        }
    }

    private void EndAttempt(AttemptEnd end, string? reason)
    {
        CancellationTokenSource? attempt;

        lock (_attemptGate)
        {
            if (end >= _pendingEnd)
            {
                _pendingEnd = end;
                _pendingReason = reason;
            }

            attempt = _attemptCts;
        }

        try
        {
            attempt?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // The attempt ended in between; BeginAttempt picks the pending end up instead.
        }
    }

    private (AttemptEnd End, string? Reason) TakeAttemptEnd()
    {
        lock (_attemptGate)
        {
            var result = (_pendingEnd, _pendingReason);
            _pendingEnd = AttemptEnd.None;
            _pendingReason = null;
            return result;
        }
    }

    private void CancelCurrentAttempt()
    {
        CancellationTokenSource? attempt;

        lock (_attemptGate)
        {
            attempt = _attemptCts;
        }

        try
        {
            attempt?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already gone, which is what was wanted.
        }
    }

    private CancellationToken CurrentAttemptToken()
    {
        lock (_attemptGate)
        {
            try
            {
                return _attemptCts?.Token ?? CancellationToken.None;
            }
            catch (ObjectDisposedException)
            {
                return CancellationToken.None;
            }
        }
    }

    // ------------------------------------------------------------------ one attempt

    /// <summary>
    /// Brings a session up and keeps it running until it stops carrying traffic, in which case it
    /// throws, or until the attempt is cancelled.
    /// </summary>
    private async Task RunSessionAsync(
        SettingsValues options,
        BridgeMode activeMode,
        bool isFallback,
        bool isTerminalStay,
        int stageRetries,
        int stepNumber,
        int totalSteps,
        TimeSpan? stageBudget,
        TimeSpan priorStageElapsed,
        Action logStageStartOnce,
        Action<TimeSpan> recordStageElapsed,
        CancellationToken token)
    {
        _exit = null;
        _bootstrapProgress = 0;
        _bootstrapSummary = null;
        _stage = new VpnStageStatus(activeMode, isFallback, isTerminalStay, stepNumber, totalSteps, null, null);
        SetState(VpnState.Preparing, null);

        ChildProcessRegistry.KillLeftovers();

        // Resolved per attempt so a tool installed or updated since the last session is used.
        var binaries = ActiveBinaries = Binaries.Resolve();
        binaries.InfrastructurePathRegistered = PermitInfrastructurePath;
        foreach (var line in binaries.Describe())
        {
            Log(line, isRun: IsLogEnabled);
        }

        lock (_firewallGate)
        {
            _firewall.Apply(Settings.Values.InternetLists, binaries);
        }
        var tunnel = TunnelListPaths(options, binaries);
        Log(ProgramListRules.Describe("Tunnel lists", options.TunnelLists), isRun: IsLogEnabled);

        foreach (var path in tunnel.Paths)
        {
            Log($"    {path}", isRun: IsLogEnabled);
        }

        ApplyKillSwitchSetting(binaries, tunnel, options);
        PermitAllInfrastructure(binaries);

        await WaitForNetworkAsync(token).ConfigureAwait(false);

        // Measure only active bridge/network time (excluding inter-attempt backoff, teardown, and offline waits).
        DateTimeOffset? stepDeadlineUtc = null;
        TimeSpan? remainingBudget = null;
        if (stageBudget is { } budget)
        {
            logStageStartOnce();
            var remaining = budget - priorStageElapsed;
            if (remaining <= TimeSpan.FromSeconds(1))
            {
                throw new StageBudgetExpiredException($"Step time budget ({budget.TotalSeconds:0}s) for {activeMode} expired.");
            }

            remainingBudget = remaining;
            stepDeadlineUtc = DateTimeOffset.UtcNow + remaining;
        }

        _stage = new VpnStageStatus(activeMode, isFallback, isTerminalStay, stepNumber, totalSteps, stepDeadlineUtc, null);

        var torRunner = new TorRunner(_torJob);
        _tor = torRunner;
        torRunner.BootstrapChanged += OnBootstrapChanged;
        torRunner.Exited += code => OnTorExited(torRunner, token, code);
        // Both need the real executables a launcher on PATH starts, not just the launcher itself.
        torRunner.ProcessStarted = async pid =>
        {
            PermitAllInfrastructure(binaries);
            var prevCts = Interlocked.Exchange(ref _infrastructureCts, CancellationTokenSource.CreateLinkedTokenSource(token));
            var prevTask = Interlocked.Exchange(ref InfrastructureTask, null);
            if (prevCts is not null)
            {
                try { await prevCts.CancelAsync().ConfigureAwait(false); } catch { }
                if (prevTask is not null)
                {
                    await ObserveAsync(prevTask).ConfigureAwait(false);
                }
                prevCts.Dispose();
            }

            var currentCts = _infrastructureCts;
            if (currentCts is not null)
            {
                InfrastructureTask = RunSafelyAsync(
                    inner => DiscoverInfrastructureAsync(binaries, pid, inner),
                    currentCts.Token,
                    operationName: nameof(DiscoverInfrastructureAsync));
            }
        };

        SessionEndpoints endpoints;
        SetState(VpnState.Bootstrapping, null);
        var effectiveFallbackAttempt = isFallback ? Math.Max(1, stageRetries) : stageRetries;

        // Allow local tor.exe startup + PATH fallback enough headroom to open ControlPort even when
        // a bridge stage's network budget is tight (e.g. 25s Custom budget vs 30s ControlPortTimeout).
        using (var localStartupCts = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            if (remainingBudget is { } rw)
            {
                var startupFloor = TorRunner.ControlPortTimeout + TimeSpan.FromSeconds(10);
                localStartupCts.CancelAfter(rw > startupFloor ? rw : startupFloor);
            }

            var preStartWatch = Stopwatch.StartNew();
            try
            {
                await torRunner.StartAsync(
                    options,
                    binaries,
                    localStartupCts.Token,
                    fallbackAttempt: effectiveFallbackAttempt,
                    explicitMode: activeMode,
                    dohLookupBudget: remainingBudget).ConfigureAwait(false);
            }
            catch (BridgeDnsResolutionException)
            {
                recordStageElapsed(preStartWatch.Elapsed);
                throw;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && localStartupCts.IsCancellationRequested)
            {
                throw new TimeoutException($"Starting local Tor process for {activeMode} timed out.");
            }
        }

        _torControlConnectedDuringAttempt = torRunner.ControlPortAuthenticated;
        PermitAllInfrastructure(binaries);

        var bootstrapWatch = Stopwatch.StartNew();
        using (var connectBudgetCts = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            if (remainingBudget is { } connectWindow)
            {
                connectBudgetCts.CancelAfter(connectWindow);
                _stage = new VpnStageStatus(
                    activeMode,
                    isFallback,
                    isTerminalStay,
                    stepNumber,
                    totalSteps,
                    DateTimeOffset.UtcNow + connectWindow,
                    null);
                RaiseStatus();
            }

            try
            {
                await WaitForBootstrapAsync(torRunner, connectBudgetCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && connectBudgetCts.IsCancellationRequested)
            {
                throw new TimeoutException(
                    $"Connecting via {activeMode} exceeded its {stageBudget?.TotalSeconds:0}s step time limit (stuck at {_bootstrapProgress}%).");
            }
            finally
            {
                recordStageElapsed(bootstrapWatch.Elapsed);
            }
        }

        _torBootstrappedDuringAttempt = true;
        Log($"Tor finished bootstrapping via {activeMode}", isRun: IsLogEnabled);

        endpoints = torRunner.Endpoints
            ?? throw new InvalidOperationException("Tor started without resolving its ports.");

        if (torRunner.ProcessId is int activeTorPid)
        {
            _ = binaries.DiscoverProcessImages(activeTorPid, _torJob);
        }

        SetState(VpnState.EstablishingTunnel, null);

        // Read the machine's resolvers and physical route before the TUN takes over, otherwise the
        // answer is the tunnel's own address.
        var excludedTunnels = GetActiveTunnelNames();
        var upstreamDns = NetworkProbe.GetUpstreamDnsServers(options.TunInterfaceName, excludedTunnels);
        var defaultInterface = NetworkProbe.GetDefaultInterfaceName(options.TunInterfaceName, excludedTunnels);
        Log(
            $"Upstream DNS: [{string.Join(", ", upstreamDns)}] -> DoH direct={EncryptedDns.SelectDirectResolver(upstreamDns)}, " +
            $"tor={EncryptedDns.SelectTorResolver(upstreamDns)}",
            isRun: IsLogEnabled);
        Log($"Default interface before the tunnel: {defaultInterface ?? "unknown"}", isRun: IsLogEnabled);

        var singBoxRunner = new SingBoxRunner(_singBoxJob)
        {
            BinariesUpdated = updated =>
            {
                ActiveBinaries = updated;
                PermitAllInfrastructure(updated);
            }
        };
        _singBox = singBoxRunner;
        singBoxRunner.Exited += code => OnSingBoxExited(singBoxRunner, token, code);
        await singBoxRunner.StartAsync(options, binaries, endpoints, upstreamDns, defaultInterface, token).ConfigureAwait(false);

        var activeTunName = _singBox.ActiveInterfaceName ?? options.TunInterfaceName;
        lock (_tunnelNamesGate)
        {
            _knownTunnelNames.Add(activeTunName);
            foreach (var n in _singBox.SessionInterfaceNames)
            {
                _knownTunnelNames.Add(n);
            }
        }

        // Let traffic out again, but only through the tunnel adapter.
        if (_killSwitch.IsArmed)
        {
            var index = NetworkProbe.GetInterfaceIndex(activeTunName);
            if (index is null)
            {
                throw new InvalidOperationException(
                    $"The tunnel adapter {activeTunName} has no interface index, so the kill switch " +
                    "cannot be opened for it. Traffic would stay blocked.");
            }

            if (!_killSwitch.OpenTunnel(index.Value)) throw new IOException("Opening the tunnel permission failed; traffic remains blocked.");
        }

        token.ThrowIfCancellationRequested();

        _connectedDuringAttempt = true;
        _consecutiveFailures = 0;
        _stage = new VpnStageStatus(activeMode, isFallback, isTerminalStay, stepNumber, totalSteps, null, null);
        SetState(VpnState.Connected, null);

        StartStatsLoop(token);
        _verificationTask = RunSafelyAsync(
            inner => VerifyTunnelAsync(endpoints, inner),
            token,
            operationName: nameof(VerifyTunnelAsync));

        // Now that there is a connection, the bridge list can be refreshed from inside it. It
        // is never fetched before this point, because doing so would name the Tor Project on an
        // unprotected connection, which is what a bridge exists to avoid.
        _bridgeRefreshTask = RunSafelyAsync(
            inner => BridgeProvider.RefreshThroughTorAsync(options, endpoints.SocksPort, inner),
            token,
            operationName: nameof(BridgeProvider.RefreshThroughTorAsync));

        await MonitorHealthAsync(token).ConfigureAwait(false);
    }

    /// <summary>
    /// Waits for Tor to finish bootstrapping, and gives up on an attempt that has stopped moving so
    /// the supervisor can start a fresh one.
    ///
    /// A bridge that fails is retried on Tor's own schedule, which is far slower than a person
    /// waiting at a low percentage. A fresh Tor tries every bridge again straight away.
    /// </summary>
    private async Task WaitForBootstrapAsync(TorRunner tor, CancellationToken token)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token);

        var bootstrap = tor.WaitForBootstrapAsync(linked.Token);
        var watchdog = WatchForStallAsync(tor, linked.Token);
        Task? first = null;

        try
        {
            first = await Task.WhenAny(bootstrap, watchdog).ConfigureAwait(false);
            await first.ConfigureAwait(false);
        }
        finally
        {
            await linked.CancelAsync().ConfigureAwait(false);

            // The one that finished first has already been awaited above; the other is only
            // unwinding from the cancellation and is awaited so its outcome is not left unobserved.
            await ObserveAsync(first == bootstrap ? watchdog : bootstrap).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Throws when, with a network up, Tor has neither advanced its bootstrap nor read any data for
    /// longer than its transport normally needs.
    ///
    /// Both are judged together because either alone misleads. The percentage can stand still for a
    /// long time while a consensus downloads over a slow bridge, and the byte counter stays at zero
    /// while snowflake is still finding a peer. Only when both have been still for the whole
    /// allowance is the attempt really going nowhere.
    /// </summary>
    [ShowInUI(Min = 1, Max = 60, Order = 5)]
    public static TimeSpan StallPollInterval = TimeSpan.FromSeconds(5);

    private async Task WatchForStallAsync(TorRunner tor, CancellationToken token)
    {
        var allowance = StallAllowance(tor.BridgeLines);
        var lastProgress = _bootstrapProgress;
        var lastRead = -1L;
        var stillSince = DateTime.UtcNow;

        while (true)
        {
            await Task.Delay(StallPollInterval, token).ConfigureAwait(false);

            var progress = _bootstrapProgress;
            var read = await ReadBytesReceivedAsync(tor, token).ConfigureAwait(false);

            if (read >= 0 && lastRead < 0)
            {
                // The first reading is only where counting starts from.
                lastRead = read;
            }

            var moved = progress != lastProgress ||
                        (read >= 0 && read - lastRead >= StallByteThreshold);

            if (moved)
            {
                lastProgress = progress;
                lastRead = Math.Max(lastRead, read);
                stillSince = DateTime.UtcNow;
                continue;
            }

            // Without a network there is nothing to judge. The network watcher starts the attempt
            // over when one appears.
            if (!_network.HasUsableNetwork)
            {
                stillSince = DateTime.UtcNow;
                continue;
            }

            var still = DateTime.UtcNow - stillSince;

            if (still >= allowance)
            {
                throw new TimeoutException(
                    $"Tor made no progress for {still.TotalSeconds:0} seconds, stuck at {progress}%.");
            }
        }
    }

    /// <summary>A few kilobytes: less than that can be a handshake that went nowhere.</summary>
    [ShowInUI(Min = 128, Max = 1048576, UnitKey = nameof(Localization.Strings.AdvUnitBytes), Order = 6)]
    public static long StallByteThreshold = 2048;

    [ShowInUI(Min = 5, Max = 600, Order = 7)]
    public static TimeSpan DefaultStallAllowance = TimeSpan.FromSeconds(30);

    [ShowInUI(Min = 5, Max = 600, Order = 8)]
    public static TimeSpan MeekStallAllowance = TimeSpan.FromSeconds(45);

    [ShowInUI(Min = 10, Max = 600, Order = 9)]
    public static TimeSpan SnowflakeStallAllowance = TimeSpan.FromSeconds(90);

    /// <summary>
    /// How long an attempt may stand still before it is started over. Snowflake has to find a
    /// volunteer peer through its broker before Tor sees any data, which can take a while; meek goes
    /// through a content delivery network and is quicker; a relay or an obfs4 bridge either answers
    /// within seconds or not at all.
    /// </summary>
    public static TimeSpan StallAllowance(IReadOnlyList<string> lines)
    {
        if (lines.Any(static line => BridgeProvider.StripBridgeDirective(line).StartsWith("snowflake", StringComparison.OrdinalIgnoreCase)))
        {
            return SnowflakeStallAllowance;
        }

        if (lines.Any(static line => BridgeProvider.StripBridgeDirective(line).StartsWith("meek", StringComparison.OrdinalIgnoreCase)))
        {
            return MeekStallAllowance;
        }

        return DefaultStallAllowance;
    }

    /// <summary>Bytes Tor has read so far, or -1 while that cannot be asked yet.</summary>
    private static async Task<long> ReadBytesReceivedAsync(TorRunner tor, CancellationToken token)
    {
        var control = tor.Control;
        if (control is not { IsConnected: true })
        {
            return -1;
        }

        var value = await control.GetInfoAsync("traffic/read", token).ConfigureAwait(false);

        return long.TryParse(value, System.Globalization.NumberStyles.Integer,
            System.Globalization.CultureInfo.InvariantCulture, out var bytes)
            ? bytes
            : -1;
    }

    private static async Task ObserveAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Cancelled on purpose.
        }
        catch (Exception ex)
        {
            Log($"A task that was no longer needed ended with {ex.GetType().Name}: {ex.Message}", isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Holds the attempt until a network is up.
    ///
    /// Starting Tor with no network only produces failures that Tor then takes its time to retry,
    /// which is how a session started with the Wi-Fi off stayed stuck after the Wi-Fi came up. The
    /// network watcher starts the attempt over the moment a network settles; the poll here is only a
    /// backstop in case that event never arrives.
    /// </summary>
    [ShowInUI(Min = 1, Max = 60, Order = 10)]
    public static TimeSpan NetworkWaitPollInterval = TimeSpan.FromSeconds(5);

    private async Task WaitForNetworkAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();

        if (_network.HasUsableNetwork)
        {
            _attemptHasNetwork = true;
            return;
        }

        Log("No network is up; waiting for one before starting Tor", isRun: IsLogEnabled);
        SetState(VpnState.WaitingForNetwork, null);

        while (!_network.HasUsableNetwork)
        {
            await Task.Delay(NetworkWaitPollInterval, token).ConfigureAwait(false);
        }

        _attemptHasNetwork = true;
        Log("A network is up", isRun: IsLogEnabled);
        SetState(VpnState.Preparing, null);
    }

    /// <summary>
    /// Starts the session over whenever the real network settles into a different shape: a network
    /// arriving, leaving, or coming back after a drop. Whatever Tor had open on the old one is gone
    /// either way, and a fresh start reaches the bridges immediately instead of on Tor's retry
    /// schedule.
    /// </summary>
    private void OnNetworkChanged(bool usable, bool lost)
    {
        if (!_wantConnected)
        {
            return;
        }

        // A network that only arrived, while the attempt has already found it and started Tor on
        // it, needs nothing more. On 14.09.2026 the Wi-Fi reconnected by itself, the attempt saw it
        // on its next check and started Tor, and five seconds later the watcher's report of that same
        // arrival killed the new Tor before its control connection existed.
        if (usable && !lost && _attemptHasNetwork)
        {
            Log("The network arrived; the current attempt is already using it", isRun: IsLogEnabled);
            return;
        }

        EndAttempt(AttemptEnd.Restart, usable ? "The network changed." : "The network went away.");
    }

    /// <summary>
    /// Puts the block on when the setting asks for it, and takes a block that is no longer wanted
    /// back off. Checked at the start of every attempt, so changing the setting takes effect the next
    /// time the session starts over.
    /// </summary>
    private void ApplyKillSwitchSetting(Binaries binaries, TunnelPaths tunnel, SettingsValues? options = null)
    {
        if ((options ?? Settings.Values).KillSwitch)
        {
            // The block goes on before Tor even starts. Everything that belongs to Tor is cut off
            // from here until the tunnel is up, and stays cut off if it later drops: with the black
            // list that is every program except the listed ones, with the white list only the
            // listed ones. A block already in place for different lists is rebuilt.
            if (!_killSwitch.Arm(KillSwitchGuard.BuildPermitList(binaries, tunnel.Bypass), tunnel.KeepToTunnel))
            {
                throw new IOException("The requested traffic protection could not be installed.");
            }

            SyncConnectivityGuard();
            return;
        }

        if (_killSwitch.IsArmed)
        {
            Log("The kill switch setting is off; removing the block", isRun: IsLogEnabled);
            _killSwitch.Disarm();
        }

        SyncConnectivityGuard();
    }

    private void SyncConnectivityGuard()
    {
        if (_wantConnected || _killSwitch.IsArmed)
        {
            _connectivityGuard.Engage();
        }
        else
        {
            _connectivityGuard.Release();
        }
    }

    /// <summary>The tunnel list in force, as each enforcing part needs it.</summary>
    /// <param name="Paths">Every spelling of the listed programs, for the routing rules.</param>
    /// <param name="Bypass">The programs the kill switch has to let out directly: the black list.</param>
    /// <param name="KeepToTunnel">
    /// The programs the kill switch keeps to the tunnel instead of blocking everything: the white
    /// list. Null when every program belongs to the tunnel.
    /// </param>
    private sealed record TunnelPaths(
        IReadOnlyList<string> Paths,
        IReadOnlyList<string> Bypass,
        IReadOnlyList<string>? KeepToTunnel);

    private static TunnelPaths TunnelListPaths(SettingsValues settings, Binaries binaries)
    {
        var policy = new NetworkPolicy(settings, binaries);
        return new(policy.TunnelPaths, policy.DirectPaths, policy.TunnelOnlyPaths);
    }

    [ShowInUI(Min = 1, Max = 60, Order = 21)]
    public static TimeSpan DiscoveryFastWindow = TimeSpan.FromSeconds(5);

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 50, Max = 5000, Order = 22)]
    public static TimeSpan DiscoveryFastPollInterval = TimeSpan.FromMilliseconds(200);

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 200, Max = 10000, Order = 23)]
    public static TimeSpan DiscoverySlowPollInterval = TimeSpan.FromMilliseconds(1000);

    /// <summary>Discovers launcher children once and publishes the same exact images to every consumer.</summary>
    /// <param name="binaries">The authority associated with this session's verified tools.</param>
    /// <param name="rootProcessId">The process started in this session's Windows job.</param>
    /// <param name="cancellationToken">Cancellation of this connection attempt.</param>
    /// <returns>Completion after launcher children have had time to register.</returns>
    async Task DiscoverInfrastructureAsync(Binaries binaries, int rootProcessId, CancellationToken cancellationToken)
    {
        var timer = Stopwatch.StartNew();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _ = binaries.DiscoverProcessImages(rootProcessId, _torJob);
            foreach (var path in ProcessTree.GetImagePaths(rootProcessId, _torJob.Contains))
            {
                PermitInfrastructurePath(path);
            }
            await Task.Delay(timer.Elapsed < DiscoveryFastWindow ? DiscoveryFastPollInterval : DiscoverySlowPollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Watches a live session and returns control to the supervisor, by throwing, the moment it
    /// stops carrying traffic.
    ///
    /// Without this the application reported Connected for as long as it was left alone. On one run
    /// the underlying network went away four minutes after connecting; Tor could no longer reach a
    /// single relay, and the session sat there showing green for four hours and forty minutes while
    /// nothing worked. Tor knows whether it has a usable circuit, so it is asked.
    /// </summary>
    [ShowInUI(Min = 2, Max = 300, Order = 11)]
    public static TimeSpan HealthCheckInterval = TimeSpan.FromSeconds(15);

    private async Task MonitorHealthAsync(CancellationToken cancellationToken)
    {
        var consecutiveFailures = 0;

        while (true)
        {
            await Task.Delay(HealthCheckInterval, cancellationToken).ConfigureAwait(false);

            // Asking Tor is not enough on its own. When the machine loses its address the adapter
            // stays up, Tor keeps reporting an established circuit from the ones it already had, and
            // the session sits there green while nothing reaches the network. sing-box notices
            // immediately, because every connection it tries to open has nowhere to go, so its
            // complaint is counted and treated as the failure it is.
            var routeFailures = _singBox?.TakeRouteFailures() ?? 0;

            if (routeFailures >= RouteFailuresBeforeGivingUp)
            {
                throw new InvalidOperationException(
                    $"The tunnel has no way out to the network ({routeFailures} failed connection(s) " +
                    "in the last fifteen seconds).");
            }

            var control = _tor?.Control;

            var healthy = control is { IsConnected: true } &&
                          await control.GetInfoAsync("status/circuit-established", cancellationToken)
                              .ConfigureAwait(false) == "1";

            if (healthy)
            {
                if (consecutiveFailures > 0)
                {
                    Log("Tor has a usable circuit again", isRun: IsLogEnabled);
                }

                consecutiveFailures = 0;
                continue;
            }

            consecutiveFailures++;
            Log($"Tor reports no usable circuit ({consecutiveFailures} check(s) in a row)", isRun: IsLogEnabled);

            if (consecutiveFailures >= HealthFailuresBeforeGivingUp)
            {
                throw new InvalidOperationException("The connection stopped carrying traffic.");
            }
        }
    }

    /// <summary>Three checks fifteen seconds apart, so a brief hiccup is not treated as a failure.</summary>
    [ShowInUI(Min = 1, Max = 50, Order = 12)]
    public static int HealthFailuresBeforeGivingUp = 3;

    /// <summary>
    /// A single relay that cannot be reached is normal and produces one of these. A machine with no
    /// route produces hundreds a minute, so the line between the two is not a fine one.
    /// </summary>
    [ShowInUI(Min = 1, Max = 500, Order = 13)]
    public static int RouteFailuresBeforeGivingUp = 10;

    /// <summary>
    /// Confirms that traffic really is flowing through the tunnel, and explains it when it is not.
    ///
    /// Two requests are made. The first goes to Tor's SOCKS port directly, which does not touch the
    /// tunnel; the second goes out with no proxy at all, so it travels the machine's default route
    /// and therefore the tunnel. If the first succeeds and the second does not, Tor is fine and
    /// something below routing is dropping the tunnel's packets, which in practice is another VPN
    /// client's kill switch.
    /// </summary>
    private async Task VerifyTunnelAsync(SessionEndpoints endpoints, CancellationToken cancellationToken)
    {
        try
        {
            await RefreshExitInfoAsync(cancellationToken).ConfigureAwait(false);
            await RefreshEntryInfoAsync(cancellationToken).ConfigureAwait(false);

            // In Tunnel Whitelist mode, this host process itself routes via direct-out rather than
            // tor-out, so Tor SOCKS reachability (_exit != null) is the authoritative tunnel check.
            if (Settings.Values.TunnelLists.Mode == ProgramListMode.Whitelist)
            {
                if (_exit is not null)
                {
                    Log("Verified: Tor SOCKS exit confirmed for tunnel whitelist session", isRun: IsLogEnabled);
                    return;
                }

                SetConnectedMessage(TunnelUnverifiedMessage, cancellationToken);
                return;
            }

            var throughTunnel = await ReachableWithoutProxyAsync(cancellationToken).ConfigureAwait(false);
            if (throughTunnel)
            {
                Log("Verified: traffic with no proxy configured reaches the internet through the tunnel", isRun: IsLogEnabled);
                return;
            }

            if (_exit is null)
            {
                Log("Neither the direct path nor Tor's SOCKS port could reach the internet yet", isRun: IsLogEnabled);
                SetConnectedMessage(TunnelUnverifiedMessage, cancellationToken);
                return;
            }

            // Tor works, the tunnel does not: something is filtering below the routing layer.
            var cause = ConflictDetector.DescribeLikelyCause(
                _singBox?.ActiveInterfaceName ?? Settings.Values.TunInterfaceName,
                GetActiveTunnelNames());

            Log("Tor is reachable through its SOCKS port, but traffic sent through the tunnel is not getting out.", isRun: IsLogEnabled);
            if (cause is not null)
            {
                Log(cause, isRun: IsLogEnabled);
            }

            SetConnectedMessage(cause ?? TunnelBlockedMessage, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // The session ended while verifying.
        }
        catch (Exception ex)
        {
            Log("Verifying the tunnel failed", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Attaches a warning to the Connected state, unless the session has already moved on. The
    /// verification runs in the background, and reporting Connected over a session that is being
    /// torn down would put a green light on a tunnel that no longer exists.
    /// </summary>
    private void SetConnectedMessage(string message, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return;
        }

        lock (_stateGate)
        {
            if (cancellationToken.IsCancellationRequested || State != VpnState.Connected)
            {
                return;
            }

            State = VpnState.Connected;
            _message = message;
        }

        RaiseStatus();
        Log($"State: Connected ({message})", isRun: IsLogEnabled);
    }

    private const string TunnelUnverifiedMessage =
        "The tunnel is up but nothing has been able to reach the internet through it yet.";

    private const string TunnelBlockedMessage =
        "Tor is working, but traffic sent through the tunnel is being dropped before it leaves the machine. " +
        "Another security product is filtering it.";

    [ShowInUI(Order = 14)]
    public static string[] TunnelProbeUrls = ["https://9.9.9.9/", "https://1.1.1.1/"];

    [ShowInUI(Min = 1, Max = 10, Order = 15)]
    public static int TunnelProbeAttempts = 3;

    [ShowInUI(Min = 2, Max = 120, Order = 16)]
    public static TimeSpan TunnelProbeConnectTimeout = TimeSpan.FromSeconds(15);

    [ShowInUI(Min = 3, Max = 180, Order = 17)]
    public static TimeSpan TunnelProbeRequestTimeout = TimeSpan.FromSeconds(30);

    [ShowInUI(Min = 0.5, Max = 60, Order = 18)]
    public static TimeSpan TunnelProbeRetryDelay = TimeSpan.FromSeconds(4);

    private static async Task<bool> ReachableWithoutProxyAsync(CancellationToken cancellationToken)
    {
        // Addressed by IP so a broken resolver cannot be mistaken for a blocked tunnel. Quad9
        // (9.9.9.9) and Cloudflare (1.1.1.1) both answer TLS by numeric IP from Tor exits.
        var probeUrls = TunnelProbeUrls is { Length: > 0 } configured ? configured : [$"https://{EncryptedDns.PrimaryQuad9Ipv4}/"];
        var attempts = Math.Max(1, TunnelProbeAttempts);
        for (var attempt = 0; attempt < attempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var url = probeUrls[attempt % probeUrls.Length];

            try
            {
                using var handler = new SocketsHttpHandler
                {
                    UseProxy = false,
                    AllowAutoRedirect = false,
                    ConnectTimeout = TunnelProbeConnectTimeout
                };
                using var http = new HttpClient(handler) { Timeout = TunnelProbeRequestTimeout };
                http.DefaultRequestHeaders.UserAgent.ParseAdd(AppConstants.NeutralHttpUserAgent);

                using var response = await http.GetAsync(url, cancellationToken).ConfigureAwait(false);
                if ((int)response.StatusCode < 500)
                {
                    return true;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                Log($"Tunnel verification attempt {attempt + 1} failed: {ex.GetType().Name}: {ex.Message}", isRun: IsLogEnabled);
            }

            if (attempt + 1 < attempts)
            {
                await Task.Delay(TunnelProbeRetryDelay, cancellationToken).ConfigureAwait(false);
            }
        }

        return false;
    }

    public async Task RefreshExitInfoAsync(CancellationToken cancellationToken)
    {
        var endpoints = _tor?.Endpoints;
        if (endpoints is null)
        {
            return;
        }

        try
        {
            var info = await ExitIpChecker.QueryAsync(endpoints.SocksPort, _tor?.Control, cancellationToken)
                .ConfigureAwait(false);

            if (info is not null && !cancellationToken.IsCancellationRequested)
            {
                _exit = info;
                RaiseStatus();
            }
        }
        catch (OperationCanceledException)
        {
            // The session ended while the check was in flight.
        }
        catch (Exception ex)
        {
            Log("Refreshing the exit address failed", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>Asks Tor where its circuits enter the network and puts that on the status.</summary>
    private async Task RefreshEntryInfoAsync(CancellationToken cancellationToken)
    {
        var tor = _tor;
        var control = tor?.Control;

        if (tor is null || control is not { IsConnected: true })
        {
            return;
        }

        try
        {
            var entry = await EntryNodeChecker.QueryAsync(control, tor.BridgeLines, cancellationToken).ConfigureAwait(false);

            if (entry is null || cancellationToken.IsCancellationRequested)
            {
                return;
            }

            _entry = entry;
            Log($"Entry address {entry.Address}{(entry.CountryCode is null ? string.Empty : $" ({entry.CountryCode})")}", isRun: IsLogEnabled);
            RaiseStatus();
        }
        catch (OperationCanceledException)
        {
            // The session ended while asking.
        }
        catch (Exception ex)
        {
            Log("Reading the entry address failed", ex, isRun: IsLogEnabled);
        }
    }

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 200, Max = 10000, Order = 19)]
    public static TimeSpan StatsPollInterval = TimeSpan.FromMilliseconds(1000);

    [ShowInUI(Min = 1, Max = 60, Order = 20)]
    public static TimeSpan StatsErrorDelay = TimeSpan.FromSeconds(5);

    [ShowInUI(Min = 1, Max = 10, Order = 21)]
    public static int MaxConsecutivePreControlFailures = 3;

    [ShowInUI(Min = 2, Max = 60, Order = 22)]
    public static TimeSpan ShutdownCommandGateTimeout = TimeSpan.FromSeconds(15);

    private void StartStatsLoop(CancellationToken cancellationToken)
    {
        _statsTask = Task.Run(async () =>
        {
            var lastRead = 0L;
            var lastWritten = 0L;
            var timer = Stopwatch.StartNew();
            var lastAt = timer.Elapsed;
            var haveBaseline = false;

            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(StatsPollInterval, cancellationToken).ConfigureAwait(false);

                    var control = _tor?.Control;
                    if (control is not { IsConnected: true })
                    {
                        continue;
                    }

                    var read = await control.GetTrafficAsync(read: true, cancellationToken).ConfigureAwait(false);
                    var written = await control.GetTrafficAsync(read: false, cancellationToken).ConfigureAwait(false);
                    var now = timer.Elapsed;

                    // The rate needs two readings, so the first pass only records where to measure
                    // from. Reporting a rate against a zero baseline would show the whole session's
                    // traffic as if it had all arrived in one second.
                    var elapsed = (now - lastAt).TotalSeconds;
                    var readRate = 0d;
                    var writeRate = 0d;

                    if (haveBaseline && elapsed > 0.1)
                    {
                        readRate = Math.Max(0, read - lastRead) / elapsed;
                        writeRate = Math.Max(0, written - lastWritten) / elapsed;
                    }

                    lastRead = read;
                    lastWritten = written;
                    lastAt = now;
                    haveBaseline = true;

                    BytesRead = read;
                    BytesWritten = written;
                    Traffic = new TrafficSnapshot(read, written, readRate, writeRate);

                    TrafficChanged?.Invoke(Traffic);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    Log("Reading the traffic counters failed", ex, isRun: IsLogEnabled);

                    try
                    {
                        await Task.Delay(StatsErrorDelay, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                }
            }
        }, CancellationToken.None);
    }

    private void OnBootstrapChanged(BootstrapStatus status)
    {
        bool shouldRaise;
        lock (_stateGate)
        {
            _bootstrapProgress = status.Progress;
            _bootstrapSummary = status.Summary;
            shouldRaise = State is VpnState.Preparing or VpnState.Bootstrapping;
        }

        if (shouldRaise)
        {
            RaiseStatus();
        }
    }

    private static bool IsOsSessionTerminationExitCode(int exitCode) =>
        exitCode is 0x40010004 or unchecked((int)0xC000013A);

    private void OnTorExited(TorRunner runner, CancellationToken attemptToken, int exitCode)
    {
        if (!ReferenceEquals(runner, _tor) || !IsActiveAttemptToken(attemptToken))
        {
            return;
        }

        if (exitCode != 0 && !IsOsSessionTerminationExitCode(exitCode) &&
            ActiveBinaries?.Tor is { Source: BinarySource.SystemPath } torBinary)
        {
            Binaries.MarkFaulty(torBinary);
        }

        Log($"Tor stopped unexpectedly (exit code {exitCode})", isRun: IsLogEnabled);
        TryEndSpecificAttempt(attemptToken, AttemptEnd.Failure, $"Tor stopped unexpectedly (exit code {exitCode}).");
    }

    private void OnSingBoxExited(SingBoxRunner runner, CancellationToken attemptToken, int exitCode)
    {
        if (!ReferenceEquals(runner, _singBox) || !IsActiveAttemptToken(attemptToken))
        {
            return;
        }

        if (exitCode != 0 && !IsOsSessionTerminationExitCode(exitCode) &&
            ActiveBinaries?.SingBox is { Source: BinarySource.SystemPath } singBoxBinary)
        {
            Binaries.MarkFaulty(singBoxBinary);
        }

        Log($"The tunnel stopped unexpectedly (exit code {exitCode})", isRun: IsLogEnabled);
        TryEndSpecificAttempt(attemptToken, AttemptEnd.Failure, $"The tunnel stopped unexpectedly (exit code {exitCode}).");
    }

    private bool IsActiveAttemptToken(CancellationToken attemptToken)
    {
        lock (_attemptGate)
        {
            return _attemptCts is not null && _attemptCts.Token == attemptToken;
        }
    }

    private void TryEndSpecificAttempt(CancellationToken attemptToken, AttemptEnd end, string reason)
    {
        CancellationTokenSource? target;
        lock (_attemptGate)
        {
            if (_attemptCts is null || _attemptCts.Token != attemptToken)
            {
                return;
            }

            if (end >= _pendingEnd)
            {
                _pendingEnd = end;
                _pendingReason = reason;
            }

            target = _attemptCts;
        }

        try
        {
            target.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Attempt already finished.
        }
    }

    // ------------------------------------------------------------------ teardown

    /// <summary>
    /// Brings the session down and leaves the kill switch exactly as it is. Serialized because it
    /// can be reached from the supervisor and from stopping at the same time, and two teardowns
    /// racing each other used to trip over the half-disposed control connection.
    /// </summary>
    private async Task TearDownSessionAsync()
    {
        await _teardownGate.WaitAsync().ConfigureAwait(false);

        try
        {
            // Revoked first: the moment the tunnel is going away, nothing should be allowed out
            // through it any more.
            _killSwitch.CloseTunnel();

            await TearDownCoreAsync().ConfigureAwait(false);
        }
        finally
        {
            _teardownGate.Release();
        }
    }

    private async Task TearDownCoreAsync()
    {
        // Detach active runner references before awaiting background tasks so late Process.Exited
        // callbacks during teardown can never match _tor or _singBox.
        var singBox = Interlocked.Exchange(ref _singBox, null);
        var tor = Interlocked.Exchange(ref _tor, null);
        if (tor is not null)
        {
            tor.BootstrapChanged -= OnBootstrapChanged;
        }

        var infraCts = Interlocked.Exchange(ref _infrastructureCts, null);
        if (infraCts is not null)
        {
            try { await infraCts.CancelAsync().ConfigureAwait(false); } catch { }
        }

        var tasks = new[] { Interlocked.Exchange(ref _statsTask, null),
            Interlocked.Exchange(ref _verificationTask, null), Interlocked.Exchange(ref _bridgeRefreshTask, null),
            Interlocked.Exchange(ref InfrastructureTask, null) };
        foreach (var task in tasks)
            if (task is not null)
                try { await task.ConfigureAwait(false); }
                catch (OperationCanceledException) { }
                catch (Exception error) { Log("Finishing canceled session work failed", error, isRun: IsLogEnabled); }
        infraCts?.Dispose();

        // Keep the active tunnel interface names registered in _knownTunnelNames while Wintun
        // finishes removing them, so NetworkWatcher never mistakes tunnel removal for a physical network drop.
        if (singBox is not null)
        {
            lock (_tunnelNamesGate)
            {
                if (!string.IsNullOrWhiteSpace(singBox.ActiveInterfaceName))
                {
                    _knownTunnelNames.Add(singBox.ActiveInterfaceName);
                }

                foreach (var n in singBox.SessionInterfaceNames)
                {
                    _knownTunnelNames.Add(n);
                }
            }

            try
            {
                await singBox.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log("Stopping sing-box during session teardown failed", ex, isRun: IsLogEnabled);
            }

            lock (_tunnelNamesGate)
            {
                _knownTunnelNames.RemoveWhere(static name => !NetworkProbe.AdapterExists(name));
            }
        }

        if (tor is not null)
        {
            if (_bootstrapProgress < 100)
            {
                tor.RequestImmediateStop();
            }

            try
            {
                await tor.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log("Stopping Tor during session teardown failed", ex, isRun: IsLogEnabled);
            }
        }

        // The bridge names were only put in the hosts file so the transports could start without
        // asking the network. Nothing needs them once the session is over.
        BridgeNameResolver.Clear();

        ChildProcessRegistry.Clear();

        BytesRead = 0;
        BytesWritten = 0;
        Traffic = TrafficSnapshot.Empty;
        _exit = null;
        _entry = null;
        _bootstrapProgress = 0;
        _bootstrapSummary = null;
    }

    /// <summary>
    /// Removes transient session files (generated sing-box.json, torrc, stale cookies/locks) and
    /// optionally disposable Tor directory caches after repeated local startup failures, without
    /// ever touching user settings, custom bridges, or the Moat bridge cache.
    /// </summary>
    private static void PurgeTransientSessionState(bool includeTorCache)
    {
        try
        {
            foreach (var sessionFile in new[] { AppPaths.SingBoxConfigFile, AppPaths.SingBoxConfigFile + ".tmp", AppPaths.TorRcFile, AppPaths.TorRcFile + ".tmp" })
            {
                try
                {
                    if (File.Exists(sessionFile))
                    {
                        File.Delete(sessionFile);
                    }
                }
                catch
                {
                    // Best-effort cleanup between torn-down attempts.
                }
            }

            if (includeTorCache)
            {
                TorRunner.PurgeTransientTorCache();
            }
        }
        catch (Exception ex)
        {
            Log("Purging transient session state failed", ex, isRun: IsLogEnabled);
        }
    }

    private void SetState(VpnState state, string? message)
    {
        lock (_stateGate)
        {
            State = state;
            _message = message;
        }

        RaiseStatus();
        var stageInfo = _stage is { } s
            ? $" [mode={s.Mode}, step={s.StepNumber}/{s.TotalSteps}, fallback={s.IsFallback}, stay={s.IsTerminalStay}]"
            : string.Empty;
        Log($"State: {state}{stageInfo}{(message is null ? string.Empty : $" ({message})")}", isRun: IsLogEnabled);
    }

    private void RaiseStatus()
    {
        try
        {
            StatusChanged?.Invoke(CurrentStatus);
        }
        catch (Exception ex)
        {
            Log("A StatusChanged handler threw", ex, isRun: IsLogEnabled);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
        {
            return;
        }

        Settings.Changed -= OnSettingsChanged;
        _network.Changed -= OnNetworkChanged;
        _network.Dispose();

        // Cancel any active connection attempt immediately BEFORE waiting on _commandGate so an
        // in-flight Connect/ApplySettingsChanges call finishes promptly.
        _wantConnected = false;
        EndAttempt(AttemptEnd.Stop, null);

        var gateWait = TimeSpan.FromMilliseconds(Math.Clamp(ShutdownCommandGateTimeout.TotalMilliseconds, 2000, 60000));
        var commandLockTaken = false;
        try
        {
            commandLockTaken = await _commandGate.WaitAsync(gateWait).ConfigureAwait(false);
            if (commandLockTaken)
            {
                await StopSupervisorAsync().ConfigureAwait(false);
            }
            else
            {
                Log($"Shutdown waited {gateWait.TotalSeconds:0.#}s for an in-flight command; forcing job/guard cleanup without disposing active semaphores", isRun: IsLogEnabled);
                try { _singBox?.RequestImmediateStop(); } catch { }
                try { _tor?.RequestImmediateStop(); } catch { }
                try { _singBoxJob.TerminateAll(); } catch { }
                try { _torJob.TerminateAll(); } catch { }
                try { _killSwitch.Disarm(); } catch { }
                try { _connectivityGuard.Release(); } catch { }
            }
        }
        catch (Exception ex)
        {
            Log("Stopping the session during shutdown failed", ex, isRun: IsLogEnabled);
        }
        finally
        {
            BridgeNameResolver.Clear();
            ChildProcessRegistry.Clear();

            if (commandLockTaken)
            {
                try { _commandGate.Release(); } catch { }
                _killSwitch.Dispose();
                _connectivityGuard.Dispose();
                lock (_firewallGate)
                {
                    _firewall.Dispose();
                }
                _singBoxJob.Dispose();
                _torJob.Dispose();
                _commandGate.Dispose();
                _teardownGate.Dispose();
            }
        }
    }

    /// <summary>Applies effects declared by the setting owner, independently of the control that requested them.</summary>
    /// <param name="effect">Effects of a successfully persisted transaction.</param>
    void OnSettingsChanged(SettingsEffect effect)
    {
        if (Volatile.Read(ref _suppressSettingsEffectDepth) > 0)
        {
            return;
        }

        _ = RunSafelyAsync(async token =>
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            if (effect.HasFlag(SettingsEffect.Internet)) await Task.Run(ApplyInternetLists, token).ConfigureAwait(false);
            if (effect.HasFlag(SettingsEffect.Connection)) await ApplySettingsChangesAsync("Settings changed.").ConfigureAwait(false);
        });
    }
}
