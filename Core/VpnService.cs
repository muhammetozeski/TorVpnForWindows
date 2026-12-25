using Polly.Timeout;
using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Core;

/// <summary>Lifecycle state of the application's Tor VPN session.</summary>
public enum VpnState
{
    /// <summary>No connection is active or requested.</summary>
    Disconnected,

    /// <summary>A connection is wanted, but no physical internet-carrying network adapter is up yet.</summary>
    WaitingForNetwork,

    /// <summary>Extracting/resolving binaries, preparing firewall/kill switch, and starting Tor.</summary>
    Preparing,

    /// <summary>Tor is bootstrapping circuits toward 100%.</summary>
    Bootstrapping,

    /// <summary>Tor is bootstrapped; creating the Wintun adapter and shifting system routes.</summary>
    EstablishingTunnel,

    /// <summary>The Wintun tunnel is active and carrying traffic through Tor.</summary>
    Connected,

    /// <summary>Explicit user disconnect is tearing down the active session.</summary>
    Disconnecting,

    /// <summary>The active attempt failed or was restarted; the supervisor is starting a fresh attempt.</summary>
    Interrupted,

    /// <summary>A terminal failure prevented completing a user command.</summary>
    Failed
}

/// <summary>Describes the active bridge fallback stage, step deadline, and scheduled retry countdown.</summary>
/// <param name="Mode">Effective bridge transport mode for this stage.</param>
/// <param name="IsFallback">Whether <paramref name="Mode"/> differs from the user's primary selection.</param>
/// <param name="IsTerminalStay">Whether the fallback chain is pinned to this mode indefinitely.</param>
/// <param name="StepNumber">One-based stage index.</param>
/// <param name="TotalSteps">Total stages in the active plan.</param>
/// <param name="StepDeadlineUtc">UTC deadline for the current stage budget, or <c>null</c> when unbounded.</param>
/// <param name="NextRetryUtc">UTC timestamp when the next retry attempt will start, or <c>null</c> when running.</param>
public sealed record VpnStageStatus(
    BridgeMode Mode,
    bool IsFallback,
    bool IsTerminalStay,
    int StepNumber,
    int TotalSteps,
    DateTimeOffset? StepDeadlineUtc,
    DateTimeOffset? NextRetryUtc);

/// <summary>Immutable UI-consumable snapshot of the current VPN session state, nodes, notice, and fallback stage.</summary>
/// <param name="State">Current session lifecycle state.</param>
/// <param name="BootstrapProgress">Latest Tor bootstrap percentage (<c>0..100</c>).</param>
/// <param name="BootstrapSummary">Latest Tor bootstrap summary text.</param>
/// <param name="Exit">Observed Tor exit address and confirmation status, or <c>null</c>.</param>
/// <param name="Entry">Observed first-hop relay or bridge entry, or <c>null</c>.</param>
/// <param name="Message">Technical English summary corresponding to <paramref name="Notice"/> for diagnostics.</param>
/// <param name="Stage">Current bridge fallback stage metadata.</param>
/// <param name="Notice">Structured localizable status or conflict notice for user display.</param>
public sealed record VpnStatus(
    VpnState State,
    int BootstrapProgress,
    string? BootstrapSummary,
    ExitInfo? Exit,
    EntryInfo? Entry,
    string? Message,
    VpnStageStatus? Stage = null,
    VpnNotice? Notice = null);

/// <summary>Cumulative Tor byte counters and instantaneous throughput rates measured one second apart.</summary>
/// <param name="TotalRead">Total bytes read by Tor in this session.</param>
/// <param name="TotalWritten">Total bytes written by Tor in this session.</param>
/// <param name="ReadPerSecond">Recent receive rate in bytes per second.</param>
/// <param name="WritePerSecond">Recent transmit rate in bytes per second.</param>
public sealed record TrafficSnapshot(
    long TotalRead,
    long TotalWritten,
    double ReadPerSecond,
    double WritePerSecond)
{
    /// <summary>Zero-initialized traffic snapshot used when disconnected.</summary>
    public static readonly TrafficSnapshot Empty = new(0, 0, 0, 0);
}

/// <summary>
/// Orchestrates the entire VPN lifecycle under a single supervisor loop: coordinates WFP kill switch,
/// internet firewall, Windows connectivity guard, Tor bootstrap, Wintun tunnel startup, health
/// monitoring, tunnel verification, and traffic statistics.
/// </summary>
[ShowInUISection(AdvancedSection.ConnectionAndResilience, Order = 1)]
public sealed class VpnService : IAsyncDisposable
{
    const bool IsLogEnabled = true;
    const int OsSessionLogoffExitCode = 0x40010004;
    const int OsControlCExitCode = unchecked((int)0xC000013A);
    const int LocalStartupHeadroomSeconds = 10;
    const int ConsecutiveBootstrapFailuresCachePurgeThreshold = 3;
    const int SameStageZeroProgressPurgeThreshold = 2;
    const double MinStatsElapsedSeconds = 0.1;
    const double MinShutdownGateMilliseconds = 2000;
    const double MaxShutdownGateMilliseconds = 60000;

    /// <summary>Exponential retry backoff sequence in seconds between failed attempts.</summary>
    [ShowInUI(Min = 0.5, Max = 600, UnitKey = nameof(Strings.AdvUnitSeconds), Order = 1)]
    public static double[] RetryBackoffSeconds = [2, 5, 10, 20, 30];

    /// <summary>Pause between switching from one exhausted fallback stage to the next.</summary>
    [ShowInUI(Min = 0, Max = 60, Order = 2)]
    public static TimeSpan StageSwitchDelay = TimeSpan.FromSeconds(1);

    /// <summary>Minimum remaining stage time required to launch another retry inside the same stage.</summary>
    [ShowInUI(Min = 1, Max = 120, Order = 3)]
    public static TimeSpan MinStageRemainingSlice = TimeSpan.FromSeconds(4);

    /// <summary>Wait duration after <c>SIGNAL NEWNYM</c> before re-querying the external exit IP.</summary>
    [ShowInUI(Min = 0, Max = 30, Order = 4)]
    public static TimeSpan NewIdentityDelay = TimeSpan.FromSeconds(3);

    /// <summary>Polling interval for the bootstrap stall watchdog.</summary>
    [ShowInUI(Min = 1, Max = 60, Order = 5)]
    public static TimeSpan StallPollInterval = TimeSpan.FromSeconds(5);

    /// <summary>Minimum byte delta received by Tor to count as bootstrap progress during stall monitoring.</summary>
    [ShowInUI(Min = 128, Max = 1048576, UnitKey = nameof(Strings.AdvUnitBytes), Order = 6)]
    public static long StallByteThreshold = 2048;

    /// <summary>Maximum idle bootstrap time for direct relays and <c>obfs4</c> bridges before restarting.</summary>
    [ShowInUI(Min = 5, Max = 600, Order = 7)]
    public static TimeSpan DefaultStallAllowance = TimeSpan.FromSeconds(30);

    /// <summary>Maximum idle bootstrap time for Meek domain-fronted bridges before restarting.</summary>
    [ShowInUI(Min = 5, Max = 600, Order = 8)]
    public static TimeSpan MeekStallAllowance = TimeSpan.FromSeconds(45);

    /// <summary>Maximum idle bootstrap time for Snowflake WebRTC bridges before restarting.</summary>
    [ShowInUI(Min = 10, Max = 600, Order = 9)]
    public static TimeSpan SnowflakeStallAllowance = TimeSpan.FromSeconds(90);

    /// <summary>Backstop polling interval while waiting for a physical network adapter to come up.</summary>
    [ShowInUI(Min = 1, Max = 60, Order = 10)]
    public static TimeSpan NetworkWaitPollInterval = TimeSpan.FromSeconds(5);

    /// <summary>Interval between live Tor circuit health checks while connected.</summary>
    [ShowInUI(Min = 2, Max = 300, Order = 11)]
    public static TimeSpan HealthCheckInterval = TimeSpan.FromSeconds(15);

    /// <summary>Consecutive failed Tor circuit checks required before restarting the session.</summary>
    [ShowInUI(Min = 1, Max = 50, Order = 12)]
    public static int HealthFailuresBeforeGivingUp = 3;

    /// <summary>Number of <c>sing-box</c> route failures within one health interval triggering a restart.</summary>
    [ShowInUI(Min = 1, Max = 500, Order = 13)]
    public static int RouteFailuresBeforeGivingUp = 10;

    /// <summary>Numeric HTTPS endpoints probed directly without proxy to verify TUN reachability.</summary>
    [ShowInUI(Order = 14)]
    public static string[] TunnelProbeUrls = ["https://9.9.9.9/", "https://1.1.1.1/"];

    /// <summary>Maximum tunnel verification HTTP attempts before declaring the tunnel unreachable.</summary>
    [ShowInUI(Min = 1, Max = 10, Order = 15)]
    public static int TunnelProbeAttempts = 3;

    /// <summary>TCP connect timeout for each tunnel verification probe.</summary>
    [ShowInUI(Min = 2, Max = 120, Order = 16)]
    public static TimeSpan TunnelProbeConnectTimeout = TimeSpan.FromSeconds(15);

    /// <summary>HTTP request timeout for each tunnel verification probe.</summary>
    [ShowInUI(Min = 3, Max = 180, Order = 17)]
    public static TimeSpan TunnelProbeRequestTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Delay between failed tunnel verification probe attempts.</summary>
    [ShowInUI(Min = 0.5, Max = 60, Order = 18)]
    public static TimeSpan TunnelProbeRetryDelay = TimeSpan.FromSeconds(4);

    /// <summary>Polling interval for live Tor bandwidth counters.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 200, Max = 10000, Order = 19)]
    public static TimeSpan StatsPollInterval = TimeSpan.FromMilliseconds(1000);

    /// <summary>Pause after a traffic counter query error before polling again.</summary>
    [ShowInUI(Min = 1, Max = 60, Order = 20)]
    public static TimeSpan StatsErrorDelay = TimeSpan.FromSeconds(5);

    /// <summary>Maximum local Tor startup failures prior to ControlPort authentication before advancing fallback stages.</summary>
    [ShowInUI(Min = 1, Max = 10, Order = 21)]
    public static int MaxConsecutivePreControlFailures = 3;

    /// <summary>Maximum time waited during shutdown for an in-flight command to release the command gate.</summary>
    [ShowInUI(Min = 2, Max = 60, Order = 22)]
    public static TimeSpan ShutdownCommandGateTimeout = TimeSpan.FromSeconds(15);

    /// <summary>Initial high-frequency window for discovering child processes spawned behind helper launchers.</summary>
    [ShowInUI(Min = 1, Max = 60, Order = 23)]
    public static TimeSpan DiscoveryFastWindow = TimeSpan.FromSeconds(5);

    /// <summary>Child-process polling interval during <see cref="DiscoveryFastWindow"/>.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 50, Max = 5000, Order = 24)]
    public static TimeSpan DiscoveryFastPollInterval = TimeSpan.FromMilliseconds(200);

    /// <summary>Steady-state child-process polling interval after <see cref="DiscoveryFastWindow"/>.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 200, Max = 10000, Order = 25)]
    public static TimeSpan DiscoverySlowPollInterval = TimeSpan.FromMilliseconds(1000);

    readonly JobObject TorJob = new();
    readonly JobObject SingBoxJob = new();
    readonly KillSwitchGuard KillSwitch = new();
    readonly WindowsConnectivityGuard ConnectivityGuard = new();
    readonly InternetFirewall Firewall = new();
    readonly NetworkWatcher Network;
    readonly Lock TunnelNamesGate = new();
    readonly HashSet<string> KnownTunnelNames = new(StringComparer.OrdinalIgnoreCase);
    readonly SemaphoreSlim CommandGate = new(1, 1);
    readonly SemaphoreSlim TeardownGate = new(1, 1);
    readonly Lock AttemptGate = new();
    readonly Lock StateGate = new();
    readonly Lock FirewallGate = new();

    int SuppressSettingsEffectDepth;
    volatile bool WantConnected;
    Task? SupervisorTask;
    CancellationTokenSource? AttemptCancellation;
    AttemptEnd PendingEnd;
    VpnNotice? PendingNotice;
    int ConsecutiveFailures;
    volatile bool AttemptHasNetwork;

    TorRunner? ActiveTor;
    SingBoxRunner? ActiveSingBox;
    Task? StatsTask;
    Task? VerificationTask;
    Task? BridgeRefreshTask;
    Binaries? ActiveBinaries;
    CancellationTokenSource? InfrastructureCancellation;
    Task? InfrastructureTask;
    int Disposed;
    volatile bool ExplicitlyDisconnected;
    volatile bool LastKillSwitchPreference;

    int BootstrapProgress;
    string? BootstrapSummary;
    ExitInfo? Exit;
    EntryInfo? Entry;
    VpnNotice? CurrentNotice;
    VpnStageStatus? Stage;
    volatile bool ConnectedDuringAttempt;
    volatile bool TorControlConnectedDuringAttempt;
    volatile bool TorBootstrappedDuringAttempt;

    /// <summary>Initializes the VPN service against <paramref name="settings"/> and subscribes to network/profile changes.</summary>
    /// <param name="settings">Application profile settings owner.</param>
    public VpnService(AppSettings settings)
    {
        Settings = settings;
        LastKillSwitchPreference = settings.Values.KillSwitch;

        Network = new NetworkWatcher(GetActiveTunnelNames);
        Network.Changed += OnNetworkChanged;
        Settings.Changed += OnSettingsChanged;
    }

    /// <summary>Current session lifecycle state.</summary>
    public VpnState State { get; private set; } = VpnState.Disconnected;

    /// <summary>Application profile settings owner.</summary>
    public AppSettings Settings { get; }

    /// <summary>Cumulative Tor bytes read during the current connected session.</summary>
    public long BytesRead { get; private set; }

    /// <summary>Cumulative Tor bytes written during the current connected session.</summary>
    public long BytesWritten { get; private set; }

    /// <summary>Most recent Tor throughput and total byte snapshot.</summary>
    public TrafficSnapshot Traffic { get; private set; } = TrafficSnapshot.Empty;

    /// <summary>Active Tor local loopback endpoints when running, otherwise <c>null</c>.</summary>
    public SessionEndpoints? Endpoints => ActiveTor?.Endpoints;

    /// <summary>Whether the WFP kill switch is currently blocking traffic while no tunnel is connected.</summary>
    public bool TrafficBlocked => KillSwitch.IsArmed && State != VpnState.Connected;

    /// <summary>Whether the user currently wants a connection maintained by the supervisor.</summary>
    public bool WantsConnection => WantConnected;

    /// <summary>Immutable snapshot of the service's current state, nodes, notice, and stage.</summary>
    public VpnStatus CurrentStatus
    {
        get
        {
            lock (StateGate)
            {
                return new VpnStatus(
                    State,
                    BootstrapProgress,
                    BootstrapSummary,
                    Exit,
                    Entry,
                    CurrentNotice?.FormatTechnical(),
                    Stage,
                    CurrentNotice);
            }
        }
    }

    /// <summary>Raised whenever <see cref="CurrentStatus"/> changes.</summary>
    public event Action<VpnStatus>? StatusChanged;

    /// <summary>Raised whenever live Tor traffic counters refresh.</summary>
    public event Action<TrafficSnapshot>? TrafficChanged;

    #region Public Session Commands

    /// <summary>Arms the standby WFP kill switch at startup before any user connection is initiated.</summary>
    /// <returns><c>true</c> when the standby block is armed; otherwise <c>false</c>.</returns>
    public bool ArmStandbyBlock()
    {
        if (!Settings.Values.KillSwitch)
        {
            return false;
        }

        try
        {
            Binaries binaries = ActiveBinaries ??= Binaries.Resolve();
            TunnelPaths tunnel = TunnelListPaths(Settings.Values, binaries);

            if (!KillSwitch.Arm(KillSwitchGuard.BuildPermitList(binaries, tunnel.Bypass), tunnel.KeepToTunnel))
            {
                Log("The kill switch could not be armed at startup; traffic is not being blocked", isRun: IsLogEnabled);
                return false;
            }

            SyncConnectivityGuard();
            Log("Traffic is blocked until Tor is connected", isRun: IsLogEnabled);
            RaiseStatus();
            return true;
        }
        catch (Exception exception)
        {
            Log("Arming the kill switch at startup failed", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>Applies the active profile's system-wide internet firewall lists immediately.</summary>
    public void ApplyInternetLists()
    {
        if (Volatile.Read(ref Disposed) != 0)
        {
            return;
        }

        try
        {
            lock (FirewallGate)
            {
                Firewall.Apply(Settings.Values.InternetLists, ActiveBinaries ??= Binaries.Resolve());
            }
        }
        catch (Exception exception)
        {
            Log("Applying the internet lists failed", exception, isRun: IsLogEnabled);
            throw;
        }
    }

    /// <summary>
    /// Atomically applies an optional profile switch and connection request under <see cref="CommandGate"/>
    /// so CLI activations (<c>--profile X --connect</c>) never trigger duplicate restarts.
    /// </summary>
    /// <param name="profile">Optional target profile name to select.</param>
    /// <param name="connect">Whether to start or keep a VPN connection active.</param>
    public async Task SelectProfileAndConnectAsync(string? profile, bool connect)
    {
        if (Volatile.Read(ref Disposed) != 0)
        {
            return;
        }

        await CommandGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref Disposed) != 0)
            {
                return;
            }

            bool profileChanged = false;
            if (!string.IsNullOrWhiteSpace(profile) &&
                !string.Equals(Settings.ActiveProfileName, profile.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref SuppressSettingsEffectDepth);
                try
                {
                    Settings.SelectProfile(profile);
                    profileChanged = true;
                }
                finally
                {
                    Interlocked.Decrement(ref SuppressSettingsEffectDepth);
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

                SynchronizeKillSwitchPreference(Settings.Values, forceClearExplicitDisconnectWhenOn: true);
            }

            if (connect)
            {
                if (SupervisorTask is { IsCompleted: false } && WantConnected)
                {
                    if (profileChanged)
                    {
                        RequestRestart(new VpnNotice(VpnNoticeKind.ProfileChanged));
                    }
                }
                else
                {
                    StartSupervisor();
                }
            }
            else if (profileChanged)
            {
                if (WantConnected)
                {
                    RequestRestart(new VpnNotice(VpnNoticeKind.ProfileChanged));
                }
                else
                {
                    RaiseStatus();
                }
            }
        }
        finally
        {
            CommandGate.Release();
        }
    }

    /// <summary>Starts the connection supervisor so Tor and the Wintun tunnel connect and stay connected.</summary>
    public async Task ConnectAsync()
    {
        if (Volatile.Read(ref Disposed) != 0)
        {
            return;
        }

        await CommandGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref Disposed) != 0)
            {
                return;
            }

            StartSupervisor();
        }
        finally
        {
            CommandGate.Release();
        }
    }

    /// <summary>Cancels any active attempt and starts fresh from the primary bridge mode while preserving the kill switch.</summary>
    public async Task RetryAsync()
    {
        if (Volatile.Read(ref Disposed) != 0)
        {
            return;
        }

        await CommandGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref Disposed) != 0)
            {
                return;
            }

            if (SupervisorTask is { IsCompleted: false } && WantConnected)
            {
                EndAttempt(AttemptEnd.Restart, new VpnNotice(VpnNoticeKind.RestartingConnection));
                return;
            }

            StartSupervisor();
        }
        finally
        {
            CommandGate.Release();
        }
    }

    /// <summary>Requests a connection restart when a connection is currently wanted.</summary>
    /// <param name="notice">Structured reason for the restart.</param>
    public void RequestRestart(VpnNotice notice)
    {
        if (!WantConnected)
        {
            return;
        }

        EndAttempt(AttemptEnd.Restart, notice);
    }

    /// <summary>Requests a connection restart using a technical reason label (mapped to <see cref="VpnNoticeKind.SettingsChanged"/>).</summary>
    /// <param name="reason">Diagnostic reason logged for the restart.</param>
    public void RequestRestart(string reason)
    {
        Log($"Restart requested: {reason}", isRun: IsLogEnabled);
        RequestRestart(new VpnNotice(VpnNoticeKind.SettingsChanged));
    }

    /// <summary>Synchronously applies updated kill-switch and connection settings.</summary>
    /// <param name="reason">Diagnostic label recorded with any connection restart.</param>
    public void ApplySettingsChanges(string reason) =>
        ApplySettingsChangesAsync(reason).GetAwaiter().GetResult();

    /// <summary>Applies updated kill-switch preferences and restarts an active session so changes take effect immediately.</summary>
    /// <param name="reason">Diagnostic label recorded with any connection restart.</param>
    public async Task ApplySettingsChangesAsync(string reason)
    {
        if (Volatile.Read(ref Disposed) != 0)
        {
            return;
        }

        await CommandGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref Disposed) != 0)
            {
                return;
            }

            SynchronizeKillSwitchPreference(Settings.Values, forceClearExplicitDisconnectWhenOn: false);

            if (WantConnected)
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
            CommandGate.Release();
        }
    }

    /// <summary>Stops the connection supervisor, tears down Tor and Wintun, and disarms the kill switch.</summary>
    public async Task DisconnectAsync()
    {
        if (Volatile.Read(ref Disposed) != 0)
        {
            return;
        }

        await CommandGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref Disposed) != 0)
            {
                return;
            }

            ExplicitlyDisconnected = true;
            if (!WantConnected && SupervisorTask is null && State == VpnState.Disconnected && !KillSwitch.IsArmed)
            {
                return;
            }

            await StopSupervisorAsync().ConfigureAwait(false);

            KillSwitch.Disarm();
            SyncConnectivityGuard();
            Stage = null;
            SetState(VpnState.Disconnected, null);
        }
        catch (Exception exception)
        {
            Stage = null;
            Log("Disconnect failed", exception, isRun: IsLogEnabled);
            SetState(VpnState.Failed, new VpnNotice(VpnNoticeKind.ConnectionFailed));
        }
        finally
        {
            CommandGate.Release();
        }
    }

    /// <summary>Requests a fresh Tor circuit via <c>SIGNAL NEWNYM</c>, then refreshes exit and entry node information.</summary>
    /// <returns><c>true</c> when Tor accepted the new-identity signal; otherwise <c>false</c>.</returns>
    public async Task<bool> NewIdentityAsync()
    {
        TorControlClient? control = ActiveTor?.Control;
        if (control is not { IsConnected: true })
        {
            return false;
        }

        CancellationToken token = CurrentAttemptToken();
        if (!await control.NewIdentityAsync(token).ConfigureAwait(false))
        {
            return false;
        }

        Log("Requested a new circuit", isRun: IsLogEnabled);

        Exit = null;
        RaiseStatus();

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

    /// <summary>Refreshes external exit IP and Tor confirmation metadata through Tor SOCKS5.</summary>
    /// <param name="cancellationToken">Cancellation token aborting the query.</param>
    public async Task RefreshExitInfoAsync(CancellationToken cancellationToken)
    {
        SessionEndpoints? endpoints = ActiveTor?.Endpoints;
        if (endpoints is null)
        {
            return;
        }

        try
        {
            ExitInfo? info = await ExitIpChecker
                .QueryAsync(endpoints.SocksPort, ActiveTor?.Control, cancellationToken)
                .ConfigureAwait(false);

            if (info is not null && !cancellationToken.IsCancellationRequested)
            {
                Exit = info;
                RaiseStatus();
            }
        }
        catch (OperationCanceledException)
        {
            // Session ended while the exit check was in flight.
        }
        catch (Exception exception)
        {
            Log("Refreshing the exit address failed", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Returns the bootstrap stall allowance for <paramref name="lines"/> based on parsed
    /// <see cref="TorBridgeLine"/> transports (Snowflake > Meek > obfs4/direct).
    /// </summary>
    /// <param name="lines">Active bridge lines for the session.</param>
    /// <returns>Maximum idle bootstrap duration before restarting.</returns>
    public static TimeSpan StallAllowance(IReadOnlyList<string> lines)
    {
        bool hasMeek = false;
        foreach (string line in lines)
        {
            if (TorBridgeLine.TryParse(line, out TorBridgeLine? parsed) && parsed is not null)
            {
                if (parsed.IsSnowflake)
                {
                    return SnowflakeStallAllowance;
                }

                if (parsed.IsMeek)
                {
                    hasMeek = true;
                }
            }
            else
            {
                string stripped = TorBridgeLine.StripDirective(line);
                if (stripped.StartsWith(TorBridgeLine.TransportSnowflake, StringComparison.OrdinalIgnoreCase))
                {
                    return SnowflakeStallAllowance;
                }

                if (stripped.StartsWith(TorBridgeLine.TransportMeek, StringComparison.OrdinalIgnoreCase))
                {
                    hasMeek = true;
                }
            }
        }

        return hasMeek ? MeekStallAllowance : DefaultStallAllowance;
    }

    /// <summary>Stops the supervisor, tears down helpers, disarms WFP guards, and disposes native handles.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref Disposed, 1) == 1)
        {
            return;
        }

        Settings.Changed -= OnSettingsChanged;
        Network.Changed -= OnNetworkChanged;
        Network.Dispose();

        WantConnected = false;
        EndAttempt(AttemptEnd.Stop, null);

        TimeSpan gateWait = TimeSpan.FromMilliseconds(
            Math.Clamp(ShutdownCommandGateTimeout.TotalMilliseconds, MinShutdownGateMilliseconds, MaxShutdownGateMilliseconds));
        bool commandLockTaken = false;
        try
        {
            commandLockTaken = await CommandGate.WaitAsync(gateWait).ConfigureAwait(false);
            if (commandLockTaken)
            {
                await StopSupervisorAsync().ConfigureAwait(false);
            }
            else
            {
                Log($"Shutdown waited {gateWait.TotalSeconds:0.#}s for an in-flight command; forcing job/guard cleanup without disposing active semaphores", isRun: IsLogEnabled);
                try { ActiveSingBox?.RequestImmediateStop(); } catch { }
                try { ActiveTor?.RequestImmediateStop(); } catch { }
                try { SingBoxJob.TerminateAll(); } catch { }
                try { TorJob.TerminateAll(); } catch { }
                try { KillSwitch.Disarm(); } catch { }
                try { ConnectivityGuard.Release(); } catch { }
            }
        }
        catch (Exception exception)
        {
            Log("Stopping the session during shutdown failed", exception, isRun: IsLogEnabled);
        }
        finally
        {
            BridgeNameResolver.Clear();
            ChildProcessRegistry.Clear();

            if (commandLockTaken)
            {
                try { CommandGate.Release(); } catch { }
                KillSwitch.Dispose();
                ConnectivityGuard.Dispose();
                lock (FirewallGate)
                {
                    Firewall.Dispose();
                }

                SingBoxJob.Dispose();
                TorJob.Dispose();
                CommandGate.Dispose();
                TeardownGate.Dispose();
            }
        }
    }

    #endregion

    #region Supervisor Loop

    void StartSupervisor()
    {
        ExplicitlyDisconnected = false;
        WantConnected = true;
        SyncConnectivityGuard();

        if (SupervisorTask is { IsCompleted: false })
        {
            return;
        }

        lock (AttemptGate)
        {
            PendingEnd = AttemptEnd.None;
            PendingNotice = null;
        }

        ConsecutiveFailures = 0;
        SupervisorTask = Task.Run(SuperviseAsync);
    }

    async Task StopSupervisorAsync()
    {
        WantConnected = false;
        Task? supervisor = SupervisorTask;

        if (supervisor is not null && !supervisor.IsCompleted)
        {
            SetState(VpnState.Disconnecting, null);
            EndAttempt(AttemptEnd.Stop, null);

            try
            {
                await supervisor.ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                Log("The connection supervisor failed while stopping", exception, isRun: IsLogEnabled);
            }
        }

        SupervisorTask = null;
        await TearDownSessionAsync().ConfigureAwait(false);
    }

    async Task SuperviseAsync()
    {
        TimeSpan delay = TimeSpan.Zero;
        int stageIndex = 0;
        bool inTerminalStay = false;
        TimeSpan stageElapsed = TimeSpan.Zero;
        bool stageLogged = false;
        int stageRetries = 0;
        int preControlFailuresOnStage = 0;
        int fullCycles = 0;

        void ResetChainToPrimary()
        {
            stageIndex = 0;
            inTerminalStay = false;
            stageElapsed = TimeSpan.Zero;
            stageLogged = false;
            stageRetries = 0;
            preControlFailuresOnStage = 0;
            fullCycles = 0;
            ConsecutiveFailures = 0;
        }

        try
        {
            while (WantConnected)
            {
                CancellationToken token = BeginAttempt();
                VpnNotice? notice = null;
                ConnectedDuringAttempt = false;
                TorControlConnectedDuringAttempt = false;
                TorBootstrappedDuringAttempt = false;

                SettingsValues options = Settings.Values;
                BridgePlan plan = BridgeProvider.BuildPlan(options);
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
                    BridgeStage currentStage = plan.Stages[stageIndex];
                    activeMode = currentStage.Mode;
                    stageBudget = currentStage.Timeout;
                    stepNumber = currentStage.StepNumber;
                    totalSteps = currentStage.TotalSteps;
                    isFallback = !currentStage.IsPrimary;
                }

                try
                {
                    if (delay > TimeSpan.Zero)
                    {
                        DateTimeOffset retryAt = DateTimeOffset.UtcNow + delay;
                        Stage = new VpnStageStatus(activeMode, isFallback, inTerminalStay, stepNumber, totalSteps, null, retryAt);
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
                catch (Exception exception)
                {
                    (AttemptEnd end, VpnNotice? endNotice) = TakeAttemptEnd();

                    switch (end)
                    {
                        case AttemptEnd.Stop:
                            delay = TimeSpan.Zero;
                            break;

                        case AttemptEnd.Restart:
                            Log($"Starting the connection over from primary mode ({Settings.Values.BridgeMode}): {endNotice?.FormatTechnical()}", isRun: IsLogEnabled);
                            ResetChainToPrimary();
                            delay = TimeSpan.Zero;
                            notice = endNotice;
                            break;

                        default:
                            notice = endNotice;

                            if (endNotice is not null)
                            {
                                Log($"The session ended: {endNotice.FormatTechnical()}", isRun: IsLogEnabled);
                            }
                            else
                            {
                                Log("The connection attempt failed", exception, isRun: IsLogEnabled);
                            }

                            if (ConnectedDuringAttempt)
                            {
                                Log($"Active session dropped; returning priority to primary selection ({options.BridgeMode})", isRun: IsLogEnabled);
                                ResetChainToPrimary();
                                delay = StageSwitchDelay;
                                break;
                            }

                            if (TorControlConnectedDuringAttempt)
                            {
                                preControlFailuresOnStage = 0;
                            }

                            if (exception is PluggableTransportFailureException &&
                                ActiveBinaries?.Lyrebird.Source == BinarySource.SystemPath &&
                                File.Exists(AppPaths.BundledLyrebirdExe))
                            {
                                Log($"System PATH pluggable transport failed during {activeMode} bootstrap; retrying immediately with bundled transport without charging stage budget", isRun: IsLogEnabled);
                                delay = TimeSpan.Zero;
                                break;
                            }

                            ConsecutiveFailures++;

                            bool isBridgeConfigOrDnsBlocker = exception is EmptyCustomBridgesException
                                or HostsFileLockedException
                                or BridgeDnsResolutionException
                                or StageBudgetExpiredException;
                            int maxPreControlRetries = Math.Clamp(MaxConsecutivePreControlFailures, 1, 10);
                            bool preControlCapReached = false;
                            if (!TorBootstrappedDuringAttempt && !TorControlConnectedDuringAttempt && !isBridgeConfigOrDnsBlocker)
                            {
                                preControlFailuresOnStage++;
                                preControlCapReached = preControlFailuresOnStage >= maxPreControlRetries;
                            }

                            if (TorBootstrappedDuringAttempt ||
                                (!TorControlConnectedDuringAttempt && !isBridgeConfigOrDnsBlocker && !preControlCapReached))
                            {
                                Log(
                                    TorBootstrappedDuringAttempt
                                        ? $"Tor reached 100% via {activeMode}, so the failure was local to tunnel setup rather than the bridge; resetting transient session state and keeping {activeMode}"
                                        : $"Tor failed locally before opening its control port ({exception.GetType().Name}, retry {preControlFailuresOnStage}/{maxPreControlRetries}); resetting transient Tor state without penalizing {activeMode} bridge stage",
                                    isRun: IsLogEnabled);
                                PurgeTransientSessionState(
                                    includeTorCache: !TorBootstrappedDuringAttempt || ConsecutiveFailures >= ConsecutiveBootstrapFailuresCachePurgeThreshold);
                                stageElapsed = TimeSpan.Zero;
                                delay = BackoffFor(Math.Min(ConsecutiveFailures, ConsecutiveBootstrapFailuresCachePurgeThreshold));
                                break;
                            }

                            stageRetries++;
                            if (stageRetries >= SameStageZeroProgressPurgeThreshold && BootstrapProgress == 0)
                            {
                                PurgeTransientSessionState(includeTorCache: true);
                            }

                            bool forceImmediateStageAdvance = exception is EmptyCustomBridgesException
                                or HostsFileLockedException
                                or StageBudgetExpiredException || preControlCapReached;
                            if (forceImmediateStageAdvance)
                            {
                                preControlFailuresOnStage = 0;
                            }

                            TimeSpan nextBackoff = BackoffFor(stageRetries);
                            if (inTerminalStay)
                            {
                                delay = nextBackoff;
                                break;
                            }

                            if (forceImmediateStageAdvance || stageBudget is not null)
                            {
                                TimeSpan budget = stageBudget ?? TimeSpan.Zero;
                                TimeSpan remaining = forceImmediateStageAdvance ? TimeSpan.Zero : budget - stageElapsed;
                                if (forceImmediateStageAdvance || remaining <= nextBackoff + MinStageRemainingSlice)
                                {
                                    stageElapsed = TimeSpan.Zero;
                                    stageLogged = false;
                                    preControlFailuresOnStage = 0;
                                    stageRetries = 0;

                                    if (stageIndex + 1 < plan.Stages.Count)
                                    {
                                        stageIndex++;
                                        BridgeStage nextStage = plan.Stages[stageIndex];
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

                CancelCurrentAttempt();
                try
                {
                    await TearDownSessionAsync().ConfigureAwait(false);
                }
                catch (Exception teardownException)
                {
                    Log("Session teardown encountered an error; continuing supervisor recovery", teardownException, isRun: IsLogEnabled);
                }

                ClearStaleFailureEnd();

                if (WantConnected)
                {
                    BridgePlan nextPlan = BridgeProvider.BuildPlan(Settings.Values);
                    BridgeMode previewMode = Settings.Values.BridgeMode == BridgeMode.None
                        ? BridgeMode.None
                        : inTerminalStay && nextPlan.TerminalStayMode is { } pinnedMode
                            ? pinnedMode
                            : nextPlan.Stages[Math.Clamp(stageIndex, 0, nextPlan.Stages.Count - 1)].Mode;
                    int previewStep = inTerminalStay ? nextPlan.Stages.Count : Math.Clamp(stageIndex + 1, 1, nextPlan.Stages.Count);
                    DateTimeOffset? nextRetryUtc = delay > TimeSpan.Zero ? DateTimeOffset.UtcNow + delay : null;
                    Stage = new VpnStageStatus(
                        previewMode,
                        previewMode != Settings.Values.BridgeMode,
                        inTerminalStay,
                        previewStep,
                        nextPlan.Stages.Count,
                        null,
                        nextRetryUtc);
                    SetState(VpnState.Interrupted, notice);
                }
            }
        }
        catch (Exception exception)
        {
            Log("The connection supervisor stopped", exception, isRun: IsLogEnabled);
        }
        finally
        {
            lock (AttemptGate)
            {
                AttemptCancellation?.Dispose();
                AttemptCancellation = null;
            }
        }
    }

    #endregion

    #region Single Connection Attempt

    async Task RunSessionAsync(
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
        Exit = null;
        BootstrapProgress = 0;
        BootstrapSummary = null;
        Stage = new VpnStageStatus(activeMode, isFallback, isTerminalStay, stepNumber, totalSteps, null, null);
        SetState(VpnState.Preparing, null);

        ChildProcessRegistry.KillLeftovers();

        Binaries binaries = ActiveBinaries = Binaries.Resolve();
        binaries.InfrastructurePathRegistered = PermitInfrastructurePath;
        foreach (string description in binaries.Describe())
        {
            Log(description, isRun: IsLogEnabled);
        }

        lock (FirewallGate)
        {
            Firewall.Apply(Settings.Values.InternetLists, binaries);
        }

        TunnelPaths tunnel = TunnelListPaths(options, binaries);
        Log(ProgramListRules.Describe("Tunnel lists", options.TunnelLists), isRun: IsLogEnabled);
        foreach (string path in tunnel.Paths)
        {
            Log($"    {path}", isRun: IsLogEnabled);
        }

        ApplyKillSwitchSetting(binaries, tunnel, options);
        PermitAllInfrastructure(binaries);

        await WaitForNetworkAsync(token).ConfigureAwait(false);

        DateTimeOffset? stepDeadlineUtc = null;
        TimeSpan? remainingBudget = null;
        if (stageBudget is { } budget)
        {
            logStageStartOnce();
            TimeSpan remaining = budget - priorStageElapsed;
            if (remaining <= TimeSpan.FromSeconds(1))
            {
                throw new StageBudgetExpiredException($"Step time budget ({budget.TotalSeconds:0}s) for {activeMode} expired.");
            }

            remainingBudget = remaining;
            stepDeadlineUtc = DateTimeOffset.UtcNow + remaining;
        }

        Stage = new VpnStageStatus(activeMode, isFallback, isTerminalStay, stepNumber, totalSteps, stepDeadlineUtc, null);

        var torRunner = new TorRunner(TorJob);
        ActiveTor = torRunner;
        torRunner.BootstrapChanged += OnBootstrapChanged;
        torRunner.Exited += code => OnTorExited(torRunner, token, code);
        torRunner.ProcessStarted = async processId =>
        {
            PermitAllInfrastructure(binaries);
            CancellationTokenSource? previousCancellation = Interlocked.Exchange(
                ref InfrastructureCancellation,
                CancellationTokenSource.CreateLinkedTokenSource(token));
            Task? previousTask = Interlocked.Exchange(ref InfrastructureTask, null);
            if (previousCancellation is not null)
            {
                try { await previousCancellation.CancelAsync().ConfigureAwait(false); } catch { }
                if (previousTask is not null)
                {
                    await ObserveAsync(previousTask).ConfigureAwait(false);
                }

                previousCancellation.Dispose();
            }

            CancellationTokenSource? currentCancellation = InfrastructureCancellation;
            if (currentCancellation is not null)
            {
                InfrastructureTask = RunSafelyAsync(
                    inner => DiscoverInfrastructureAsync(binaries, processId, inner),
                    currentCancellation.Token,
                    operationName: nameof(DiscoverInfrastructureAsync));
            }
        };

        SetState(VpnState.Bootstrapping, null);
        int effectiveFallbackAttempt = isFallback ? Math.Max(1, stageRetries) : stageRetries;

        using (CancellationTokenSource localStartupCancellation = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            if (remainingBudget is { } remainingWindow)
            {
                TimeSpan startupFloor = TorRunner.ControlPortTimeout + TimeSpan.FromSeconds(LocalStartupHeadroomSeconds);
                localStartupCancellation.CancelAfter(remainingWindow > startupFloor ? remainingWindow : startupFloor);
            }

            Stopwatch preStartStopwatch = Stopwatch.StartNew();
            try
            {
                await torRunner.StartAsync(
                    options,
                    binaries,
                    localStartupCancellation.Token,
                    fallbackAttempt: effectiveFallbackAttempt,
                    explicitMode: activeMode,
                    dohLookupBudget: remainingBudget).ConfigureAwait(false);
            }
            catch (BridgeDnsResolutionException)
            {
                recordStageElapsed(preStartStopwatch.Elapsed);
                throw;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && localStartupCancellation.IsCancellationRequested)
            {
                throw new TimeoutException($"Starting local Tor process for {activeMode} timed out.");
            }
        }

        TorControlConnectedDuringAttempt = torRunner.ControlPortAuthenticated;
        PermitAllInfrastructure(binaries);

        Stopwatch bootstrapStopwatch = Stopwatch.StartNew();
        using (CancellationTokenSource connectBudgetCancellation = CancellationTokenSource.CreateLinkedTokenSource(token))
        {
            if (remainingBudget is { } connectWindow)
            {
                connectBudgetCancellation.CancelAfter(connectWindow);
                Stage = new VpnStageStatus(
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
                await WaitForBootstrapAsync(torRunner, connectBudgetCancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && connectBudgetCancellation.IsCancellationRequested)
            {
                throw new TimeoutException(
                    $"Connecting via {activeMode} exceeded its {stageBudget?.TotalSeconds:0}s step time limit (stuck at {BootstrapProgress}%).");
            }
            finally
            {
                recordStageElapsed(bootstrapStopwatch.Elapsed);
            }
        }

        TorBootstrappedDuringAttempt = true;
        Log($"Tor finished bootstrapping via {activeMode}", isRun: IsLogEnabled);

        SessionEndpoints endpoints = torRunner.Endpoints
            ?? throw new InvalidOperationException("Tor started without resolving its ports.");

        if (torRunner.ProcessId is int activeTorProcessId)
        {
            _ = binaries.DiscoverProcessImages(activeTorProcessId, TorJob);
        }

        SetState(VpnState.EstablishingTunnel, null);

        IReadOnlySet<string> excludedTunnels = GetActiveTunnelNames();
        IReadOnlyList<string> upstreamDns = NetworkProbe.GetUpstreamDnsServers(options.TunInterfaceName, excludedTunnels);
        string? defaultInterface = NetworkProbe.GetDefaultInterfaceName(options.TunInterfaceName, excludedTunnels);
        Log(
            $"Upstream DNS: [{string.Join(", ", upstreamDns)}] -> DoH direct={EncryptedDns.SelectDirectResolver(upstreamDns)}, " +
            $"tor={EncryptedDns.SelectTorResolver(upstreamDns)}",
            isRun: IsLogEnabled);
        Log($"Default interface before the tunnel: {defaultInterface ?? "unknown"}", isRun: IsLogEnabled);

        var singBoxRunner = new SingBoxRunner(SingBoxJob)
        {
            BinariesUpdated = updated =>
            {
                ActiveBinaries = updated;
                PermitAllInfrastructure(updated);
            }
        };
        ActiveSingBox = singBoxRunner;
        singBoxRunner.Exited += code => OnSingBoxExited(singBoxRunner, token, code);
        await singBoxRunner.StartAsync(options, binaries, endpoints, upstreamDns, defaultInterface, token).ConfigureAwait(false);

        string activeTunnelName = ActiveSingBox.ActiveInterfaceName ?? options.TunInterfaceName;
        lock (TunnelNamesGate)
        {
            KnownTunnelNames.Add(activeTunnelName);
            foreach (string name in ActiveSingBox.SessionInterfaceNames)
            {
                KnownTunnelNames.Add(name);
            }
        }

        if (KillSwitch.IsArmed)
        {
            int? interfaceIndex = NetworkProbe.GetInterfaceIndex(activeTunnelName);
            if (interfaceIndex is null)
            {
                throw new InvalidOperationException(
                    $"The tunnel adapter {activeTunnelName} has no interface index, so the kill switch cannot be opened for it.");
            }

            if (!KillSwitch.OpenTunnel(interfaceIndex.Value))
            {
                throw new IOException("Opening the tunnel permission failed; traffic remains blocked.");
            }
        }

        token.ThrowIfCancellationRequested();

        ConnectedDuringAttempt = true;
        ConsecutiveFailures = 0;
        Stage = new VpnStageStatus(activeMode, isFallback, isTerminalStay, stepNumber, totalSteps, null, null);
        SetState(VpnState.Connected, null);

        StartStatsLoop(token);
        VerificationTask = RunSafelyAsync(
            inner => VerifyTunnelAsync(inner),
            token,
            operationName: nameof(VerifyTunnelAsync));
        BridgeRefreshTask = RunSafelyAsync(
            inner => BridgeProvider.RefreshThroughTorAsync(options, endpoints.SocksPort, inner),
            token,
            operationName: nameof(BridgeProvider.RefreshThroughTorAsync));

        await MonitorHealthAsync(token).ConfigureAwait(false);
    }

    async Task WaitForBootstrapAsync(TorRunner torRunner, CancellationToken token)
    {
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task bootstrapTask = torRunner.WaitForBootstrapAsync(linked.Token);
        Task watchdogTask = WatchForStallAsync(torRunner, linked.Token);
        Task? firstCompleted = null;

        try
        {
            firstCompleted = await Task.WhenAny(bootstrapTask, watchdogTask).ConfigureAwait(false);
            await firstCompleted.ConfigureAwait(false);
        }
        finally
        {
            await linked.CancelAsync().ConfigureAwait(false);
            await ObserveAsync(firstCompleted == bootstrapTask ? watchdogTask : bootstrapTask).ConfigureAwait(false);
        }
    }

    async Task WatchForStallAsync(TorRunner torRunner, CancellationToken token)
    {
        TimeSpan allowance = StallAllowance(torRunner.BridgeLines);
        int lastProgress = BootstrapProgress;
        long lastReadBytes = -1L;
        DateTime stillSince = DateTime.UtcNow;

        while (true)
        {
            await Task.Delay(StallPollInterval, token).ConfigureAwait(false);

            int currentProgress = BootstrapProgress;
            long readBytes = await ReadBytesReceivedAsync(torRunner, token).ConfigureAwait(false);

            if (readBytes >= 0 && lastReadBytes < 0)
            {
                lastReadBytes = readBytes;
            }

            bool moved = currentProgress != lastProgress ||
                         (readBytes >= 0 && readBytes - lastReadBytes >= StallByteThreshold);

            if (moved)
            {
                lastProgress = currentProgress;
                lastReadBytes = Math.Max(lastReadBytes, readBytes);
                stillSince = DateTime.UtcNow;
                continue;
            }

            if (!Network.HasUsableNetwork)
            {
                stillSince = DateTime.UtcNow;
                continue;
            }

            TimeSpan stillDuration = DateTime.UtcNow - stillSince;
            if (stillDuration >= allowance)
            {
                throw new TimeoutException(
                    $"Tor made no progress for {stillDuration.TotalSeconds:0} seconds, stuck at {currentProgress}%.");
            }
        }
    }

    async Task WaitForNetworkAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();

        if (Network.HasUsableNetwork)
        {
            AttemptHasNetwork = true;
            return;
        }

        Log("No network is up; waiting for one before starting Tor", isRun: IsLogEnabled);
        SetState(VpnState.WaitingForNetwork, null);

        while (!Network.HasUsableNetwork)
        {
            await Task.Delay(NetworkWaitPollInterval, token).ConfigureAwait(false);
        }

        AttemptHasNetwork = true;
        Log("A network is up", isRun: IsLogEnabled);
        SetState(VpnState.Preparing, null);
    }

    async Task DiscoverInfrastructureAsync(Binaries binaries, int rootProcessId, CancellationToken cancellationToken)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            IReadOnlyList<string> snapshot = ProcessTree.GetImagePaths(rootProcessId, TorJob.Contains);
            _ = binaries.DiscoverProcessImages(snapshot);
            foreach (string imagePath in snapshot)
            {
                PermitInfrastructurePath(imagePath);
            }

            await Task.Delay(
                stopwatch.Elapsed < DiscoveryFastWindow ? DiscoveryFastPollInterval : DiscoverySlowPollInterval,
                cancellationToken).ConfigureAwait(false);
        }
    }

    async Task MonitorHealthAsync(CancellationToken cancellationToken)
    {
        int consecutiveCheckFailures = 0;

        while (true)
        {
            await Task.Delay(HealthCheckInterval, cancellationToken).ConfigureAwait(false);

            int routeFailures = ActiveSingBox?.TakeRouteFailures() ?? 0;
            if (routeFailures >= RouteFailuresBeforeGivingUp)
            {
                throw new InvalidOperationException(
                    $"The tunnel has no way out to the network ({routeFailures} failed connection(s) in the last health window).");
            }

            TorControlClient? control = ActiveTor?.Control;
            bool healthy = control is { IsConnected: true } &&
                           await control.IsCircuitEstablishedAsync(cancellationToken).ConfigureAwait(false);

            if (healthy)
            {
                if (consecutiveCheckFailures > 0)
                {
                    Log("Tor has a usable circuit again", isRun: IsLogEnabled);
                }

                consecutiveCheckFailures = 0;
                continue;
            }

            consecutiveCheckFailures++;
            Log($"Tor reports no usable circuit ({consecutiveCheckFailures} check(s) in a row)", isRun: IsLogEnabled);

            if (consecutiveCheckFailures >= HealthFailuresBeforeGivingUp)
            {
                throw new InvalidOperationException("The connection stopped carrying traffic.");
            }
        }
    }

    async Task VerifyTunnelAsync(CancellationToken cancellationToken)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            await RefreshExitInfoAsync(cancellationToken).ConfigureAwait(false);
            await RefreshEntryInfoAsync(cancellationToken).ConfigureAwait(false);

            if (Settings.Values.TunnelLists.Mode == ProgramListMode.Whitelist)
            {
                if (Exit is not null)
                {
                    Log("Verified: Tor SOCKS exit confirmed for tunnel whitelist session", isRun: IsLogEnabled);
                    return;
                }

                SetConnectedNotice(new VpnNotice(VpnNoticeKind.TunnelUnverified), cancellationToken);
                return;
            }

            bool reachableThroughTunnel = await ReachableWithoutProxyAsync(cancellationToken).ConfigureAwait(false);
            if (reachableThroughTunnel)
            {
                Log("Verified: traffic with no proxy configured reaches the internet through the tunnel", isRun: IsLogEnabled);
                return;
            }

            if (Exit is null)
            {
                Log("Neither the direct path nor Tor's SOCKS port could reach the internet yet", isRun: IsLogEnabled);
                SetConnectedNotice(new VpnNotice(VpnNoticeKind.TunnelUnverified), cancellationToken);
                return;
            }

            VpnNotice? diagnosis = ConflictDetector.Diagnose(
                ActiveSingBox?.ActiveInterfaceName ?? Settings.Values.TunInterfaceName,
                GetActiveTunnelNames());

            Log("Tor is reachable through its SOCKS port, but traffic sent through the tunnel is not getting out.", isRun: IsLogEnabled);
            if (diagnosis is not null)
            {
                Log(diagnosis.FormatTechnical(), isRun: IsLogEnabled);
            }

            SetConnectedNotice(diagnosis ?? new VpnNotice(VpnNoticeKind.TunnelBlockedUnknown), cancellationToken);
        }
        catch (OperationCanceledException)
        {
            // Session ended while verifying.
        }
        catch (Exception exception)
        {
            Log("Verifying the tunnel failed", exception, isRun: IsLogEnabled);
        }
        finally
        {
            stopwatch.Stop();
            Log($"VpnService.VerifyTunnelAsync finished; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}", isRun: IsLogEnabled);
        }
    }

    static async Task<bool> ReachableWithoutProxyAsync(CancellationToken cancellationToken)
    {
        string[] probeUrls = TunnelProbeUrls is { Length: > 0 } configured
            ? configured
            : [$"https://{EncryptedDns.PrimaryQuad9Ipv4}/"];
        int attempts = Math.Max(1, TunnelProbeAttempts);
        int attemptIndex = 0;

        TimeSpan totalTimeout = TimeSpan.FromMilliseconds(
            (TunnelProbeRequestTimeout.TotalMilliseconds + TunnelProbeRetryDelay.TotalMilliseconds) * attempts + 5000);

        try
        {
            return await ExecuteResilientlyAsync(
                async token =>
                {
                    int currentAttempt = Interlocked.Increment(ref attemptIndex) - 1;
                    string targetUrl = probeUrls[currentAttempt % probeUrls.Length];

                    using var handler = new SocketsHttpHandler
                    {
                        UseProxy = false,
                        AllowAutoRedirect = false,
                        ConnectTimeout = TunnelProbeConnectTimeout
                    };
                    using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
                    client.DefaultRequestHeaders.UserAgent.ParseAdd(AppConstants.NeutralHttpUserAgent);

                    using HttpResponseMessage response = await client
                        .GetAsync(targetUrl, token)
                        .WaitAsync(token)
                        .ConfigureAwait(false);

                    if ((int)response.StatusCode < 500)
                    {
                        return true;
                    }

                    throw new HttpRequestException($"Tunnel probe to {targetUrl} returned HTTP {(int)response.StatusCode}.");
                },
                exception => exception is HttpRequestException or IOException or TimeoutRejectedException ||
                             (exception is TaskCanceledException && !cancellationToken.IsCancellationRequested),
                cancellationToken,
                retryCount: Math.Max(0, attempts - 1),
                attemptTimeout: TunnelProbeRequestTimeout,
                totalTimeout: totalTimeout,
                retryDelay: TunnelProbeRetryDelay,
                operationName: nameof(ReachableWithoutProxyAsync)).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            Log($"Tunnel verification failed across {attempts} attempt(s): {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
            return false;
        }
    }

    async Task RefreshEntryInfoAsync(CancellationToken cancellationToken)
    {
        TorRunner? torRunner = ActiveTor;
        TorControlClient? control = torRunner?.Control;
        if (torRunner is null || control is not { IsConnected: true })
        {
            return;
        }

        try
        {
            EntryInfo? entry = await EntryNodeChecker
                .QueryAsync(control, torRunner.BridgeLines, cancellationToken)
                .ConfigureAwait(false);
            if (entry is null || cancellationToken.IsCancellationRequested)
            {
                return;
            }

            Entry = entry;
            Log($"Entry address {entry.Address}{(entry.CountryCode is null ? string.Empty : $" ({entry.CountryCode})")}", isRun: IsLogEnabled);
            RaiseStatus();
        }
        catch (OperationCanceledException)
        {
            // Session ended while querying entry relay.
        }
        catch (Exception exception)
        {
            Log("Reading the entry address failed", exception, isRun: IsLogEnabled);
        }
    }

    void StartStatsLoop(CancellationToken cancellationToken)
    {
        StatsTask = Task.Run(async () =>
        {
            long lastRead = 0;
            long lastWritten = 0;
            Stopwatch timer = Stopwatch.StartNew();
            TimeSpan lastSampleTime = timer.Elapsed;
            bool haveBaseline = false;

            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(StatsPollInterval, cancellationToken).ConfigureAwait(false);

                    TorControlClient? control = ActiveTor?.Control;
                    if (control is not { IsConnected: true })
                    {
                        continue;
                    }

                    long readBytes = await control.GetTrafficAsync(read: true, cancellationToken).ConfigureAwait(false);
                    long writtenBytes = await control.GetTrafficAsync(read: false, cancellationToken).ConfigureAwait(false);
                    TimeSpan currentSampleTime = timer.Elapsed;

                    double elapsedSeconds = (currentSampleTime - lastSampleTime).TotalSeconds;
                    double readRate = 0;
                    double writeRate = 0;

                    if (haveBaseline && elapsedSeconds > MinStatsElapsedSeconds)
                    {
                        readRate = Math.Max(0, readBytes - lastRead) / elapsedSeconds;
                        writeRate = Math.Max(0, writtenBytes - lastWritten) / elapsedSeconds;
                    }

                    lastRead = readBytes;
                    lastWritten = writtenBytes;
                    lastSampleTime = currentSampleTime;
                    haveBaseline = true;

                    BytesRead = readBytes;
                    BytesWritten = writtenBytes;
                    Traffic = new TrafficSnapshot(readBytes, writtenBytes, readRate, writeRate);
                    TrafficChanged?.Invoke(Traffic);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception exception)
                {
                    Log("Reading the traffic counters failed", exception, isRun: IsLogEnabled);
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

    #endregion

    #region Teardown And State Management

    async Task TearDownSessionAsync()
    {
        await TeardownGate.WaitAsync().ConfigureAwait(false);
        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            KillSwitch.CloseTunnel();
            await TearDownCoreAsync().ConfigureAwait(false);
        }
        finally
        {
            stopwatch.Stop();
            Log($"VpnService.TearDownSessionAsync finished; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}", isRun: IsLogEnabled);
            TeardownGate.Release();
        }
    }

    async Task TearDownCoreAsync()
    {
        SingBoxRunner? singBox = Interlocked.Exchange(ref ActiveSingBox, null);
        TorRunner? tor = Interlocked.Exchange(ref ActiveTor, null);
        if (tor is not null)
        {
            tor.BootstrapChanged -= OnBootstrapChanged;
        }

        CancellationTokenSource? infraCancellation = Interlocked.Exchange(ref InfrastructureCancellation, null);
        if (infraCancellation is not null)
        {
            try { await infraCancellation.CancelAsync().ConfigureAwait(false); } catch { }
        }

        Task?[] sessionTasks =
        [
            Interlocked.Exchange(ref StatsTask, null),
            Interlocked.Exchange(ref VerificationTask, null),
            Interlocked.Exchange(ref BridgeRefreshTask, null),
            Interlocked.Exchange(ref InfrastructureTask, null)
        ];

        foreach (Task? task in sessionTasks)
        {
            if (task is not null)
            {
                try
                {
                    await task.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Expected on attempt cancellation.
                }
                catch (Exception error)
                {
                    Log("Finishing canceled session work failed", error, isRun: IsLogEnabled);
                }
            }
        }

        infraCancellation?.Dispose();

        if (singBox is not null)
        {
            lock (TunnelNamesGate)
            {
                if (!string.IsNullOrWhiteSpace(singBox.ActiveInterfaceName))
                {
                    KnownTunnelNames.Add(singBox.ActiveInterfaceName);
                }

                foreach (string name in singBox.SessionInterfaceNames)
                {
                    KnownTunnelNames.Add(name);
                }
            }

            try
            {
                await singBox.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                Log("Stopping sing-box during session teardown failed", exception, isRun: IsLogEnabled);
            }

            lock (TunnelNamesGate)
            {
                KnownTunnelNames.RemoveWhere(static name => !NetworkProbe.AdapterExists(name));
            }
        }

        if (tor is not null)
        {
            if (BootstrapProgress < 100)
            {
                tor.RequestImmediateStop();
            }

            try
            {
                await tor.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                Log("Stopping Tor during session teardown failed", exception, isRun: IsLogEnabled);
            }
        }

        BridgeNameResolver.Clear();
        ChildProcessRegistry.Clear();

        BytesRead = 0;
        BytesWritten = 0;
        Traffic = TrafficSnapshot.Empty;
        Exit = null;
        Entry = null;
        BootstrapProgress = 0;
        BootstrapSummary = null;
    }

    void SynchronizeKillSwitchPreference(SettingsValues options, bool forceClearExplicitDisconnectWhenOn)
    {
        bool killSwitchTurnedOn = options.KillSwitch && !LastKillSwitchPreference;
        LastKillSwitchPreference = options.KillSwitch;

        bool shouldApply = WantConnected ||
                           KillSwitch.IsArmed ||
                           killSwitchTurnedOn ||
                           (forceClearExplicitDisconnectWhenOn && options.KillSwitch) ||
                           !ExplicitlyDisconnected;
        if (!shouldApply)
        {
            return;
        }

        if (killSwitchTurnedOn || (forceClearExplicitDisconnectWhenOn && options.KillSwitch))
        {
            ExplicitlyDisconnected = false;
        }

        try
        {
            Binaries binaries = ActiveBinaries ??= Binaries.Resolve();
            ApplyKillSwitchSetting(binaries, TunnelListPaths(options, binaries), options);
        }
        catch (Exception exception)
        {
            Log("Applying updated kill switch rules failed", exception, isRun: IsLogEnabled);
        }
    }

    void ApplyKillSwitchSetting(Binaries binaries, TunnelPaths tunnel, SettingsValues? options = null)
    {
        if ((options ?? Settings.Values).KillSwitch)
        {
            if (!KillSwitch.Arm(KillSwitchGuard.BuildPermitList(binaries, tunnel.Bypass), tunnel.KeepToTunnel))
            {
                throw new IOException("The requested traffic protection could not be installed.");
            }

            SyncConnectivityGuard();
            return;
        }

        if (KillSwitch.IsArmed)
        {
            Log("The kill switch setting is off; removing the block", isRun: IsLogEnabled);
            KillSwitch.Disarm();
        }

        SyncConnectivityGuard();
    }

    void SyncConnectivityGuard()
    {
        if (WantConnected || KillSwitch.IsArmed)
        {
            ConnectivityGuard.Engage();
        }
        else
        {
            ConnectivityGuard.Release();
        }
    }

    IReadOnlySet<string> GetActiveTunnelNames()
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            Settings.Values.TunInterfaceName
        };

        SingBoxRunner? singBox = ActiveSingBox;
        if (singBox is not null)
        {
            if (!string.IsNullOrWhiteSpace(singBox.ActiveInterfaceName))
            {
                result.Add(singBox.ActiveInterfaceName);
            }

            foreach (string name in singBox.SessionInterfaceNames)
            {
                result.Add(name);
            }
        }

        lock (TunnelNamesGate)
        {
            foreach (string name in KnownTunnelNames)
            {
                result.Add(name);
            }
        }

        return result;
    }

    void OnNetworkChanged(bool usable, bool lost)
    {
        if (!WantConnected)
        {
            return;
        }

        if (usable && !lost && AttemptHasNetwork)
        {
            Log("The network arrived; the current attempt is already using it", isRun: IsLogEnabled);
            return;
        }

        EndAttempt(AttemptEnd.Restart, new VpnNotice(usable ? VpnNoticeKind.NetworkChanged : VpnNoticeKind.NetworkLost));
    }

    void OnSettingsChanged(SettingsEffect effect)
    {
        if (Volatile.Read(ref SuppressSettingsEffectDepth) > 0)
        {
            return;
        }

        _ = RunSafelyAsync(async token =>
        {
            if (Volatile.Read(ref Disposed) != 0)
            {
                return;
            }

            if (effect.HasFlag(SettingsEffect.Internet))
            {
                await Task.Run(ApplyInternetLists, token).ConfigureAwait(false);
            }

            if (effect.HasFlag(SettingsEffect.Connection))
            {
                await ApplySettingsChangesAsync("Settings changed.").ConfigureAwait(false);
            }
        });
    }

    void OnBootstrapChanged(BootstrapStatus status)
    {
        bool shouldRaise;
        lock (StateGate)
        {
            BootstrapProgress = status.Progress;
            BootstrapSummary = status.Summary;
            shouldRaise = State is VpnState.Preparing or VpnState.Bootstrapping;
        }

        if (shouldRaise)
        {
            RaiseStatus();
        }
    }

    void OnTorExited(TorRunner runner, CancellationToken attemptToken, int exitCode)
    {
        if (!ReferenceEquals(runner, ActiveTor) || !IsActiveAttemptToken(attemptToken))
        {
            return;
        }

        if (exitCode != 0 && !IsOsSessionTerminationExitCode(exitCode) &&
            ActiveBinaries?.Tor is { Source: BinarySource.SystemPath } torBinary)
        {
            Binaries.MarkFaulty(torBinary);
        }

        Log($"Tor stopped unexpectedly (exit code {exitCode})", isRun: IsLogEnabled);
        TryEndSpecificAttempt(attemptToken, AttemptEnd.Failure, new VpnNotice(VpnNoticeKind.TorStoppedUnexpectedly, ExitCode: exitCode));
    }

    void OnSingBoxExited(SingBoxRunner runner, CancellationToken attemptToken, int exitCode)
    {
        if (!ReferenceEquals(runner, ActiveSingBox) || !IsActiveAttemptToken(attemptToken))
        {
            return;
        }

        if (exitCode != 0 && !IsOsSessionTerminationExitCode(exitCode) &&
            ActiveBinaries?.SingBox is { Source: BinarySource.SystemPath } singBoxBinary)
        {
            Binaries.MarkFaulty(singBoxBinary);
        }

        Log($"The tunnel stopped unexpectedly (exit code {exitCode})", isRun: IsLogEnabled);
        TryEndSpecificAttempt(attemptToken, AttemptEnd.Failure, new VpnNotice(VpnNoticeKind.TunnelStoppedUnexpectedly, ExitCode: exitCode));
    }

    void SetConnectedNotice(VpnNotice notice, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return;
        }

        lock (StateGate)
        {
            if (cancellationToken.IsCancellationRequested || State != VpnState.Connected)
            {
                return;
            }

            State = VpnState.Connected;
            CurrentNotice = notice;
        }

        RaiseStatus();
        Log($"State: Connected ({notice.FormatTechnical()})", isRun: IsLogEnabled);
    }

    void SetState(VpnState state, VpnNotice? notice)
    {
        lock (StateGate)
        {
            State = state;
            CurrentNotice = notice;
        }

        RaiseStatus();
        string stageInfo = Stage is { } currentStage
            ? $" [mode={currentStage.Mode}, step={currentStage.StepNumber}/{currentStage.TotalSteps}, fallback={currentStage.IsFallback}, stay={currentStage.IsTerminalStay}]"
            : string.Empty;
        string? detail = notice?.FormatTechnical();
        Log($"State: {state}{stageInfo}{(detail is null ? string.Empty : $" ({detail})")}", isRun: IsLogEnabled);
    }

    void RaiseStatus()
    {
        try
        {
            StatusChanged?.Invoke(CurrentStatus);
        }
        catch (Exception exception)
        {
            Log("A StatusChanged handler threw", exception, isRun: IsLogEnabled);
        }
    }

    CancellationToken BeginAttempt()
    {
        lock (AttemptGate)
        {
            AttemptHasNetwork = false;
            AttemptCancellation?.Dispose();
            AttemptCancellation = new CancellationTokenSource();

            if (PendingEnd != AttemptEnd.None)
            {
                AttemptCancellation.Cancel();
            }

            return AttemptCancellation.Token;
        }
    }

    void EndAttempt(AttemptEnd end, VpnNotice? notice)
    {
        CancellationTokenSource? attempt;
        lock (AttemptGate)
        {
            if (end >= PendingEnd)
            {
                PendingEnd = end;
                PendingNotice = notice;
            }

            attempt = AttemptCancellation;
        }

        try
        {
            attempt?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Attempt finished concurrently; BeginAttempt observes PendingEnd.
        }
    }

    (AttemptEnd End, VpnNotice? Notice) TakeAttemptEnd()
    {
        lock (AttemptGate)
        {
            (AttemptEnd End, VpnNotice? Notice) result = (PendingEnd, PendingNotice);
            PendingEnd = AttemptEnd.None;
            PendingNotice = null;
            return result;
        }
    }

    void CancelCurrentAttempt()
    {
        CancellationTokenSource? attempt;
        lock (AttemptGate)
        {
            attempt = AttemptCancellation;
        }

        try
        {
            attempt?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed.
        }
    }

    CancellationToken CurrentAttemptToken()
    {
        lock (AttemptGate)
        {
            try
            {
                return AttemptCancellation?.Token ?? CancellationToken.None;
            }
            catch (ObjectDisposedException)
            {
                return CancellationToken.None;
            }
        }
    }

    bool IsActiveAttemptToken(CancellationToken attemptToken)
    {
        lock (AttemptGate)
        {
            return AttemptCancellation is not null && AttemptCancellation.Token == attemptToken;
        }
    }

    void TryEndSpecificAttempt(CancellationToken attemptToken, AttemptEnd end, VpnNotice notice)
    {
        CancellationTokenSource? target;
        lock (AttemptGate)
        {
            if (AttemptCancellation is null || AttemptCancellation.Token != attemptToken)
            {
                return;
            }

            if (end >= PendingEnd)
            {
                PendingEnd = end;
                PendingNotice = notice;
            }

            target = AttemptCancellation;
        }

        try
        {
            target.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Attempt already ended.
        }
    }

    void ClearStaleFailureEnd()
    {
        lock (AttemptGate)
        {
            if (PendingEnd == AttemptEnd.Failure)
            {
                PendingEnd = AttemptEnd.None;
                PendingNotice = null;
            }
        }
    }

    void PermitInfrastructurePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        KillSwitch.PermitProgram(path);
        Firewall.PermitProgram(path);
    }

    void PermitAllInfrastructure(Binaries binaries)
    {
        foreach (string path in binaries.InfrastructurePaths)
        {
            PermitInfrastructurePath(path);
        }
    }

    static void LogStageStart(BridgeMode mode, int stepNumber, int totalSteps, TimeSpan? budget) =>
        Log(
            budget is { } duration
                ? $"Fallback chain step {stepNumber}/{totalSteps}: trying {mode} (time budget {duration.TotalSeconds:0}s)"
                : $"Connection step {stepNumber}/{totalSteps}: trying {mode}",
            isRun: IsLogEnabled);

    static TimeSpan BackoffFor(int failures)
    {
        double[] steps = RetryBackoffSeconds;
        if (steps is not { Length: > 0 })
        {
            return TimeSpan.FromSeconds(2);
        }

        int index = Math.Clamp(failures - 1, 0, steps.Length - 1);
        return TimeSpan.FromSeconds(Math.Max(0, steps[index]));
    }

    static async Task<long> ReadBytesReceivedAsync(TorRunner torRunner, CancellationToken token)
    {
        TorControlClient? control = torRunner.Control;
        if (control is not { IsConnected: true })
        {
            return -1;
        }

        return await control.TryGetTrafficBytesAsync(read: true, token).ConfigureAwait(false) ?? -1;
    }

    static async Task ObserveAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Canceled cooperatively.
        }
        catch (Exception exception)
        {
            Log($"A task that was no longer needed ended with {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
        }
    }

    static bool IsOsSessionTerminationExitCode(int exitCode) =>
        exitCode is OsSessionLogoffExitCode or OsControlCExitCode;

    static TunnelPaths TunnelListPaths(SettingsValues settings, Binaries binaries)
    {
        var policy = new NetworkPolicy(settings, binaries);
        return new TunnelPaths(policy.TunnelPaths, policy.DirectPaths, policy.TunnelOnlyPaths);
    }

    static void PurgeTransientSessionState(bool includeTorCache)
    {
        try
        {
            string[] sessionFiles =
            [
                AppPaths.SingBoxConfigFile,
                AppPaths.SingBoxConfigFile + ".tmp",
                AppPaths.TorRcFile,
                AppPaths.TorRcFile + ".tmp"
            ];

            foreach (string sessionFile in sessionFiles)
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
        catch (Exception exception)
        {
            Log("Purging transient session state failed", exception, isRun: IsLogEnabled);
        }
    }

    enum AttemptEnd
    {
        None,
        Failure,
        Restart,
        Stop
    }

    sealed class StageBudgetExpiredException(string message) : TimeoutException(message);

    sealed record TunnelPaths(
        IReadOnlyList<string> Paths,
        IReadOnlyList<string> Bypass,
        IReadOnlyList<string>? KeepToTunnel);

    #endregion
}
