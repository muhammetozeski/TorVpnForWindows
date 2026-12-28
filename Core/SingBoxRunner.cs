using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Manages the lifecycle of <c>sing-box.exe</c>, bringing up the Wintun adapter with automatic
/// conflict-free subnet, IPv4-only fallback, adapter-name rotation, and bundled-binary recovery.
/// </summary>
[ShowInUISection(AdvancedSection.TunnelAndDns, Order = 19)]
public sealed class SingBoxRunner : IAsyncDisposable
{
    const bool IsLogEnabled = true;
    const string SingBoxLabel = "sing-box.exe";
    const string MarkerNoRouteToInternet = "no route to internet";
    const string MarkerSetIpv4Address = "set ipv4 address";
    const string MarkerSetIpv6Address = "set ipv6 address";
    const string MarkerCreateTun = "create tun";
    const string MarkerWintun = "wintun";
    const string MarkerFileAlreadyExists = "Cannot create a file when that file already exists";
    const string MarkerConfigureTun = "configure tun interface";
    const string MarkerSingBoxStarted = "sing-box started";
    const double MinRetryAdapterWaitMs = 1000;
    const double MaxRetryAdapterWaitMs = 5000;

    /// <summary>Maximum time waited for a leftover Wintun adapter to disappear before rotating to a clean name.</summary>
    [ShowInUI(Min = 1, Max = 120, Order = 1)]
    public static TimeSpan AdapterGoneTimeout = TimeSpan.FromSeconds(15);

    /// <summary>Maximum time waited for the Wintun adapter to report Up with its expected IPv4 address.</summary>
    [ShowInUI(Min = 3, Max = 180, Order = 2)]
    public static TimeSpan AdapterUpTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Polling interval while waiting for Wintun interface readiness.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 50, Max = 5000, Order = 3)]
    public static TimeSpan AdapterPollInterval = TimeSpan.FromMilliseconds(250);

    /// <summary>Brief settle pause after the Wintun adapter appears before enabling live exit notifications.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 0, Max = 5000, Order = 4)]
    public static TimeSpan AdapterAddressSettleDelay = TimeSpan.FromMilliseconds(500);

    /// <summary>Maximum in-place startup recovery iterations for subnet, IPv6, adapter-name, or PATH binary errors.</summary>
    [ShowInUI(Min = 1, Max = 16, Order = 5)]
    public static int MaxRecoveryAttempts = 6;

    readonly JobObject Job;
    readonly Lock InterfaceNamesGate = new();
    readonly HashSet<string> KnownSessionInterfaces = new(StringComparer.OrdinalIgnoreCase);

    Process? ActiveProcess;
    DomainRouter? ActiveRouter;
    TaskCompletionSource? StartedSignal;
    volatile bool StopRequested;
    volatile bool SuppressExitNotifications;
    volatile bool Ipv6ConfigurationFailed;
    volatile bool Ipv4ConfigurationFailed;
    volatile bool AdapterCreationFailed;
    int RouteFailures;

    /// <summary>Initializes a runner bound to <paramref name="job"/>.</summary>
    /// <param name="job">Windows Job object containing <c>sing-box.exe</c>.</param>
    public SingBoxRunner(JobObject job) => Job = job;

    /// <summary>Optional callback notified when a faulty <c>PATH</c> <c>sing-box.exe</c> falls back to the bundled binary.</summary>
    public Action<Binaries>? BinariesUpdated { get; set; }

    /// <summary>Active Wintun adapter name brought up for this session.</summary>
    public string? ActiveInterfaceName { get; private set; }

    /// <summary>Active IPv4 CIDR assigned to the Wintun adapter.</summary>
    public string? ActiveTunIpv4 { get; private set; }

    /// <summary>Whether <c>sing-box.exe</c> is currently running.</summary>
    public bool IsRunning => !ChildProcess.TryGetExitCode(ActiveProcess, out _);

    /// <summary>Every tunnel adapter name attempted or brought up during this session.</summary>
    public IReadOnlySet<string> SessionInterfaceNames
    {
        get
        {
            lock (InterfaceNamesGate)
            {
                return new HashSet<string>(KnownSessionInterfaces, StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    /// <summary>Raised when <c>sing-box.exe</c> terminates unexpectedly.</summary>
    public event Action<int>? Exited;

    /// <summary>Reads and resets the count of <c>no route to internet</c> errors reported since the previous call.</summary>
    /// <returns>Number of route failures observed since the last check.</returns>
    public int TakeRouteFailures() => Interlocked.Exchange(ref RouteFailures, 0);

    /// <summary>Applies updated website filter rules live inside <see cref="DomainRouter"/> without restarting <c>sing-box.exe</c>.</summary>
    /// <param name="filters">New website filtering settings snapshot.</param>
    public void UpdateWebsiteFilters(WebsiteFilters filters) => ActiveRouter?.UpdateFilters(filters);

    /// <summary>
    /// Generates <c>sing-box.json</c> and starts <c>sing-box.exe</c>, recovering automatically from
    /// wedged Wintun names, IPv4/IPv6 subnet collisions, missing IPv6 stacks, or faulty <c>PATH</c> binaries.
    /// </summary>
    /// <param name="settings">Effective profile preferences.</param>
    /// <param name="binaries">Resolved helper binaries.</param>
    /// <param name="endpoints">Allocated Tor loopback endpoints.</param>
    /// <param name="upstreamDnsServers">Active adapter upstream DNS servers captured before TUN startup.</param>
    /// <param name="defaultInterface">Physical egress interface name captured before TUN startup.</param>
    /// <param name="cancellationToken">Cancellation token aborting startup.</param>
    public async Task StartAsync(
        SettingsValues settings,
        Binaries binaries,
        SessionEndpoints endpoints,
        IReadOnlyList<string> upstreamDnsServers,
        string? defaultInterface,
        CancellationToken cancellationToken)
    {
        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            Binaries activeBinaries = binaries;
            string singBoxExecutable = activeBinaries.SingBox.Path;

            if (!File.Exists(singBoxExecutable))
            {
                throw new FileNotFoundException($"sing-box.exe is missing at {singBoxExecutable}.", singBoxExecutable);
            }

            string activeInterfaceName = settings.TunInterfaceName;
            RecordInterfaceName(activeInterfaceName);
            var rejectedInterfaces = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rejectedIpv4Cidrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rejectedIpv6Cidrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            bool forceIpv4Only = false;

            if (!await NetworkProbe.WaitForAdapterGoneAsync(
                    activeInterfaceName, AdapterGoneTimeout, cancellationToken).ConfigureAwait(false))
            {
                string fallbackInterface = NetworkProbe.SelectFallbackInterfaceName(activeInterfaceName, rejectedInterfaces);
                Log(
                    $"An adapter named {activeInterfaceName} is still present after {AdapterGoneTimeout.TotalSeconds:0.#} s; " +
                    $"switching this session to clean adapter name '{fallbackInterface}'",
                    isRun: IsLogEnabled);
                rejectedInterfaces.Add(activeInterfaceName);
                activeInterfaceName = fallbackInterface;
                RecordInterfaceName(activeInterfaceName);
            }

            int maxRecoveryAttempts = Math.Clamp(MaxRecoveryAttempts, 1, 16);
            for (int attempt = 1; attempt <= maxRecoveryAttempts; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                string selectedIpv4 = NetworkProbe.SelectConflictFreeTunIpv4Cidr(
                    SingBoxConfigBuilder.TunIpv4,
                    activeInterfaceName,
                    rejectedIpv4Cidrs,
                    occupiedOverride: NetworkProbe.GetOccupiedIpv4Subnets(
                        activeInterfaceName,
                        includeOnionMapRange: true,
                        activeOnionMapRange: endpoints.EffectiveOnionMapRange,
                        additionalExcludedNames: null),
                    activeOnionMapRange: endpoints.EffectiveOnionMapRange);
                string selectedIpv6 = NetworkProbe.SelectConflictFreeTunIpv6Cidr(
                    SingBoxConfigBuilder.TunIpv6,
                    activeInterfaceName,
                    rejectedIpv6Cidrs,
                    occupiedOverride: NetworkProbe.GetOccupiedIpv6Subnets(activeInterfaceName, additionalExcludedNames: null));

                Ipv4ConfigurationFailed = false;
                Ipv6ConfigurationFailed = false;
                AdapterCreationFailed = false;
                SuppressExitNotifications = true;
                ActiveInterfaceName = activeInterfaceName;

                try
                {
                    if (attempt > 1 && ActiveRouter is not null)
                    {
                        ActiveRouter.RotateDirectBridgePort();
                    }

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
                catch (Exception exception) when (!cancellationToken.IsCancellationRequested &&
                                                  attempt < maxRecoveryAttempts &&
                                                  (Ipv4ConfigurationFailed ||
                                                   Ipv6ConfigurationFailed ||
                                                   AdapterCreationFailed ||
                                                   activeBinaries.SingBox.Source == BinarySource.SystemPath))
                {
                    string previousInterfaceName = activeInterfaceName;
                    await StopAsync().ConfigureAwait(false);

                    bool canFallbackFromPath = activeBinaries.SingBox.Source == BinarySource.SystemPath &&
                                               File.Exists(AppPaths.BundledSingBoxExe);
                    bool hostIpv6RefusalOnly = Ipv6ConfigurationFailed && !Ipv4ConfigurationFailed && !AdapterCreationFailed;

                    if (canFallbackFromPath &&
                        !hostIpv6RefusalOnly &&
                        ((!Ipv4ConfigurationFailed && !Ipv6ConfigurationFailed && !AdapterCreationFailed) || attempt >= 2))
                    {
                        Binaries.MarkFaulty(activeBinaries.SingBox);
                        activeBinaries = activeBinaries.WithBundledSingBoxFallback(AppPaths.BundledSingBoxExe);
                        BinariesUpdated?.Invoke(activeBinaries);
                        if (AdapterCreationFailed)
                        {
                            rejectedInterfaces.Add(activeInterfaceName);
                            activeInterfaceName = NetworkProbe.SelectFallbackInterfaceName(settings.TunInterfaceName, rejectedInterfaces);
                            RecordInterfaceName(activeInterfaceName);
                        }

                        if (Ipv4ConfigurationFailed)
                        {
                            rejectedIpv4Cidrs.Add(selectedIpv4);
                        }

                        if (Ipv6ConfigurationFailed && !forceIpv4Only)
                        {
                            rejectedIpv6Cidrs.Add(selectedIpv6);
                            forceIpv4Only = true;
                        }

                        Log($"PATH sing-box failed ({exception.Message}); retrying in-place with bundled sing-box.exe", isRun: IsLogEnabled);
                    }
                    else if (Ipv4ConfigurationFailed)
                    {
                        rejectedIpv4Cidrs.Add(selectedIpv4);
                        Log($"TUN IPv4 assignment failed for '{selectedIpv4}' ({exception.GetType().Name}); retrying immediately with a new conflict-free subnet", isRun: IsLogEnabled);
                    }
                    else if (Ipv6ConfigurationFailed)
                    {
                        if (!forceIpv4Only)
                        {
                            rejectedIpv6Cidrs.Add(selectedIpv6);
                            forceIpv4Only = true;
                            Log($"The adapter refused IPv6 address '{selectedIpv6}' ({exception.GetType().Name}); retrying in IPv4-only mode", isRun: IsLogEnabled);
                        }
                    }
                    else if (AdapterCreationFailed)
                    {
                        rejectedInterfaces.Add(activeInterfaceName);
                        string nextInterface = NetworkProbe.SelectFallbackInterfaceName(settings.TunInterfaceName, rejectedInterfaces);
                        Log($"Wintun could not open '{activeInterfaceName}'; retrying immediately with adapter name '{nextInterface}'", isRun: IsLogEnabled);
                        activeInterfaceName = nextInterface;
                        RecordInterfaceName(activeInterfaceName);
                    }

                    if (string.Equals(previousInterfaceName, activeInterfaceName, StringComparison.OrdinalIgnoreCase))
                    {
                        TimeSpan retryWait = TimeSpan.FromMilliseconds(
                            Math.Clamp(AdapterGoneTimeout.TotalMilliseconds, MinRetryAdapterWaitMs, MaxRetryAdapterWaitMs));
                        await NetworkProbe.WaitForAdapterGoneAsync(previousInterfaceName, retryWait, cancellationToken).ConfigureAwait(false);
                    }
                }
                catch
                {
                    await StopAsync().ConfigureAwait(false);
                    throw;
                }
                finally
                {
                    SuppressExitNotifications = false;
                }
            }
        }
        finally
        {
            stopwatch.Stop();
            Log(
                $"SingBoxRunner.StartAsync finished; adapter={ActiveInterfaceName ?? "none"}; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}",
                isRun: IsLogEnabled);
        }
    }

    /// <summary>Kills <c>sing-box.exe</c> immediately to drop the Wintun adapter before tearing down the kill switch.</summary>
    public void RequestImmediateStop()
    {
        StopRequested = true;
        ChildProcess.KillImmediately(ActiveProcess, SingBoxLabel);
    }

    /// <summary>Stops <c>sing-box.exe</c> and releases its process handle and live <see cref="DomainRouter"/>.</summary>
    public async Task StopAsync()
    {
        StopRequested = true;
        DomainRouter? router = Interlocked.Exchange(ref ActiveRouter, null);
        Process? process = Interlocked.Exchange(ref ActiveProcess, null);
        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            if (process is not null)
            {
                await ChildProcess.StopAsync(Job, process).ConfigureAwait(false);
            }

            if (router is not null)
            {
                await router.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            stopwatch.Stop();
            if (process is not null || router is not null)
            {
                Log($"SingBoxRunner.StopAsync finished; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}", isRun: IsLogEnabled);
            }
        }
    }

    /// <summary>Stops <c>sing-box.exe</c> asynchronously.</summary>
    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    #region Internal Launch And Readiness

    /// <summary>Records <paramref name="name"/> in <see cref="KnownSessionInterfaces"/> so all attempted Wintun names are excluded from physical probes.</summary>
    /// <param name="name">Adapter name attempted or created during this session.</param>
    void RecordInterfaceName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return;
        }

        lock (InterfaceNamesGate)
        {
            KnownSessionInterfaces.Add(name);
        }
    }

    /// <summary>Writes <c>sing-box.json</c>, launches <c>sing-box.exe</c>, and waits until the Wintun interface binds <paramref name="selectedIpv4"/>.</summary>
    /// <param name="settings">Effective profile preferences.</param>
    /// <param name="binaries">Resolved helper binaries.</param>
    /// <param name="endpoints">Allocated Tor loopback endpoints.</param>
    /// <param name="upstreamDnsServers">Active adapter upstream DNS servers.</param>
    /// <param name="defaultInterface">Physical egress interface name.</param>
    /// <param name="forceIpv4Only">Whether IPv6 TUN assignment was disabled after an adapter refusal.</param>
    /// <param name="activeInterfaceName">Selected Wintun adapter name for this attempt.</param>
    /// <param name="selectedIpv4">Conflict-free IPv4 CIDR for the Wintun interface.</param>
    /// <param name="selectedIpv6">Conflict-free IPv6 CIDR for the Wintun interface.</param>
    /// <param name="cancellationToken">Cancellation token aborting startup.</param>
    async Task StartOnceAsync(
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
        string singBoxExecutable = binaries.SingBox.Path;
        bool hasGlobalIpv6 = !forceIpv4Only && NetworkProbe.HasGlobalIpv6(activeInterfaceName, SessionInterfaceNames);
        if (ActiveRouter is null)
        {
            var router = new DomainRouter(settings.WebsiteFilters, endpoints.SocksPort, upstreamDnsServers, hasGlobalIpv6);
            router.Start();
            ActiveRouter = router;
        }
        else
        {
            ActiveRouter.UpdateFilters(settings.WebsiteFilters);
        }

        string configJson = SingBoxConfigBuilder.Build(
            settings,
            endpoints,
            new NetworkPolicy(settings, binaries),
            upstreamDnsServers,
            forceIpv4Only,
            defaultInterface,
            tunIpv4Override: selectedIpv4,
            tunIpv6Override: selectedIpv6,
            interfaceNameOverride: activeInterfaceName,
            excludedTunnelNames: SessionInterfaceNames,
            routerEndpoints: ActiveRouter.Endpoints);

        AtomicFile.WriteAllText(AppPaths.SingBoxConfigFile, configJson);
        Log($"Tunnel configuration written to {AppPaths.SingBoxConfigFile} (adapter={activeInterfaceName}, ipv4={selectedIpv4})", isRun: IsLogEnabled);

        ProcessStartInfo startInfo = ChildProcess.CreateHeadlessStartInfo(
            singBoxExecutable,
            "run",
            "-c",
            AppPaths.SingBoxConfigFile);

        StopRequested = false;
        StartedSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        ActiveProcess = ChildProcess.Start(Job, startInfo, OnOutput, OnExited);

        Log($"sing-box.exe started, PID {ActiveProcess.Id}", isRun: IsLogEnabled);
        await WaitUntilServingAsync(activeInterfaceName, selectedIpv4, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Polls Wintun readiness and process liveness until <paramref name="adapterName"/> holds <paramref name="expectedIpv4Cidr"/>.</summary>
    /// <param name="adapterName">Expected Wintun adapter name.</param>
    /// <param name="expectedIpv4Cidr">Expected IPv4 CIDR assigned to <paramref name="adapterName"/>.</param>
    /// <param name="cancellationToken">Cancellation token aborting readiness polling.</param>
    async Task WaitUntilServingAsync(string adapterName, string expectedIpv4Cidr, CancellationToken cancellationToken)
    {
        TaskCompletionSource startedSignal = StartedSignal
            ?? throw new InvalidOperationException("The process was not started.");
        TimeSpan timeout = AdapterUpTimeout;
        DateTime deadline = DateTime.UtcNow + timeout;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ThrowIfProcessExited(ActiveProcess, "while creating the tunnel. The log pane holds the reason it reported.");

            if (startedSignal.Task.IsCompletedSuccessfully ||
                NetworkProbe.AdapterHasIpv4Address(adapterName, expectedIpv4Cidr))
            {
                if (AdapterAddressSettleDelay > TimeSpan.Zero)
                {
                    await Task.Delay(AdapterAddressSettleDelay, cancellationToken).ConfigureAwait(false);
                }

                ThrowIfProcessExited(ActiveProcess, "during tunnel address setup.");

                if (!NetworkProbe.AdapterHasIpv4Address(adapterName, expectedIpv4Cidr))
                {
                    await Task.Delay(AdapterPollInterval, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                ThrowIfProcessExited(ActiveProcess, "right as tunnel setup completed.");
                SuppressExitNotifications = false;
                ThrowIfProcessExited(ActiveProcess, "right as tunnel setup completed.");

                Log($"The tunnel adapter {adapterName} is up ({expectedIpv4Cidr})", isRun: IsLogEnabled);
                return;
            }

            await Task.Delay(AdapterPollInterval, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            $"The tunnel adapter {adapterName} did not come up within {timeout.TotalSeconds:0.#} seconds.");
    }

    /// <summary>Flushes exit state and throws <see cref="InvalidOperationException"/> if <paramref name="process"/> has already terminated.</summary>
    /// <param name="process">Snapshot of <see cref="ActiveProcess"/> to inspect.</param>
    /// <param name="phaseSuffix">Diagnostic suffix describing which startup phase failed.</param>
    static void ThrowIfProcessExited(Process? process, string phaseSuffix)
    {
        if (!ChildProcess.TryGetExitCode(process, out int exitCode))
        {
            return;
        }

        try
        {
            process?.WaitForExit();
        }
        catch
        {
            // Process handle was disposed concurrently during stop.
        }

        throw new InvalidOperationException($"sing-box.exe exited with code {exitCode} {phaseSuffix}");
    }

    /// <summary>Processes stdout/stderr lines from <c>sing-box.exe</c> to detect startup readiness, route drops, and adapter errors.</summary>
    /// <param name="sender">Originating <see cref="Process"/> instance.</param>
    /// <param name="eventArgs">Received line payload.</param>
    void OnOutput(object sender, DataReceivedEventArgs eventArgs)
    {
        if (string.IsNullOrWhiteSpace(eventArgs.Data))
        {
            return;
        }

        string line = eventArgs.Data;
        Log(line, source: LogSource.SingBox, isRun: IsLogEnabled);

        if (line.Contains(MarkerSingBoxStarted, StringComparison.OrdinalIgnoreCase))
        {
            StartedSignal?.TrySetResult();
            return;
        }

        if (line.Contains(MarkerNoRouteToInternet, StringComparison.OrdinalIgnoreCase))
        {
            Interlocked.Increment(ref RouteFailures);
        }

        if (!IsErrorDiagnosticLine(line))
        {
            return;
        }

        if (line.Contains(MarkerSetIpv4Address, StringComparison.OrdinalIgnoreCase))
        {
            Ipv4ConfigurationFailed = true;
        }

        if (line.Contains(MarkerSetIpv6Address, StringComparison.OrdinalIgnoreCase))
        {
            Ipv6ConfigurationFailed = true;
        }

        if (line.Contains(MarkerCreateTun, StringComparison.OrdinalIgnoreCase) ||
            line.Contains(MarkerWintun, StringComparison.OrdinalIgnoreCase) ||
            line.Contains(MarkerFileAlreadyExists, StringComparison.OrdinalIgnoreCase) ||
            (line.Contains(MarkerConfigureTun, StringComparison.OrdinalIgnoreCase) &&
             !line.Contains(MarkerSetIpv4Address, StringComparison.OrdinalIgnoreCase) &&
             !line.Contains(MarkerSetIpv6Address, StringComparison.OrdinalIgnoreCase)))
        {
            AdapterCreationFailed = true;
        }
    }

    /// <summary>Checks whether a <c>sing-box</c> output line carries an error, fatal, or failure diagnostic indicator.</summary>
    /// <param name="line">Single <c>sing-box</c> log line.</param>
    /// <returns><c>true</c> when <paramref name="line"/> indicates an error or warning condition; otherwise <c>false</c>.</returns>
    static bool IsErrorDiagnosticLine(string line) =>
        line.Contains("FATAL", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("ERROR", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("WARN", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("fail", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("unable", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("cannot", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("refused", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("denied", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("already exists", StringComparison.OrdinalIgnoreCase);

    /// <summary>Logs <c>sing-box.exe</c> termination, unblocks <see cref="StartedSignal"/>, and notifies <see cref="Exited"/> when unexpected.</summary>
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
            Log("Could not read the sing-box exit code", exception, isRun: IsLogEnabled);
        }

        Log($"sing-box.exe exited with code {exitCode}", isRun: IsLogEnabled);

        if (StartedSignal is { } startedSignal &&
            startedSignal.TrySetException(new InvalidOperationException($"sing-box.exe exited with code {exitCode}.")))
        {
            _ = startedSignal.Task.Exception;
        }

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

    #endregion
}
