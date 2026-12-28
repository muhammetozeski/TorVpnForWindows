using System.IO.Pipes;
using System.Security.Principal;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;
using TorVpnForWindows.Ui;

namespace TorVpnForWindows;

/// <summary>
/// WPF application entry point owning single-instance arbitration, named-pipe CLI activation
/// forwarding, elevation verification, portable migration, standby kill-switch startup, and clean
/// OS-shutdown teardown.
/// </summary>
[ShowInUISection(AdvancedSection.ProcessesAndLogging, Order = 34)]
public partial class App : Application
{
    const bool IsLogEnabled = true;
    const int PipeClientConnectTimeoutMs = 1500;
    const int PipeRetryDelayMs = 500;
    const int ShutdownEventWaitPaddingSeconds = 2;
    const int MutexClaimTimeoutMs = 250;
    const int PipeReadTimeoutSeconds = 2;
    const int ListenerStopWaitSeconds = 1;

    /// <summary>Maximum time waited during application exit for the tunnel and kill switch to tear down cleanly.</summary>
    [ShowInUI(Min = 2, Max = 120, Order = 1)]
    public static TimeSpan ExitShutdownTimeout = TimeSpan.FromSeconds(15);

    readonly Lock ActivationGate = new();
    readonly Lock ShutdownCleanupGate = new();
    readonly Queue<string[]> PendingForwardedArgs = new();
    readonly ConcurrentDictionary<Task, byte> BackgroundOperations = new();

    Mutex? SingleInstanceMutex;
    int MutexOwnerThreadId;
    EventWaitHandle? ShuttingDownEvent;
    CancellationTokenSource? ActivationListenerCancellation;
    Task? ActivationListenerTask;
    AppSettings? ActiveSettings;
    MainWindow? ActiveWindow;
    VpnService? Vpn;
    ExtensionBridgeServer? ExtensionBridge;
    volatile bool StartupCompleted;
    volatile bool ShutdownStarted;
    bool ShutdownCleanupDone;
    int DispatcherErrorActive;

    /// <summary>Initializes theme resources, global exception hooks, and starts application bootstrap.</summary>
    /// <param name="eventArgs">Startup command-line arguments passed by Windows.</param>
    protected override void OnStartup(StartupEventArgs eventArgs)
    {
        base.OnStartup(eventArgs);
        LocManager.ApplyInMemoryForSystem();

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        SessionEnding += OnSessionEnding;
        SystemEvents.SessionEnding += OnSystemSessionEnding;

        OperationResult<bool> startup = RunSafely(
            () => InitializeApplication(eventArgs.Args),
            operationName: nameof(InitializeApplication));
        if (!startup.Succeeded)
        {
            MessageBox.Show(Strings.ErrorStartupFailed, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            PerformShutdownCleanup();
            Shutdown(1);
        }
    }

    /// <summary>Unsubscribes session-ending and exception hooks and runs deterministic tunnel teardown on exit.</summary>
    /// <param name="eventArgs">Exit event payload.</param>
    protected override void OnExit(ExitEventArgs eventArgs)
    {
        SessionEnding -= OnSessionEnding;
        SystemEvents.SessionEnding -= OnSystemSessionEnding;
        PerformShutdownCleanup();
        DispatcherUnhandledException -= OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException -= OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;
        base.OnExit(eventArgs);
    }

    #region Initialization And Single Instance

    /// <summary>Verifies elevation, arbitrates single-instance ownership, initializes portable state and WFP guards, and launches the UI or tray session.</summary>
    /// <param name="args">Command-line arguments received by <see cref="OnStartup"/>.</param>
    void InitializeApplication(string[] args)
    {
        if (!IsElevated())
        {
            MessageBox.Show(Strings.ErrorNeedsAdmin, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        if (!ClaimSingleInstance())
        {
            if (TrySignalExistingInstance(args))
            {
                Shutdown(0);
                return;
            }

            if (!WaitForShuttingDownInstanceAndClaim())
            {
                MessageBox.Show(Strings.ErrorAlreadyRunning, Strings.AppTitle, MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown(0);
                return;
            }
        }

        try
        {
            ShuttingDownEvent = new EventWaitHandle(false, EventResetMode.ManualReset, AppConstants.ShutdownEventName);
            ShuttingDownEvent.Reset();
        }
        catch
        {
            // Non-critical cross-instance teardown hint.
        }

        StartActivationListener();
        Directory.CreateDirectory(AppPaths.UserData);
        PortableDataMigration.Run();
        ChildProcessRegistry.KillLeftovers();

        AppSettings settings;
        bool loadedRecoveryFallback = false;
        try
        {
            settings = AppSettings.Load();
        }
        catch (Exception loadException) when (loadException is JsonException or InvalidDataException)
        {
            loadedRecoveryFallback = true;
            Log("settings.json could not be parsed; preserving UserData\\settings.json untouched and starting in isolated recovery mode", loadException, isRun: IsLogEnabled);
            settings = AppSettings.CreateRecoveryFallback();
        }

        (string? requestedProfile, bool requestedConnect) = ParseStartup(args);
        if (requestedProfile is not null && !settings.SelectProfile(requestedProfile))
        {
            Log($"Requested startup profile '{requestedProfile}' was not found; opening active profile '{settings.ActiveProfileName}' instead", isRun: IsLogEnabled);
        }

        LocManager.Init(settings.Values.Language);
        if (settings.IsFirstRun)
        {
            settings.Save();
        }

        Log($"Tor VPN for Windows {AppPaths.PayloadVersion} starting, language {LocManager.Current}", isRun: IsLogEnabled);

        if (loadedRecoveryFallback && !requestedConnect && !settings.Values.StartMinimized)
        {
            MessageBox.Show(
                $"{Strings.ErrorSettingsCorrupt}\n\n{AppPaths.SettingsFile}",
                Strings.ErrorTitle,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        BridgeNameResolver.Clear();
        WindowsConnectivityGuard.RestoreLeftovers();

        Vpn = new VpnService(settings);

        try
        {
            ExtensionBridge = new ExtensionBridgeServer(settings, () => Vpn.State);
            ExtensionBridge.Start();
        }
        catch (Exception exception)
        {
            Log("Starting the Chrome extension loopback bridge failed; continuing without it", exception, isRun: IsLogEnabled);
        }

        try
        {
            Vpn.ApplyInternetLists();
        }
        catch (Exception exception)
        {
            Log("Applying internet lists during startup failed; opening UI so lists can be adjusted", exception, isRun: IsLogEnabled);
        }

        if (settings.Values.KillSwitch && !Vpn.ArmStandbyBlock())
        {
            throw new IOException("Traffic protection could not be installed. The VPN was not started.");
        }

        var window = new MainWindow(settings, Vpn);
        if (ExtensionBridge is not null)
        {
            ExtensionBridge.OpenFilterSelectorRequested += (kind, domain) => window.OpenWebsiteFilterSelectorFromExtension(kind, domain);
        }

        MainWindow = window;
        StartupCompleted = true;
        AttachWindowToActivationListener(settings, window);

        if (!settings.Values.StartMinimized || !settings.Values.MinimizeToTray)
        {
            if (settings.Values.StartMinimized)
            {
                window.WindowState = WindowState.Minimized;
            }

            window.Show();
        }

        if (requestedConnect || settings.Values.AutoConnect)
        {
            TrackBackgroundOperation(RunSafelyAsync(_ => Vpn.ConnectAsync(), operationName: "AutoConnect"));
        }
    }

    /// <summary>Parses CLI arguments for an optional profile name and <see cref="AppConstants.ConnectSwitch"/>.</summary>
    /// <param name="arguments">Raw command-line tokens.</param>
    /// <returns>Requested profile name (if any) and whether immediate connection was requested.</returns>
    static (string? Profile, bool Connect) ParseStartup(string?[] arguments)
    {
        string? profile = null;
        bool connect = false;
        for (int index = 0; index < arguments.Length; index++)
        {
            string? argument = arguments[index];
            if (string.IsNullOrWhiteSpace(argument))
            {
                continue;
            }

            switch (argument)
            {
                case AppConstants.ConnectSwitch:
                    connect = true;
                    break;
                case AppConstants.ProfileSwitch:
                    if (index + 1 < arguments.Length && !string.IsNullOrWhiteSpace(arguments[index + 1]))
                    {
                        profile = arguments[++index];
                    }
                    else
                    {
                        Log("Startup flag '--profile' was supplied without a profile name; ignoring flag", isRun: IsLogEnabled);
                    }

                    break;
                default:
                    if (argument.StartsWith("--", StringComparison.Ordinal) || profile is not null)
                    {
                        Log($"Ignoring unrecognised startup argument: {argument}", isRun: IsLogEnabled);
                        break;
                    }

                    profile = argument;
                    break;
            }
        }

        return (profile, connect);
    }

    /// <summary>Waits for a concurrently exiting instance that signaled <see cref="AppConstants.ShutdownEventName"/> to release the mutex.</summary>
    /// <returns><c>true</c> when the exiting instance finished and this process claimed the mutex; otherwise <c>false</c>.</returns>
    bool WaitForShuttingDownInstanceAndClaim()
    {
        try
        {
            using EventWaitHandle existingShutdown = EventWaitHandle.OpenExisting(AppConstants.ShutdownEventName);
            if (!existingShutdown.WaitOne(0))
            {
                return false;
            }
        }
        catch
        {
            return false;
        }

        TimeSpan waitWindow = ExitShutdownTimeout + TimeSpan.FromSeconds(ShutdownEventWaitPaddingSeconds);
        return ClaimSingleInstance(waitWindow);
    }

    /// <summary>Attempts to acquire <see cref="AppConstants.InstanceMutex"/> within <paramref name="waitTimeout"/>, reclaiming abandoned mutexes.</summary>
    /// <param name="waitTimeout">Optional wait window; defaults to <see cref="MutexClaimTimeoutMs"/>.</param>
    /// <returns><c>true</c> when this process now owns the single-instance mutex.</returns>
    bool ClaimSingleInstance(TimeSpan? waitTimeout = null)
    {
        Mutex? candidate = null;
        try
        {
            candidate = new Mutex(initiallyOwned: true, AppConstants.InstanceMutex, out bool created);
            if (created)
            {
                SingleInstanceMutex = candidate;
                MutexOwnerThreadId = Environment.CurrentManagedThreadId;
                return true;
            }

            try
            {
                if (candidate.WaitOne(waitTimeout ?? TimeSpan.FromMilliseconds(MutexClaimTimeoutMs)))
                {
                    SingleInstanceMutex = candidate;
                    MutexOwnerThreadId = Environment.CurrentManagedThreadId;
                    return true;
                }
            }
            catch (AbandonedMutexException)
            {
                Log("Reclaimed single-instance mutex abandoned by an earlier terminated run", isRun: IsLogEnabled);
                SingleInstanceMutex = candidate;
                MutexOwnerThreadId = Environment.CurrentManagedThreadId;
                return true;
            }

            candidate.Dispose();
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            candidate?.Dispose();
            return false;
        }
        catch (Exception exception)
        {
            candidate?.Dispose();
            Log("Could not claim the single instance mutex", exception, isRun: IsLogEnabled);
            throw;
        }
    }

    /// <summary>Starts the current-user named-pipe server receiving CLI arguments forwarded from secondary launches.</summary>
    void StartActivationListener()
    {
        ActivationListenerCancellation = new CancellationTokenSource();
        CancellationToken token = ActivationListenerCancellation.Token;
        ActivationListenerTask = RunSafelyAsync(
            async innerToken =>
            {
                while (!innerToken.IsCancellationRequested)
                {
                    try
                    {
                        using var server = new NamedPipeServerStream(
                            AppConstants.ActivationPipeName,
                            PipeDirection.In,
                            1,
                            PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                        await server.WaitForConnectionAsync(innerToken).ConfigureAwait(false);
                        using CancellationTokenSource readTimeout = CancellationTokenSource.CreateLinkedTokenSource(innerToken);
                        readTimeout.CancelAfter(TimeSpan.FromSeconds(PipeReadTimeoutSeconds));
                        using var reader = new StreamReader(server, Encoding.UTF8);
                        string payload = await reader.ReadToEndAsync(readTimeout.Token).ConfigureAwait(false);
                        string?[] rawArgs = string.IsNullOrWhiteSpace(payload)
                            ? []
                            : JsonSerializer.Deserialize<string?[]>(payload) ?? [];
                        string[] forwardedArgs = rawArgs.OfType<string>().ToArray();

                        AppSettings? settings;
                        MainWindow? window;
                        lock (ActivationGate)
                        {
                            settings = ActiveSettings;
                            window = ActiveWindow;
                            if (settings is null || window is null)
                            {
                                PendingForwardedArgs.Enqueue(forwardedArgs);
                                continue;
                            }
                        }

                        DispatchForwardedActivation(settings, window, forwardedArgs);
                    }
                    catch (OperationCanceledException) when (innerToken.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (Exception exception)
                    {
                        Log("Activation pipe listener encountered an error", exception, isRun: IsLogEnabled);
                        try { await Task.Delay(PipeRetryDelayMs, innerToken).ConfigureAwait(false); } catch { break; }
                    }
                }
            },
            token,
            operationName: nameof(StartActivationListener));
    }

    /// <summary>Publishes the initialized <paramref name="window"/> to the activation pipe listener and replays any queued requests.</summary>
    /// <param name="settings">Loaded application profile store.</param>
    /// <param name="window">Initialized primary window.</param>
    void AttachWindowToActivationListener(AppSettings settings, MainWindow window)
    {
        List<string[]>? pending = null;
        lock (ActivationGate)
        {
            ActiveSettings = settings;
            ActiveWindow = window;
            if (PendingForwardedArgs.Count > 0)
            {
                pending = [.. PendingForwardedArgs];
                PendingForwardedArgs.Clear();
            }
        }

        if (pending is not null)
        {
            foreach (string[] args in pending)
            {
                DispatchForwardedActivation(settings, window, args);
            }
        }
    }

    /// <summary>Marshals forwarded secondary-instance CLI arguments onto the UI thread to restore the window and switch profiles.</summary>
    /// <param name="settings">Loaded application profile store.</param>
    /// <param name="window">Target primary window.</param>
    /// <param name="forwardedArgs">Deserialized CLI arguments from the secondary process.</param>
    void DispatchForwardedActivation(AppSettings settings, MainWindow window, string[] forwardedArgs)
    {
        (string? forwardedProfile, bool forwardedConnect) = ParseStartup(forwardedArgs);
        _ = Dispatcher.BeginInvoke(() =>
        {
            _ = RunSafely(() =>
            {
                if (ShutdownStarted || window.IsClosed)
                {
                    return;
                }

                window.Show();
                if (window.WindowState == WindowState.Minimized)
                {
                    window.WindowState = WindowState.Normal;
                }

                window.Activate();

                string? trimmedProfile = string.IsNullOrWhiteSpace(forwardedProfile) ? null : forwardedProfile.Trim();
                bool hasProfileRequest = trimmedProfile is not null;
                if (trimmedProfile is not null &&
                    !settings.Profiles.Any(profile =>
                        string.Equals(profile.Name, trimmedProfile, StringComparison.OrdinalIgnoreCase)))
                {
                    Log($"Forwarded profile '{forwardedProfile}' was not found; keeping active profile '{settings.ActiveProfileName}'", isRun: IsLogEnabled);
                    hasProfileRequest = false;
                }

                if ((hasProfileRequest || forwardedConnect) && Vpn is not null)
                {
                    string? profileToSelect = hasProfileRequest ? trimmedProfile : null;
                    TrackBackgroundOperation(RunSafelyAsync(
                        _ => Vpn.SelectProfileAndConnectAsync(profileToSelect, forwardedConnect),
                        operationName: "ForwardedActivationConnect"));
                }
            }, operationName: nameof(DispatchForwardedActivation));
        });
    }

    /// <summary>Forwards <paramref name="args"/> over <see cref="AppConstants.ActivationPipeName"/> to an already running instance.</summary>
    /// <param name="args">Command-line arguments to serialize as JSON.</param>
    /// <returns><c>true</c> when an active instance accepted the payload; otherwise <c>false</c>.</returns>
    static bool TrySignalExistingInstance(string[] args)
    {
        try
        {
            using var client = new NamedPipeClientStream(
                ".",
                AppConstants.ActivationPipeName,
                PipeDirection.Out,
                PipeOptions.CurrentUserOnly);
            client.Connect(PipeClientConnectTimeoutMs);
            string payload = JsonSerializer.Serialize(args);
            using var writer = new StreamWriter(client, new UTF8Encoding(false));
            writer.Write(payload);
            writer.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Tracks an asynchronous background task in <see cref="BackgroundOperations"/> so shutdown can await its completion.</summary>
    /// <param name="operation">Running background task to track.</param>
    void TrackBackgroundOperation(Task operation)
    {
        BackgroundOperations[operation] = 0;
        _ = operation.ContinueWith(
            completed => BackgroundOperations.TryRemove(completed, out _),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    /// <summary>Checks whether the current process token carries the Windows built-in Administrator role.</summary>
    /// <returns><c>true</c> when running elevated; otherwise <c>false</c>.</returns>
    static bool IsElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception exception)
        {
            Log("Could not determine the privilege level", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    #endregion

    #region Shutdown And Unhandled Exceptions

    /// <summary>Ensures the embedded Chrome extension archive is extracted and paired with the active API port and token.</summary>
    internal void SyncChromeExtensionFiles()
    {
        if (ExtensionBridge is not null)
        {
            ExtensionBridgeServer.EnsureExtensionFilesExtracted(ExtensionBridge.ActivePort, ExtensionBridge.Token);
        }
    }

    /// <summary>Handles WPF user-session logoff/shutdown notifications by flushing UI state and tearing down the VPN cleanly.</summary>
    /// <param name="sender">Application instance raising the event.</param>
    /// <param name="eventArgs">Session-ending reason and cancellation arguments.</param>
    void OnSessionEnding(object sender, SessionEndingCancelEventArgs eventArgs)
    {
        Log($"Windows session ending ({eventArgs.ReasonSessionEnding}); tearing down tunnel and restoring system state cleanly", isRun: IsLogEnabled);
        ActiveWindow?.PrepareForSystemShutdown();
        PerformShutdownCleanup();
    }

    /// <summary>Handles Win32 <see cref="SystemEvents.SessionEnding"/> notifications when no visible WPF window received <c>WM_QUERYENDSESSION</c>.</summary>
    /// <param name="sender">Win32 system event source.</param>
    /// <param name="eventArgs">Session-ending reason payload.</param>
    void OnSystemSessionEnding(object? sender, SessionEndingEventArgs eventArgs)
    {
        Log($"SystemEvents session ending ({eventArgs.Reason}); tearing down tunnel and restoring system state cleanly", isRun: IsLogEnabled);
        ActiveWindow?.PrepareForSystemShutdown();
        PerformShutdownCleanup();
    }

    /// <summary>Executes idempotent, serialized shutdown teardown across UI state, activation pipe, VPN tunnel, WFP guards, and log buffers.</summary>
    void PerformShutdownCleanup()
    {
        ShutdownStarted = true;
        if (Dispatcher.CheckAccess())
        {
            ActiveWindow?.ShutdownUiForExit();
        }

        lock (ShutdownCleanupGate)
        {
            if (ShutdownCleanupDone)
            {
                return;
            }

            try { ShuttingDownEvent?.Set(); } catch { }

            try
            {
                CancellationTokenSource? listenerCancellation = ActivationListenerCancellation;
                Task? listenerTask = ActivationListenerTask;
                ActivationListenerCancellation = null;
                ActivationListenerTask = null;

                listenerCancellation?.Cancel();
                if (listenerTask is not null)
                {
                    try { _ = listenerTask.Wait(TimeSpan.FromSeconds(ListenerStopWaitSeconds)); } catch { }
                }

                if (listenerTask is null || listenerTask.IsCompleted)
                {
                    listenerCancellation?.Dispose();
                }
            }
            catch
            {
                // Continue cleanup below.
            }

            try
            {
                if (ExtensionBridge is not null)
                {
                    _ = ExtensionBridge.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(2));
                    ExtensionBridge = null;
                }
            }
            catch (Exception exception)
            {
                Log("Stopping the Chrome extension bridge failed", exception, isRun: IsLogEnabled);
            }

            try
            {
                if (Vpn is not null && !Vpn.DisposeAsync().AsTask().Wait(ExitShutdownTimeout))
                {
                    Log("Shutdown exceeded ExitShutdownTimeout; forcing hosts and connectivity-guard cleanup", isRun: IsLogEnabled);
                    BridgeNameResolver.Clear();
                    WindowsConnectivityGuard.RestoreLeftovers();
                }
            }
            catch (Exception exception)
            {
                Log("Shutting the session down failed", exception, isRun: IsLogEnabled);
                BridgeNameResolver.Clear();
                WindowsConnectivityGuard.RestoreLeftovers();
            }

            try
            {
                Task[] pendingOperations = [.. BackgroundOperations.Keys];
                if (pendingOperations.Length > 0)
                {
                    _ = Task.WhenAll(pendingOperations).Wait(TimeSpan.FromSeconds(ListenerStopWaitSeconds));
                }
            }
            catch
            {
                // Continue shutdown cleanup below.
            }

            try
            {
                ShuttingDownEvent?.Reset();
                ShuttingDownEvent?.Dispose();
                ShuttingDownEvent = null;
            }
            catch
            {
                // Non-critical shutdown handle cleanup.
            }

            try
            {
                if (SingleInstanceMutex is not null)
                {
                    if (Environment.CurrentManagedThreadId == MutexOwnerThreadId)
                    {
                        SingleInstanceMutex.ReleaseMutex();
                    }

                    SingleInstanceMutex.Dispose();
                    SingleInstanceMutex = null;
                }
            }
            catch (Exception exception)
            {
                Log("Releasing the single instance mutex failed", exception, isRun: IsLogEnabled);
            }

            ShutdownCleanupDone = true;
            Log("Tor VPN for Windows stopped", isRun: IsLogEnabled);
            Flush();
        }
    }

    /// <summary>Logs unhandled UI-thread exceptions, terminating cleanly during pre-startup failures and keeping running sessions alive afterward.</summary>
    /// <param name="sender">Dispatcher raising the unhandled exception.</param>
    /// <param name="eventArgs">Exception details and handled flag.</param>
    void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs eventArgs)
    {
        Log("Unhandled exception on the UI thread", eventArgs.Exception, isRun: IsLogEnabled);

        if (!StartupCompleted)
        {
            eventArgs.Handled = true;
            MessageBox.Show(Strings.ErrorStartupFailed, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            PerformShutdownCleanup();
            Shutdown(1);
            return;
        }

        if (Interlocked.Exchange(ref DispatcherErrorActive, 1) == 0)
        {
            try
            {
                MessageBox.Show(
                    Strings.ErrorActionFailed,
                    Strings.ErrorTitle,
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            finally
            {
                Interlocked.Exchange(ref DispatcherErrorActive, 0);
            }
        }

        eventArgs.Handled = true;
    }

    /// <summary>Logs unhandled non-dispatcher AppDomain exceptions for post-mortem diagnosis.</summary>
    /// <param name="sender">Originating AppDomain.</param>
    /// <param name="eventArgs">Unhandled exception payload.</param>
    static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs eventArgs)
    {
        if (eventArgs.ExceptionObject is Exception exception)
        {
            Log("Unhandled exception", exception, isRun: IsLogEnabled);
        }
        else
        {
            Log($"Unhandled non-exception error: {eventArgs.ExceptionObject}", isRun: IsLogEnabled);
        }
    }

    /// <summary>Logs unobserved faulted tasks and marks them observed so finalizer-thread faults remain recorded.</summary>
    /// <param name="sender">Task scheduler reporting the fault.</param>
    /// <param name="eventArgs">Aggregate task exception payload.</param>
    static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs eventArgs)
    {
        Log("Unobserved task exception", eventArgs.Exception, isRun: IsLogEnabled);
        eventArgs.SetObserved();
    }

    #endregion
}
