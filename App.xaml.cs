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
    readonly Queue<string[]> PendingForwardedArgs = new();

    Mutex? SingleInstanceMutex;
    EventWaitHandle? ShuttingDownEvent;
    CancellationTokenSource? ActivationListenerCancellation;
    Task? ActivationListenerTask;
    AppSettings? ActiveSettings;
    MainWindow? ActiveWindow;
    VpnService? Vpn;
    int DispatcherErrorActive;
    int ShutdownCleanupCompleted;

    /// <summary>Initializes theme resources, global exception hooks, and starts application bootstrap.</summary>
    /// <param name="eventArgs">Startup command-line arguments passed by Windows.</param>
    protected override void OnStartup(StartupEventArgs eventArgs)
    {
        base.OnStartup(eventArgs);
        UiTheme.ApplyTo(Resources);
        LocManager.ApplyInMemoryForSystem();

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        SessionEnding += OnSessionEnding;
        SystemEvents.SessionEnding += OnSystemSessionEnding;

        try
        {
            InitializeApplication(eventArgs.Args);
        }
        catch (Exception exception)
        {
            Log("Application initialization failed", exception, isRun: IsLogEnabled);
            MessageBox.Show(Strings.ErrorStartupFailed, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    /// <summary>Unsubscribes session-ending hooks and runs deterministic tunnel teardown on exit.</summary>
    /// <param name="eventArgs">Exit event payload.</param>
    protected override void OnExit(ExitEventArgs eventArgs)
    {
        SessionEnding -= OnSessionEnding;
        SystemEvents.SessionEnding -= OnSystemSessionEnding;
        PerformShutdownCleanup();
        base.OnExit(eventArgs);
    }

    #region Initialization And Single Instance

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
        AppPaths.EnsureDirectories();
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
        MainWindow = window;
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
            _ = RunSafelyAsync(_ => Vpn.ConnectAsync());
        }
    }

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

    bool ClaimSingleInstance(TimeSpan? waitTimeout = null)
    {
        Mutex? candidate = null;
        try
        {
            candidate = new Mutex(initiallyOwned: true, AppConstants.InstanceMutex, out bool created);
            if (created)
            {
                SingleInstanceMutex = candidate;
                return true;
            }

            try
            {
                if (candidate.WaitOne(waitTimeout ?? TimeSpan.FromMilliseconds(MutexClaimTimeoutMs)))
                {
                    SingleInstanceMutex = candidate;
                    return true;
                }
            }
            catch (AbandonedMutexException)
            {
                Log("Reclaimed single-instance mutex abandoned by an earlier terminated run", isRun: IsLogEnabled);
                SingleInstanceMutex = candidate;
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

    void StartActivationListener()
    {
        ActivationListenerCancellation = new CancellationTokenSource();
        CancellationToken token = ActivationListenerCancellation.Token;
        ActivationListenerTask = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    using var server = new NamedPipeServerStream(
                        AppConstants.ActivationPipeName,
                        PipeDirection.In,
                        1,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                    await server.WaitForConnectionAsync(token).ConfigureAwait(false);
                    using CancellationTokenSource readTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                    readTimeout.CancelAfter(TimeSpan.FromSeconds(PipeReadTimeoutSeconds));
                    using var reader = new StreamReader(server, Encoding.UTF8);
                    string payload = await reader.ReadToEndAsync(readTimeout.Token).ConfigureAwait(false);
                    string?[] rawArgs = string.IsNullOrWhiteSpace(payload)
                        ? []
                        : JsonSerializer.Deserialize<string?[]>(payload) ?? [];
                    string[] forwardedArgs = rawArgs.Where(static item => item is not null).Select(static item => item!).ToArray();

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
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception exception)
                {
                    Log("Activation pipe listener encountered an error", exception, isRun: IsLogEnabled);
                    try { await Task.Delay(PipeRetryDelayMs, token).ConfigureAwait(false); } catch { break; }
                }
            }
        }, CancellationToken.None);
    }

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

    void DispatchForwardedActivation(AppSettings settings, MainWindow window, string[] forwardedArgs)
    {
        (string? forwardedProfile, bool forwardedConnect) = ParseStartup(forwardedArgs);
        _ = Dispatcher.BeginInvoke(() =>
        {
            _ = RunSafely(() =>
            {
                window.Show();
                if (window.WindowState == WindowState.Minimized)
                {
                    window.WindowState = WindowState.Normal;
                }

                window.Activate();

                bool hasProfileRequest = !string.IsNullOrWhiteSpace(forwardedProfile);
                if (hasProfileRequest &&
                    !settings.Profiles.Any(profile =>
                        string.Equals(profile.Name, forwardedProfile!.Trim(), StringComparison.OrdinalIgnoreCase)))
                {
                    Log($"Forwarded profile '{forwardedProfile}' was not found; keeping active profile '{settings.ActiveProfileName}'", isRun: IsLogEnabled);
                    hasProfileRequest = false;
                }

                if ((hasProfileRequest || forwardedConnect) && Vpn is not null)
                {
                    string? profileToSelect = hasProfileRequest ? forwardedProfile : null;
                    _ = RunSafelyAsync(_ => Vpn.SelectProfileAndConnectAsync(profileToSelect, forwardedConnect));
                }
            }, operationName: nameof(DispatchForwardedActivation));
        });
    }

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

    void OnSessionEnding(object sender, SessionEndingCancelEventArgs eventArgs)
    {
        Log($"Windows session ending ({eventArgs.ReasonSessionEnding}); tearing down tunnel and restoring system state cleanly", isRun: IsLogEnabled);
        ActiveWindow?.PrepareForSystemShutdown();
        PerformShutdownCleanup();
    }

    void OnSystemSessionEnding(object sender, SessionEndingEventArgs eventArgs)
    {
        Log($"SystemEvents session ending ({eventArgs.Reason}); tearing down tunnel and restoring system state cleanly", isRun: IsLogEnabled);
        ActiveWindow?.PrepareForSystemShutdown();
        PerformShutdownCleanup();
    }

    void PerformShutdownCleanup()
    {
        if (Interlocked.Exchange(ref ShutdownCleanupCompleted, 1) == 1)
        {
            return;
        }

        try { ShuttingDownEvent?.Set(); } catch { }

        try
        {
            ActivationListenerCancellation?.Cancel();
            try { ActivationListenerTask?.Wait(TimeSpan.FromSeconds(ListenerStopWaitSeconds)); } catch { }
            ActivationListenerCancellation?.Dispose();
            ActivationListenerCancellation = null;
            ActivationListenerTask = null;
        }
        catch
        {
            // Continue cleanup below.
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
            SingleInstanceMutex?.ReleaseMutex();
            SingleInstanceMutex?.Dispose();
            SingleInstanceMutex = null;
        }
        catch (Exception exception)
        {
            Log("Releasing the single instance mutex failed", exception, isRun: IsLogEnabled);
        }

        Log("Tor VPN for Windows stopped", isRun: IsLogEnabled);
        Flush();
    }

    void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs eventArgs)
    {
        Log("Unhandled exception on the UI thread", eventArgs.Exception, isRun: IsLogEnabled);

        if (MainWindow is not { IsLoaded: true })
        {
            eventArgs.Handled = true;
            MessageBox.Show(Strings.ErrorStartupFailed, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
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

    static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs eventArgs)
    {
        Log("Unobserved task exception", eventArgs.Exception, isRun: IsLogEnabled);
        eventArgs.SetObserved();
    }

    #endregion
}
