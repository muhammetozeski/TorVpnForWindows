using System.Security.Principal;
using System.Windows;
using System.Windows.Threading;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows;

public partial class App : Application
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 2, Max = 120, Order = 1)]
    public static TimeSpan ExitShutdownTimeout = TimeSpan.FromSeconds(15);
    private const string ActivationPipeName = AppConstants.ActivationPipeName;
    private Mutex? _singleInstance;
    private EventWaitHandle? _shuttingDownEvent;
    private CancellationTokenSource? _activationListenerCts;
    private Task? _activationListenerTask;
    private readonly Lock _activationGate = new();
    private readonly Queue<string[]> _pendingForwardedArgs = new();
    private AppSettings? _activeSettings;
    private MainWindow? _activeWindow;
    private VpnService? _vpn;
    private int _dispatcherErrorActive;
    private int _shutdownCleanupCompleted;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        LocManager.ApplyInMemoryForSystem();

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        SessionEnding += OnSessionEnding;
        Microsoft.Win32.SystemEvents.SessionEnding += OnSystemSessionEnding;

        try
        {
            InitializeApplication(e.Args);
        }
        catch (Exception ex)
        {
            Log("Application initialization failed", ex, isRun: IsLogEnabled);
            MessageBox.Show(Strings.ErrorStartupFailed, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    /// <summary>Loads portable data and settings before starting any network service or showing the window.</summary>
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

            // If the existing instance is actively inside OnExit (activation pipe closed while
            // tearing down routes/adapters), wait for its mutex release instead of popping up
            // ErrorAlreadyRunning and leaving zero instances running.
            if (!WaitForShuttingDownInstanceAndClaim())
            {
                MessageBox.Show(Strings.ErrorAlreadyRunning, Strings.AppTitle, MessageBoxButton.OK, MessageBoxImage.Information);
                Shutdown(0);
                return;
            }
        }

        try
        {
            _shuttingDownEvent = new EventWaitHandle(false, EventResetMode.ManualReset, AppConstants.ShutdownEventName);
            _shuttingDownEvent.Reset();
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
        Exception? corruptSettingsError = null;
        try
        {
            settings = AppSettings.Load();
        }
        catch (Exception loadEx) when (loadEx is System.Text.Json.JsonException or InvalidDataException)
        {
            corruptSettingsError = loadEx;
            Log("settings.json could not be parsed; preserving UserData\\settings.json untouched and starting in isolated recovery mode", loadEx, isRun: IsLogEnabled);
            settings = AppSettings.CreateRecoveryFallback();
        }

        var request = ParseStartup(args);
        if (request.Profile is string requested)
        {
            if (!settings.SelectProfile(requested))
            {
                Log($"Requested startup profile '{requested}' was not found; opening active profile '{settings.ActiveProfileName}' instead", isRun: IsLogEnabled);
            }
        }

        // A first run follows the system language without changing the protected defaults.
        LocManager.Init(settings.Values.Language);
        if (settings.IsFirstRun) settings.Save();

        Log($"Tor VPN for Windows {AppPaths.PayloadVersion} starting, language {LocManager.Current}", isRun: IsLogEnabled);

        if (corruptSettingsError is not null && !request.Connect && !settings.Values.StartMinimized)
        {
            MessageBox.Show(
                $"{AppPaths.SettingsFile}\n\n{corruptSettingsError.Message}",
                Strings.ErrorTitle,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        // A run that was killed rather than closed leaves its bridge names behind in the hosts
        // file and its connectivity overrides in the registry. Restore both before anything else.
        BridgeNameResolver.Clear();
        WindowsConnectivityGuard.RestoreLeftovers();

        _vpn = new VpnService(settings);

        // The internet lists hold for as long as the application runs, connected or not.
        try
        {
            _vpn.ApplyInternetLists();
        }
        catch (Exception ex)
        {
            Log("Applying internet lists during startup failed; opening UI so lists can be adjusted", ex, isRun: IsLogEnabled);
        }

        // Before the window is even shown. The point of the kill switch is that there is no moment
        // between the application starting and Tor carrying the traffic during which something can
        // reach the network.
        if (settings.Values.KillSwitch && !_vpn.ArmStandbyBlock())
            throw new IOException("Traffic protection could not be installed. The VPN was not started.");

        var window = new MainWindow(settings, _vpn);
        MainWindow = window;
        AttachWindowToActivationListener(settings, window);

        if (settings.Values.StartMinimized && settings.Values.MinimizeToTray)
        {
            // Stay hidden in the system tray without flashing a top-level window at startup.
        }
        else
        {
            if (settings.Values.StartMinimized)
            {
                window.WindowState = WindowState.Minimized;
            }

            window.Show();
        }

        // Trigger initial auto-connect / --connect in one central place so opening a tray-minimized
        // window later never triggers a second unintended auto-connect via MainWindow.Loaded.
        if (request.Connect || settings.Values.AutoConnect)
        {
            _ = RunSafelyAsync(_ => _vpn.ConnectAsync());
        }
    }

    /// <summary>Reads profile identity and explicit connection intent without crashing on unknown flags.</summary>
    static (string? Profile, bool Connect) ParseStartup(string?[] arguments)
    {
        string? profile = null;
        bool connect = false;
        for (int index = 0; index < arguments.Length; index++)
        {
            var arg = arguments[index];
            if (string.IsNullOrWhiteSpace(arg))
            {
                continue;
            }

            switch (arg)
            {
                case "--connect":
                    connect = true;
                    break;
                case "--profile":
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
                    if (arg.StartsWith("--", StringComparison.Ordinal) || profile is not null)
                    {
                        Log($"Ignoring unrecognised startup argument: {arg}", isRun: IsLogEnabled);
                        break;
                    }
                    profile = arg;
                    break;
            }
        }
        return (profile, connect);
    }

    private bool WaitForShuttingDownInstanceAndClaim()
    {
        try
        {
            using var existingShutdown = EventWaitHandle.OpenExisting(AppConstants.ShutdownEventName);
            if (!existingShutdown.WaitOne(0))
            {
                return false;
            }
        }
        catch
        {
            return false;
        }

        var waitWindow = ExitShutdownTimeout + TimeSpan.FromSeconds(2);
        return ClaimSingleInstance(waitWindow);
    }

    private bool ClaimSingleInstance(TimeSpan? waitTimeout = null)
    {
        Mutex? candidate = null;
        try
        {
            candidate = new Mutex(initiallyOwned: true, AppConstants.InstanceMutex, out var created);
            if (created)
            {
                _singleInstance = candidate;
                return true;
            }

            try
            {
                if (candidate.WaitOne(waitTimeout ?? TimeSpan.FromMilliseconds(250)))
                {
                    _singleInstance = candidate;
                    return true;
                }
            }
            catch (AbandonedMutexException)
            {
                Log("Reclaimed single-instance mutex abandoned by an earlier terminated run", isRun: IsLogEnabled);
                _singleInstance = candidate;
                return true;
            }

            candidate.Dispose();
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            // Another Windows session holds the global mutex; treat as already running.
            candidate?.Dispose();
            return false;
        }
        catch (Exception ex)
        {
            candidate?.Dispose();
            Log("Could not claim the single instance mutex", ex, isRun: IsLogEnabled);
            throw;
        }
    }

    private void StartActivationListener()
    {
        _activationListenerCts = new CancellationTokenSource();
        var token = _activationListenerCts.Token;
        _activationListenerTask = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    using var server = new System.IO.Pipes.NamedPipeServerStream(
                        ActivationPipeName,
                        System.IO.Pipes.PipeDirection.In,
                        1,
                        System.IO.Pipes.PipeTransmissionMode.Byte,
                        System.IO.Pipes.PipeOptions.Asynchronous | System.IO.Pipes.PipeOptions.CurrentUserOnly);
                    await server.WaitForConnectionAsync(token).ConfigureAwait(false);
                    using var readTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    readTimeoutCts.CancelAfter(TimeSpan.FromSeconds(2));
                    using var reader = new StreamReader(server, System.Text.Encoding.UTF8);
                    var payload = await reader.ReadToEndAsync(readTimeoutCts.Token).ConfigureAwait(false);
                    var rawArgs = string.IsNullOrWhiteSpace(payload)
                        ? []
                        : System.Text.Json.JsonSerializer.Deserialize<string?[]>(payload) ?? [];
                    var forwardedArgs = rawArgs.Where(static a => a is not null).Select(static a => a!).ToArray();

                    AppSettings? settings;
                    MainWindow? window;
                    lock (_activationGate)
                    {
                        settings = _activeSettings;
                        window = _activeWindow;
                        if (settings is null || window is null)
                        {
                            _pendingForwardedArgs.Enqueue(forwardedArgs);
                            continue;
                        }
                    }

                    DispatchForwardedActivation(settings, window, forwardedArgs);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Log("Activation pipe listener encountered an error", ex, isRun: IsLogEnabled);
                    try { await Task.Delay(500, token).ConfigureAwait(false); } catch { break; }
                }
            }
        }, CancellationToken.None);
    }

    private void AttachWindowToActivationListener(AppSettings settings, MainWindow window)
    {
        List<string[]>? pending = null;
        lock (_activationGate)
        {
            _activeSettings = settings;
            _activeWindow = window;
            if (_pendingForwardedArgs.Count > 0)
            {
                pending = [.. _pendingForwardedArgs];
                _pendingForwardedArgs.Clear();
            }
        }

        if (pending is not null)
        {
            foreach (var args in pending)
            {
                DispatchForwardedActivation(settings, window, args);
            }
        }
    }

    private void DispatchForwardedActivation(AppSettings settings, MainWindow window, string[] forwardedArgs)
    {
        var forwarded = ParseStartup(forwardedArgs);
        _ = Dispatcher.BeginInvoke(() =>
        {
            try
            {
                window.Show();
                if (window.WindowState == WindowState.Minimized)
                {
                    window.WindowState = WindowState.Normal;
                }
                window.Activate();

                var hasProfileRequest = !string.IsNullOrWhiteSpace(forwarded.Profile);
                if (hasProfileRequest &&
                    !settings.Profiles.Any(p => string.Equals(p.Name, forwarded.Profile!.Trim(), StringComparison.OrdinalIgnoreCase)))
                {
                    Log($"Forwarded profile '{forwarded.Profile}' was not found; keeping active profile '{settings.ActiveProfileName}'", isRun: IsLogEnabled);
                    hasProfileRequest = false;
                }

                if ((hasProfileRequest || forwarded.Connect) && _vpn is not null)
                {
                    var profileToSelect = hasProfileRequest ? forwarded.Profile : null;
                    _ = RunSafelyAsync(_ => _vpn.SelectProfileAndConnectAsync(profileToSelect, forwarded.Connect));
                }
            }
            catch (Exception ex)
            {
                Log("Handling secondary instance activation failed", ex, isRun: IsLogEnabled);
            }
        });
    }

    private static bool TrySignalExistingInstance(string[] args)
    {
        try
        {
            using var client = new System.IO.Pipes.NamedPipeClientStream(
                ".",
                ActivationPipeName,
                System.IO.Pipes.PipeDirection.Out,
                System.IO.Pipes.PipeOptions.CurrentUserOnly);
            client.Connect(1500);
            var payload = System.Text.Json.JsonSerializer.Serialize(args);
            using var writer = new StreamWriter(client, new System.Text.UTF8Encoding(false));
            writer.Write(payload);
            writer.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex)
        {
            Log("Could not determine the privilege level", ex, isRun: IsLogEnabled);
            return false;
        }
    }

    private void OnSessionEnding(object sender, SessionEndingCancelEventArgs e)
    {
        Log($"Windows session ending ({e.ReasonSessionEnding}); tearing down tunnel and restoring system state cleanly", isRun: IsLogEnabled);
        _activeWindow?.PrepareForSystemShutdown();
        PerformShutdownCleanup();
    }

    private void OnSystemSessionEnding(object sender, Microsoft.Win32.SessionEndingEventArgs e)
    {
        Log($"SystemEvents session ending ({e.Reason}); tearing down tunnel and restoring system state cleanly", isRun: IsLogEnabled);
        _activeWindow?.PrepareForSystemShutdown();
        PerformShutdownCleanup();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SessionEnding -= OnSessionEnding;
        Microsoft.Win32.SystemEvents.SessionEnding -= OnSystemSessionEnding;
        PerformShutdownCleanup();
        base.OnExit(e);
    }

    private void PerformShutdownCleanup()
    {
        if (Interlocked.Exchange(ref _shutdownCleanupCompleted, 1) == 1)
        {
            return;
        }

        try { _shuttingDownEvent?.Set(); } catch { }

        try
        {
            _activationListenerCts?.Cancel();
            try { _activationListenerTask?.Wait(TimeSpan.FromSeconds(1)); } catch { }
            _activationListenerCts?.Dispose();
            _activationListenerCts = null;
            _activationListenerTask = null;
        }
        catch { }

        try
        {
            // Tearing the session down here is what removes the routes and the adapter.
            if (_vpn is not null && !_vpn.DisposeAsync().AsTask().Wait(ExitShutdownTimeout))
            {
                Log("Shutdown exceeded ExitShutdownTimeout; forcing hosts and connectivity-guard cleanup", isRun: IsLogEnabled);
                BridgeNameResolver.Clear();
                WindowsConnectivityGuard.RestoreLeftovers();
            }
        }
        catch (Exception ex)
        {
            Log("Shutting the session down failed", ex, isRun: IsLogEnabled);
            BridgeNameResolver.Clear();
            WindowsConnectivityGuard.RestoreLeftovers();
        }

        try
        {
            _shuttingDownEvent?.Reset();
            _shuttingDownEvent?.Dispose();
            _shuttingDownEvent = null;
        }
        catch { }

        try
        {
            _singleInstance?.ReleaseMutex();
            _singleInstance?.Dispose();
            _singleInstance = null;
        }
        catch (Exception ex)
        {
            Log("Releasing the single instance mutex failed", ex, isRun: IsLogEnabled);
        }

        Log("Tor VPN for Windows stopped", isRun: IsLogEnabled);
        Logger.Flush();
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Log("Unhandled exception on the UI thread", e.Exception, isRun: IsLogEnabled);

        if (MainWindow is not { IsLoaded: true })
        {
            e.Handled = true;
            MessageBox.Show(e.Exception.Message, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }

        if (Interlocked.Exchange(ref _dispatcherErrorActive, 1) == 0)
        {
            try
            {
                MessageBox.Show(
                    e.Exception.Message,
                    Strings.ErrorTitle,
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            finally
            {
                Interlocked.Exchange(ref _dispatcherErrorActive, 0);
            }
        }

        // The window stays usable: a failed action should not take the whole tunnel down with it.
        e.Handled = true;
    }

    private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception exception)
        {
            Log("Unhandled exception", exception, isRun: IsLogEnabled);
        }
        else
        {
            Log($"Unhandled non-exception error: {e.ExceptionObject}", isRun: IsLogEnabled);
        }
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        Log("Unobserved task exception", e.Exception, isRun: IsLogEnabled);
        e.SetObserved();
    }
}
