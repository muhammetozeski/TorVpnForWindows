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
    private const string ActivationPipeName = AppConstants.Id + ".SingleInstance.Activate";
    private Mutex? _singleInstance;
    private CancellationTokenSource? _activationListenerCts;
    private VpnService? _vpn;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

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
            if (!TrySignalExistingInstance(args))
            {
                MessageBox.Show(Strings.ErrorAlreadyRunning, Strings.AppTitle, MessageBoxButton.OK, MessageBoxImage.Information);
            }

            Shutdown(0);
            return;
        }

        AppPaths.EnsureDirectories();
        ChildProcessRegistry.KillLeftovers();
        PortableDataMigration.Run();

        var settings = AppSettings.Load();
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
        StartActivationListener(settings, window);
        window.Show();
        if (request.Connect) _ = RunSafelyAsync(_ => _vpn.ConnectAsync());
    }

    /// <summary>Reads profile identity and explicit connection intent without crashing on unknown flags.</summary>
    static (string? Profile, bool Connect) ParseStartup(string[] arguments)
    {
        string? profile = null;
        bool connect = false;
        for (int index = 0; index < arguments.Length; index++)
        {
            var arg = arguments[index];
            switch (arg)
            {
                case "--connect":
                    connect = true;
                    break;
                case "--profile":
                    if (index + 1 < arguments.Length)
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

    private bool ClaimSingleInstance()
    {
        Mutex? candidate = null;
        try
        {
            // Global so a second elevated instance in another session is caught as well; two
            // instances would fight over the TUN adapter and the default route.
            candidate = new Mutex(initiallyOwned: true, AppConstants.InstanceMutex, out var created);
            if (created)
            {
                _singleInstance = candidate;
                return true;
            }

            try
            {
                if (candidate.WaitOne(TimeSpan.FromMilliseconds(250)))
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

    private void StartActivationListener(AppSettings settings, MainWindow window)
    {
        _activationListenerCts = new CancellationTokenSource();
        var token = _activationListenerCts.Token;
        _ = Task.Run(async () =>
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
                        System.IO.Pipes.PipeOptions.Asynchronous);
                    await server.WaitForConnectionAsync(token).ConfigureAwait(false);
                    using var reader = new StreamReader(server, System.Text.Encoding.UTF8);
                    var payload = await reader.ReadToEndAsync(token).ConfigureAwait(false);
                    var forwardedArgs = string.IsNullOrWhiteSpace(payload)
                        ? []
                        : System.Text.Json.JsonSerializer.Deserialize<string[]>(payload) ?? [];
                    var forwarded = ParseStartup(forwardedArgs);

                    _ = Dispatcher.BeginInvoke(() =>
                    {
                        try
                        {
                            if (!string.IsNullOrWhiteSpace(forwarded.Profile))
                            {
                                settings.SelectProfile(forwarded.Profile);
                            }

                            window.Show();
                            if (window.WindowState == WindowState.Minimized)
                            {
                                window.WindowState = WindowState.Normal;
                            }
                            window.Activate();

                            if (forwarded.Connect && _vpn is not null)
                            {
                                _ = RunSafelyAsync(_ => _vpn.ConnectAsync());
                            }
                        }
                        catch (Exception ex)
                        {
                            Log("Handling secondary instance activation failed", ex, isRun: IsLogEnabled);
                        }
                    });
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    try { await Task.Delay(500, token).ConfigureAwait(false); } catch { break; }
                }
            }
        }, CancellationToken.None);
    }

    private static bool TrySignalExistingInstance(string[] args)
    {
        try
        {
            using var client = new System.IO.Pipes.NamedPipeClientStream(".", ActivationPipeName, System.IO.Pipes.PipeDirection.Out);
            client.Connect(750);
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

    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            _activationListenerCts?.Cancel();
            _activationListenerCts?.Dispose();
            _activationListenerCts = null;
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
            _singleInstance?.ReleaseMutex();
            _singleInstance?.Dispose();
        }
        catch (Exception ex)
        {
            Log("Releasing the single instance mutex failed", ex, isRun: IsLogEnabled);
        }

        Log("Tor VPN for Windows stopped", isRun: IsLogEnabled);
        Logger.Flush();
        base.OnExit(e);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Log("Unhandled exception on the UI thread", e.Exception, isRun: IsLogEnabled);

        MessageBox.Show(
            e.Exception.Message,
            Strings.ErrorTitle,
            MessageBoxButton.OK,
            MessageBoxImage.Error);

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
