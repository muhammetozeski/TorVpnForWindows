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
    private Mutex? _singleInstance;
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
            MessageBox.Show(Strings.ErrorAlreadyRunning, Strings.AppTitle, MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown(0);
            return;
        }

        AppPaths.EnsureDirectories();
        PortableDataMigration.Run();

        var settings = AppSettings.Load();
        var request = ParseStartup(args);
        if (request.Profile is string requested)
        {
            if (!settings.SelectProfile(requested))
                throw new ArgumentException($"Unknown profile: {requested}");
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
        _vpn.ApplyInternetLists();

        // Before the window is even shown. The point of the kill switch is that there is no moment
        // between the application starting and Tor carrying the traffic during which something can
        // reach the network.
        if (settings.Values.KillSwitch && !_vpn.ArmStandbyBlock())
            throw new IOException("Traffic protection could not be installed. The VPN was not started.");

        var window = new MainWindow(settings, _vpn);
        MainWindow = window;
        window.Show();
        if (request.Connect) _ = RunSafelyAsync(_ => _vpn.ConnectAsync());
    }

    /// <summary>Reads profile identity and explicit connection intent without altering saved preferences.</summary>
    static (string? Profile, bool Connect) ParseStartup(string[] arguments)
    {
        string? profile = null;
        bool connect = false;
        for (int index = 0; index < arguments.Length; index++)
            switch (arguments[index])
            {
                case "--connect": connect = true; break;
                case "--profile" when index + 1 < arguments.Length: profile = arguments[++index]; break;
                default:
                    if (profile is not null || arguments[index].StartsWith("--", StringComparison.Ordinal))
                        throw new ArgumentException($"Unknown startup argument: {arguments[index]}");
                    profile = arguments[index]; break;
            }
        return (profile, connect);
    }

    private bool ClaimSingleInstance()
    {
        try
        {
            // Global so a second elevated instance in another session is caught as well; two
            // instances would fight over the TUN adapter and the default route.
            _singleInstance = new Mutex(initiallyOwned: true, AppConstants.InstanceMutex, out var created);

            if (!created)
            {
                _singleInstance.Dispose();
                _singleInstance = null;
            }

            return created;
        }
        catch (Exception ex)
        {
            Log("Could not claim the single instance mutex", ex, isRun: IsLogEnabled);
            throw;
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
            // Tearing the session down here is what removes the routes and the adapter.
            _vpn?.DisposeAsync().AsTask().Wait(ExitShutdownTimeout);
        }
        catch (Exception ex)
        {
            Log("Shutting the session down failed", ex, isRun: IsLogEnabled);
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
