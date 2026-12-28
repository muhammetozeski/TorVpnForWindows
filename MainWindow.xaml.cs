using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;
using TorVpnForWindows.Ui;

namespace TorVpnForWindows;

/// <summary>
/// Primary desktop window hosting connection status, live map and traffic indicators, profile and
/// transport settings, advanced configuration, and the live diagnostic log viewer.
/// </summary>
public partial class MainWindow : Window
{
    const bool IsLogEnabled = true;
    const double MapProjectionHeight = 360;
    const double MapOffsetY = 12;
    const double BytesPerKilobyte = 1024;
    const int StageClockIntervalSeconds = 1;
    const int ShortcutToastDurationSeconds = 4;
    const int MinRetainedLogEntries = 100;
    const string FallbackDash = "\u2014";
    static readonly string[] ByteUnits = ["B", "KB", "MB", "GB", "TB"];
    static readonly HashSet<string> ReservedWindowsDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    /// <summary>Whether the window has completed closing and detached its UI/tray resources.</summary>
    internal volatile bool IsClosed;

    /// <summary>Live bounded log entries bound to the Log tab list view.</summary>
    internal readonly ObservableCollection<LogEntry> LogEntries = [];

    readonly AppSettings Settings;
    readonly VpnService Vpn;
    readonly ConcurrentQueue<LogEntry> PendingLogEntries = new();
    readonly TrayIcon Tray;
    readonly DispatcherTimer StageClockTimer;

    DispatcherTimer? ShortcutToastTimer;
    ProgramListWindow? ActiveListWindow;
    int LogDrainScheduled;
    bool IsLoadingControls;
    bool IsMapReady;
    volatile bool ReallyClosing;
    bool ClosingInProgress;
    bool PowerActionInFlight;
    bool NewIdentityInFlight;
    bool PendingCustomModeWithoutLines;
    string? PendingCustomModeProfile;
    string? LastShortcutFileName;
    int DeferSettingsReloadDepth;
    string? LastLoggedUiState;

    /// <summary>Initializes the window, binds live services and controls, and restores initial state.</summary>
    /// <param name="settings">Shared profile and preference store.</param>
    /// <param name="vpn">Shared VPN lifecycle supervisor.</param>
    public MainWindow(AppSettings settings, VpnService vpn)
    {
        Settings = settings;
        Vpn = vpn;
        Settings.Changed += OnSettingsChanged;

        InitializeComponent();

        LogList.ItemsSource = LogEntries;

        InternetListsCard.ListsChanged += lists => RunUserAction(() => Settings.Set(SettingDefinitions.InternetLists, lists));
        InternetListsCard.EditRequested += isWhite =>
            OpenFilterListEditor(isWhite ? FilterListKind.InternetWhitelist : FilterListKind.InternetBlacklist);
        TunnelListsCard.ListsChanged += lists => RunUserAction(() => Settings.Set(SettingDefinitions.TunnelLists, lists));
        TunnelListsCard.EditRequested += isWhite =>
            OpenFilterListEditor(isWhite ? FilterListKind.TunnelWhitelist : FilterListKind.TunnelBlacklist);
        BridgeFallbacksCardControl.FallbacksChanged += fallbacks => RunDeferredReloadUserAction(() => Settings.Set(SettingDefinitions.BridgeFallbacks, fallbacks));
        AdvancedSettingsCardControl.ValueSubmitted += (entry, value) => RunDeferredReloadUserAction(() => Settings.SetAdvanced(entry, value));
        AdvancedSettingsCardControl.ValueReset += entry => RunUserAction(() => Settings.ResetAdvanced(entry));
        AdvancedSettingsCardControl.ResetAllRequested += () => RunUserAction(() => Settings.ResetAllAdvanced());

        foreach (LogEntry entry in Logger.Snapshot())
        {
            LogEntries.Add(entry);
        }

        Logger.Entry += OnLogEntry;
        LocManager.LanguageChanged += ApplyStrings;
        Vpn.StatusChanged += OnStatusChanged;
        Vpn.TrafficChanged += OnTrafficChanged;

        Tray = new TrayIcon();
        Tray.ShowRequested += ShowFromTray;
        Tray.ConnectRequested += OnTrayConnectRequested;
        Tray.DisconnectRequested += OnTrayDisconnectRequested;
        Tray.ExitRequested += RequestExitFromTray;

        StageClockTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(StageClockIntervalSeconds) };
        StageClockTimer.Tick += (_, _) => UpdateStagePill(Vpn.CurrentStatus);

        FitToWorkAreaHeight();
        LoadWorldMap();
        LoadSettingsIntoControls();
        ApplyStrings();
        Render(Vpn.CurrentStatus);
        RenderTraffic(Vpn.Traffic);

        SourceInitialized += (_, _) => WindowChromeHelper.UseDarkTitleBar(this);
    }

    /// <summary>Marks the window as shutting down because Windows is ending the user session.</summary>
    internal void PrepareForSystemShutdown() => ReallyClosing = true;

    /// <summary>Idempotently flushes uncommitted UI edits, stops timers, detaches event listeners, and disposes the notification tray icon.</summary>
    internal void ShutdownUiForExit()
    {
        ReallyClosing = true;
        if (IsClosed)
        {
            return;
        }

        Settings.Changed -= OnSettingsChanged;
        FlushPendingEdits();

        IsClosed = true;
        StageClockTimer.Stop();
        ShortcutToastTimer?.Stop();
        Logger.Entry -= OnLogEntry;
        while (PendingLogEntries.TryDequeue(out _))
        {
        }

        LocManager.LanguageChanged -= ApplyStrings;
        Vpn.StatusChanged -= OnStatusChanged;
        Vpn.TrafficChanged -= OnTrafficChanged;
        Tray.Dispose();
    }

    #region Layout and Localization

    /// <summary>Sizes the window vertically to the primary monitor work area and centers it horizontally.</summary>
    void FitToWorkAreaHeight()
    {
        Rect workArea = SystemParameters.WorkArea;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Height = workArea.Height;
        Top = workArea.Top;
        Left = Math.Max(workArea.Left, workArea.Left + ((workArea.Width - Width) / 2));
    }

    /// <summary>Applies current <see cref="Strings"/> values across all tabs, cards, dropdowns, status text, and the tray menu.</summary>
    void ApplyStrings()
    {
        ApplyProfileStrings();
        Title = Strings.AppTitle;
        HeaderTitle.Text = Strings.AppTitle;
        HeaderSubtitle.Text = Strings.AppSubtitle;

        TabStatus.Header = Strings.TabStatus;
        TabSettings.Header = Strings.TabSettings;
        TabLog.Header = Strings.TabLog;

        NewIdentityButton.Content = Strings.ButtonNewIdentity;
        RetryButton.Content = Strings.ButtonRetry;
        UdpNotice.Text = Strings.StatusUdpNotice;

        EntryAddressLabel.Text = Strings.StatusEntryAddress;
        ExitAddressLabel.Text = Strings.StatusExitAddress;
        ExitCountryLabel.Text = Strings.StatusExitCountry;
        DownloadLabel.Text = Strings.StatusDownload;
        UploadLabel.Text = Strings.StatusUpload;
        RenderTraffic(Vpn.Traffic);

        SectionConnection.Text = Strings.SectionConnection;
        SectionNetwork.Text = Strings.SectionNetwork;
        SectionApplication.Text = Strings.SectionApplication;
        SectionAdvanced.Text = Strings.SectionAdvanced;

        LanguageLabel.Text = Strings.SettingLanguage;
        ExitCountryLabelSetting.Text = Strings.SettingExitCountry;
        ExitCountryHint.Text = Strings.SettingExitCountryHint;
        BridgeLabel.Text = Strings.SettingBridges;
        BridgeHint.Text = Strings.SettingBridgesHint;
        CustomBridgeHint.Text = Strings.SettingBridgesCustomHint;
        MeekFrontLabel.Text = Strings.MeekFrontLabel;
        MeekFrontHint.Text = Strings.MeekFrontHint;

        KillSwitchLabel.Text = Strings.SettingKillSwitch;
        KillSwitchHint.Text = Strings.SettingKillSwitchHint;
        StrictRouteLabel.Text = Strings.SettingStrictRoute;
        StrictRouteHint.Text = Strings.SettingStrictRouteHint;
        AllowLanLabel.Text = Strings.SettingAllowLan;
        AllowLanHint.Text = Strings.SettingAllowLanHint;

        InternetListsCard.ApplyTexts(new ProgramListsCard.CardTexts(
            Strings.SettingInternetLists,
            Strings.SettingInternetListsHint,
            Strings.TipInternetWhiteEdit,
            Strings.TipInternetWhiteToggle,
            Strings.TipInternetWhiteReset,
            Strings.TipInternetBlackEdit,
            Strings.TipInternetBlackToggle,
            Strings.TipInternetBlackReset,
            Strings.TipInternetModeReset));

        TunnelListsCard.ApplyTexts(new ProgramListsCard.CardTexts(
            Strings.SettingTunnelLists,
            Strings.SettingTunnelListsHint,
            Strings.TipTunnelWhiteEdit,
            Strings.TipTunnelWhiteToggle,
            Strings.TipTunnelWhiteReset,
            Strings.TipTunnelBlackEdit,
            Strings.TipTunnelBlackToggle,
            Strings.TipTunnelBlackReset,
            Strings.TipTunnelModeReset));

        WebsiteFilteringLabel.Text = Strings.WebsiteFilteringToggleLabel;
        ChromeExtensionButton.Content = Strings.WebsiteExtensionButton;
        ChromeExtensionHint.Text = Strings.WebsiteExtensionHint;

        BridgeFallbacksCardControl.ApplyStrings();
        AdvancedSettingsCardControl.ApplyStrings();

        AutoConnectLabel.Text = Strings.SettingAutoConnect;
        MinimizeToTrayLabel.Text = Strings.SettingMinimizeToTray;
        StartMinimizedLabel.Text = Strings.SettingStartMinimized;

        TunNameLabel.Text = Strings.SettingTunName;
        MtuLabel.Text = Strings.SettingMtu;
        RestartNeededText.Text = Strings.SettingRestartNeeded;

        ApplySettingsTooltips();

        LogCopyButton.Content = Strings.LogCopy;
        LogClearButton.Content = Strings.LogClear;
        LogFolderButton.Content = Strings.LogOpenFolder;
        AutoScrollLabel.Text = Strings.LogAutoScroll;

        RebuildLocalizedCombos();
        if (ShortcutToast.Visibility == Visibility.Visible && LastShortcutFileName is not null)
        {
            ShortcutToastText.Text = string.Format(Strings.ProfileShortcutCopied, LastShortcutFileName);
        }

        Render(Vpn.CurrentStatus);
        Tray.ApplyStrings();
    }

    /// <summary>Applies detailed user-perspective tooltips across all controls on the Settings tab.</summary>
    void ApplySettingsTooltips()
    {
        ProfileLabel.ToolTip = Strings.TipProfileCombo;
        ComboTooltip.SetMenuDescription(ProfileCombo, Strings.TipProfileCombo);
        NewProfileButton.ToolTip = Strings.TipNewProfileButton;
        ProfileNameLabel.ToolTip = Strings.TipProfileNameBox;
        ProfileNameBox.ToolTip = Strings.TipProfileNameBox;
        ProfileShortcutButton.ToolTip = Strings.TipProfileShortcutButton;

        LanguageLabel.ToolTip = Strings.TipLanguageCombo;
        ComboTooltip.SetMenuDescription(LanguageCombo, Strings.TipLanguageCombo);

        ExitCountryLabelSetting.ToolTip = Strings.TipExitCountryCombo;
        ExitCountryHint.ToolTip = Strings.TipExitCountryCombo;
        ComboTooltip.SetMenuDescription(ExitCountryCombo, Strings.TipExitCountryCombo);

        BridgeLabel.ToolTip = Strings.TipBridgeCombo;
        BridgeHint.ToolTip = Strings.TipBridgeCombo;
        ComboTooltip.SetMenuDescription(BridgeCombo, Strings.TipBridgeCombo);

        MeekFrontLabel.ToolTip = Strings.TipMeekFrontCombo;
        MeekFrontHint.ToolTip = Strings.TipMeekFrontCombo;
        ComboTooltip.SetMenuDescription(MeekFrontCombo, Strings.TipMeekFrontCombo);

        CustomBridgeHint.ToolTip = Strings.TipCustomBridgeBox;
        CustomBridgeBox.ToolTip = Strings.TipCustomBridgeBox;

        KillSwitchLabel.ToolTip = Strings.TipKillSwitch;
        KillSwitchHint.ToolTip = Strings.TipKillSwitch;
        KillSwitchToggle.ToolTip = Strings.TipKillSwitch;

        StrictRouteLabel.ToolTip = Strings.TipStrictRoute;
        StrictRouteHint.ToolTip = Strings.TipStrictRoute;
        StrictRouteToggle.ToolTip = Strings.TipStrictRoute;

        AllowLanLabel.ToolTip = Strings.TipAllowLan;
        AllowLanHint.ToolTip = Strings.TipAllowLan;
        AllowLanToggle.ToolTip = Strings.TipAllowLan;

        WebsiteFilteringLabel.ToolTip = Strings.TipWebsiteFilteringToggle;
        WebsiteFilteringToggle.ToolTip = Strings.TipWebsiteFilteringToggle;

        ChromeExtensionButton.ToolTip = Strings.TipChromeExtensionButton;
        ChromeExtensionHint.ToolTip = Strings.TipChromeExtensionButton;

        AutoConnectLabel.ToolTip = Strings.TipAutoConnect;
        AutoConnectToggle.ToolTip = Strings.TipAutoConnect;

        MinimizeToTrayLabel.ToolTip = Strings.TipMinimizeToTray;
        MinimizeToTrayToggle.ToolTip = Strings.TipMinimizeToTray;

        StartMinimizedLabel.ToolTip = Strings.TipStartMinimized;
        StartMinimizedToggle.ToolTip = Strings.TipStartMinimized;

        TunNameLabel.ToolTip = Strings.TipTunNameBox;
        TunNameBox.ToolTip = Strings.TipTunNameBox;

        MtuLabel.ToolTip = Strings.TipMtuBox;
        MtuBox.ToolTip = Strings.TipMtuBox;
    }

    /// <summary>Rebuilds language, exit-country, bridge-mode, and Meek-front dropdown items using current localized labels and option tooltips.</summary>
    void RebuildLocalizedCombos()
    {
        bool wasLoading = IsLoadingControls;
        IsLoadingControls = true;

        try
        {
            List<SelectionOption<string>> languages =
            [
                new(LocManager.SystemLanguage, Strings.LanguageSystem, Strings.TipLanguageSystemItem)
            ];

            foreach ((string code, string name) in LocManager.Available)
            {
                languages.Add(new SelectionOption<string>(
                    code,
                    name,
                    string.Format(CultureInfo.CurrentCulture, Strings.TipLanguageExplicitItemFormat, name)));
            }

            LanguageCombo.ItemsSource = languages;
            LanguageCombo.DisplayMemberPath = nameof(SelectionOption<string>.Label);
            LanguageCombo.SelectedItem =
                languages.FirstOrDefault(language => string.Equals(language.Value, Settings.Values.Language, StringComparison.OrdinalIgnoreCase))
                ?? languages[0];
            ComboTooltip.Refresh(LanguageCombo);

            List<SelectionOption<string>> countries = ExitCountries.Build(Strings.ExitCountryAny)
                .Select(static country => new SelectionOption<string>(
                    country.Code ?? string.Empty,
                    country.DisplayName,
                    string.IsNullOrEmpty(country.Code)
                        ? Strings.TipExitCountryAnyItem
                        : string.Format(
                            CultureInfo.CurrentCulture,
                            Strings.TipExitCountrySpecificItemFormat,
                            country.DisplayName,
                            country.Code.ToUpperInvariant())))
                .ToList();

            ExitCountryCombo.ItemsSource = countries;
            ExitCountryCombo.DisplayMemberPath = nameof(SelectionOption<string>.Label);
            ExitCountryCombo.SelectedItem =
                countries.FirstOrDefault(country => string.Equals(country.Value, Settings.Values.ExitCountry ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                ?? countries[0];
            ComboTooltip.Refresh(ExitCountryCombo);

            List<SelectionOption<BridgeMode>> bridgeModes =
            [
                new(BridgeMode.None, Strings.BridgeNone, Strings.TipBridgeNoneItem),
                new(BridgeMode.Obfs4, Strings.BridgeObfs4, Strings.TipBridgeObfs4Item),
                new(BridgeMode.Snowflake, Strings.BridgeSnowflake, Strings.TipBridgeSnowflakeItem),
                new(BridgeMode.Meek, Strings.BridgeMeek, Strings.TipBridgeMeekItem),
                new(BridgeMode.Custom, Strings.BridgeCustom, Strings.TipBridgeCustomItem)
            ];

            if (PendingCustomModeWithoutLines &&
                (!string.Equals(PendingCustomModeProfile, Settings.ActiveProfileName, StringComparison.OrdinalIgnoreCase) ||
                 Settings.Values.BridgeMode == BridgeMode.Custom))
            {
                PendingCustomModeWithoutLines = false;
                PendingCustomModeProfile = null;
            }

            BridgeMode displayBridgeMode = PendingCustomModeWithoutLines ? BridgeMode.Custom : Settings.Values.BridgeMode;
            BridgeCombo.ItemsSource = bridgeModes;
            BridgeCombo.DisplayMemberPath = nameof(SelectionOption<BridgeMode>.Label);
            BridgeCombo.SelectedItem =
                bridgeModes.FirstOrDefault(option => option.Value == displayBridgeMode)
                ?? bridgeModes[0];
            ComboTooltip.Refresh(BridgeCombo);

            List<SelectionOption<string>> fronts =
            [
                new(string.Empty, Strings.MeekFrontDefault, Strings.TipMeekFrontDefaultItem),
                new(MeekFronts.Mixed, Strings.MeekFrontMixed, Strings.TipMeekFrontMixedItem)
            ];
            fronts.AddRange(MeekFronts.All.Select(static front => new SelectionOption<string>(
                front.Domain,
                $"{front.Domain} ({front.Description})",
                string.Format(CultureInfo.CurrentCulture, Strings.TipMeekFrontSpecificItemFormat, front.Domain, front.Description))));

            MeekFrontCombo.ItemsSource = fronts;
            MeekFrontCombo.DisplayMemberPath = nameof(SelectionOption<string>.Label);
            MeekFrontCombo.SelectedItem =
                fronts.FirstOrDefault(front => string.Equals(front.Value, Settings.Values.MeekFront ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                ?? fronts[0];
            ComboTooltip.Refresh(MeekFrontCombo);
        }
        finally
        {
            IsLoadingControls = wasLoading;
        }
    }

    /// <summary>Loads the active profile's toggles, text boxes, bridge panels, program lists, and advanced settings into UI controls.</summary>
    void LoadSettingsIntoControls()
    {
        IsLoadingControls = true;

        try
        {
            KillSwitchToggle.IsChecked = Settings.Values.KillSwitch;
            StrictRouteToggle.IsChecked = Settings.Values.StrictRoute;
            AllowLanToggle.IsChecked = Settings.Values.AllowLan;
            AutoConnectToggle.IsChecked = Settings.Values.AutoConnect;
            MinimizeToTrayToggle.IsChecked = Settings.Values.MinimizeToTray;
            StartMinimizedToggle.IsChecked = Settings.Values.StartMinimized;

            TunNameBox.Text = Settings.Values.TunInterfaceName;
            MtuBox.Text = Settings.Values.Mtu.ToString(CultureInfo.InvariantCulture);
            CustomBridgeBox.Text = string.Join(Environment.NewLine, Settings.Values.CustomBridges);

            if (PendingCustomModeWithoutLines &&
                (!string.Equals(PendingCustomModeProfile, Settings.ActiveProfileName, StringComparison.OrdinalIgnoreCase) ||
                 Settings.Values.BridgeMode == BridgeMode.Custom))
            {
                PendingCustomModeWithoutLines = false;
                PendingCustomModeProfile = null;
            }

            BridgeMode effectiveUiBridgeMode = PendingCustomModeWithoutLines ? BridgeMode.Custom : Settings.Values.BridgeMode;

            CustomBridgePanel.Visibility =
                effectiveUiBridgeMode == BridgeMode.Custom ? Visibility.Visible : Visibility.Collapsed;

            MeekFrontPanel.Visibility =
                effectiveUiBridgeMode == BridgeMode.Meek ? Visibility.Visible : Visibility.Collapsed;

            BridgeFallbacksCardControl.Visibility =
                effectiveUiBridgeMode != BridgeMode.None ? Visibility.Visible : Visibility.Collapsed;
            BridgeFallbacksCardControl.Bind(Settings.Values with { BridgeMode = effectiveUiBridgeMode });

            InternetListsCard.Bind(Settings.Values.InternetLists);
            TunnelListsCard.Bind(Settings.Values.TunnelLists);
            WebsiteFilteringToggle.IsChecked = Settings.Values.WebsiteFilteringEnabled;
            AdvancedSettingsCardControl.Bind(Settings.Values, !Settings.IsDefaultProfile);
        }
        finally
        {
            IsLoadingControls = false;
        }
    }

    #endregion

    #region Status, Map, and Traffic Rendering

    /// <summary>Marshals a background <see cref="VpnStatus"/> update onto the WPF dispatcher and renders it if the window is open.</summary>
    /// <param name="status">Latest immutable VPN session status snapshot.</param>
    void OnStatusChanged(VpnStatus status) => Dispatcher.BeginInvoke(() =>
    {
        if (IsClosed)
        {
            return;
        }

        try
        {
            Render(status);
        }
        catch (Exception exception)
        {
            Log("Rendering VPN status failed", exception, isRun: IsLogEnabled);
        }
    });

    /// <summary>Marshals a background <see cref="TrafficSnapshot"/> update onto the WPF dispatcher and updates throughput labels.</summary>
    /// <param name="traffic">Latest Tor bandwidth counters and rates.</param>
    void OnTrafficChanged(TrafficSnapshot traffic) => Dispatcher.BeginInvoke(() =>
    {
        if (IsClosed)
        {
            return;
        }

        try
        {
            RenderTraffic(traffic);
        }
        catch (Exception exception)
        {
            Log("Rendering traffic indicators failed", exception, isRun: IsLogEnabled);
        }
    });

    /// <summary>Updates download/upload rate and cumulative byte labels from <paramref name="traffic"/>.</summary>
    /// <param name="traffic">Traffic counters and rates to format.</param>
    void RenderTraffic(TrafficSnapshot traffic)
    {
        DownloadSpeed.Text = FormatRate(traffic.ReadPerSecond);
        UploadSpeed.Text = FormatRate(traffic.WritePerSecond);

        DownloadTotal.Text = string.Format(CultureInfo.CurrentCulture, Strings.StatusTotalFormat, FormatBytes(traffic.TotalRead));
        UploadTotal.Text = string.Format(CultureInfo.CurrentCulture, Strings.StatusTotalFormat, FormatBytes(traffic.TotalWritten));
    }

    /// <summary>Parses and freezes the embedded equirectangular world-map path geometry into <c>MapLand</c>.</summary>
    void LoadWorldMap()
    {
        try
        {
            using Stream? stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream(AppConstants.WorldMapResourceName);

            if (stream is null)
            {
                Log("The world map outlines are missing from the assembly; the map is hidden.", isRun: IsLogEnabled);
                return;
            }

            using var reader = new StreamReader(stream);
            string data = reader.ReadToEnd();

            Geometry geometry = Geometry.Parse(data);
            geometry.Freeze();
            MapLand.Data = geometry;
            IsMapReady = true;
        }
        catch (Exception exception)
        {
            Log("Could not load the world map", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Projects <paramref name="exit"/>'s country centroid onto the world map canvas and toggles map visibility.</summary>
    /// <param name="exit">Observed Tor exit metadata, or <c>null</c>.</param>
    /// <param name="visible">Whether the session cards are currently visible.</param>
    void RenderMap(ExitInfo? exit, bool visible)
    {
        bool showMap = visible && exit is not null && IsMapReady;
        MapCard.Visibility = showMap ? Visibility.Visible : Visibility.Collapsed;

        if (!showMap)
        {
            return;
        }

        (double X, double Y)? position = CountryLocations.Project(exit?.CountryCode, MapCanvas.Width, MapProjectionHeight);

        if (position is null)
        {
            MapMarker.Visibility = Visibility.Collapsed;
            MapHalo.Visibility = Visibility.Collapsed;
            MapUnknownText.Text = Strings.StatusMapUnknown;
            MapUnknownText.Visibility = exit is null ? Visibility.Collapsed : Visibility.Visible;
            return;
        }

        MapUnknownText.Visibility = Visibility.Collapsed;

        Canvas.SetLeft(MapMarker, position.Value.X - (MapMarker.Width / 2));
        Canvas.SetTop(MapMarker, position.Value.Y - MapOffsetY - (MapMarker.Height / 2));
        Canvas.SetLeft(MapHalo, position.Value.X - (MapHalo.Width / 2));
        Canvas.SetTop(MapHalo, position.Value.Y - MapOffsetY - (MapHalo.Height / 2));

        MapMarker.Visibility = Visibility.Visible;
        MapHalo.Visibility = Visibility.Visible;
    }

    /// <summary>Synchronizes the power toggle's checked state, working tag, and enabled flag with <paramref name="status"/>.</summary>
    /// <param name="status">Current VPN status snapshot.</param>
    void SyncPowerToggleVisual(VpnStatus status)
    {
        bool connected = status.State == VpnState.Connected;
        bool working = status.State is VpnState.WaitingForNetwork or VpnState.Preparing
            or VpnState.Bootstrapping or VpnState.EstablishingTunnel or VpnState.Interrupted;

        PowerToggle.IsChecked = connected || working;
        PowerToggle.Tag = connected ? null : working ? UiTheme.PowerButtonWorkingTag : null;
        PowerToggle.IsEnabled = !PowerActionInFlight && status.State != VpnState.Disconnecting;
    }

    /// <summary>Renders the entire Status tab, window icon, and tray icon from <paramref name="status"/>.</summary>
    /// <param name="status">Current VPN status snapshot.</param>
    void Render(VpnStatus status)
    {
        if (IsClosed)
        {
            return;
        }

        bool connected = status.State == VpnState.Connected;

        SyncPowerToggleVisual(status);

        StateText.Text = status.State switch
        {
            VpnState.Disconnected => Strings.StateDisconnected,
            VpnState.WaitingForNetwork => Strings.StateWaitingForNetwork,
            VpnState.Preparing => Strings.StatePreparing,
            VpnState.Bootstrapping => Strings.StateBootstrapping,
            VpnState.EstablishingTunnel => Strings.StateEstablishingTunnel,
            VpnState.Connected => Strings.StateConnected,
            VpnState.Disconnecting => Strings.StateDisconnecting,
            VpnState.Interrupted => Strings.StateReconnecting,
            VpnState.Failed => Strings.StateFailed,
            _ => status.State.ToString()
        };

        string? localizedNotice = status.Notice?.FormatLocalized();
        StateHint.Text = status.State switch
        {
            VpnState.Connected => localizedNotice ?? Strings.HintConnected,
            VpnState.Interrupted => Vpn.TrafficBlocked ? Strings.HintReconnectingBlocked : Strings.HintReconnecting,
            VpnState.WaitingForNetwork => Vpn.TrafficBlocked ? Strings.HintWaitingForNetworkBlocked : Strings.HintWaitingForNetwork,
            VpnState.Failed => localizedNotice ?? Strings.HintConnectionFailed,
            _ => Vpn.TrafficBlocked ? Strings.HintBlockedUntilConnected : Strings.HintDisconnected
        };

        bool connectedButBlocked = status.State == VpnState.Connected && status.Notice is not null;

        StateHint.Foreground = connectedButBlocked ? UiTheme.WarningBrush : UiTheme.MutedBrush;

        StateText.Foreground = status.State switch
        {
            VpnState.Connected when connectedButBlocked => UiTheme.WarningBrush,
            VpnState.Connected => UiTheme.SuccessBrush,
            VpnState.Failed => UiTheme.DangerBrush,
            VpnState.Interrupted or VpnState.WaitingForNetwork => UiTheme.WarningBrush,
            _ => UiTheme.TextBrush
        };

        bool showProgress = status.State is VpnState.Preparing or VpnState.Bootstrapping
            or VpnState.EstablishingTunnel or VpnState.Interrupted;
        ProgressPanel.Visibility = showProgress ? Visibility.Visible : Visibility.Collapsed;
        BootstrapBar.Value = status.BootstrapProgress;
        BootstrapText.Text = showProgress
            ? $"{status.BootstrapProgress}%  {status.BootstrapSummary}".TrimEnd()
            : string.Empty;

        bool showSession = connected;
        ExitCard.Visibility = showSession ? Visibility.Visible : Visibility.Collapsed;
        TrafficPanel.Visibility = showSession ? Visibility.Visible : Visibility.Collapsed;
        UdpNotice.Visibility = showSession ? Visibility.Visible : Visibility.Collapsed;
        RenderMap(status.Exit, showSession);
        UpdateStagePill(status);

        EntryAddressValue.Text = status.Entry is { } entry
            ? entry.CountryCode is null ? entry.Address : $"{entry.Address} ({entry.CountryCode})"
            : showSession ? Strings.StatusChecking : FallbackDash;

        if (status.Exit is { } exit)
        {
            ExitAddressValue.Text = exit.IpAddress;
            ExitCountryValue.Text = exit.CountryCode is null
                ? Strings.StatusUnknown
                : $"{ExitCountries.DisplayNameOf(exit.CountryCode)} ({exit.CountryCode.ToUpperInvariant()})";

            if (!exit.TorStatusReported)
            {
                ExitConfirmText.Text = string.Empty;
            }
            else
            {
                ExitConfirmText.Text = exit.ConfirmedTor ? Strings.StatusConfirmed : Strings.StatusNotConfirmed;
                ExitConfirmText.Foreground = exit.ConfirmedTor ? UiTheme.MutedBrush : UiTheme.WarningBrush;
            }
        }
        else if (showSession)
        {
            ExitAddressValue.Text = Strings.StatusChecking;
            ExitCountryValue.Text = FallbackDash;
            ExitConfirmText.Text = string.Empty;
        }

        NewIdentityButton.IsEnabled = connected && !NewIdentityInFlight;
        NewIdentityButton.Content = Strings.ButtonNewIdentity;

        BitmapImage? windowIcon = StateIcons.ForWindow(status.State);
        if (windowIcon is not null)
        {
            Icon = windowIcon;
        }

        Tray.Update(connected, status.State);
        LogUiRenderTransition(
            status,
            PowerToggle.IsChecked == true,
            PowerToggle.Tag as string,
            showProgress,
            showSession,
            MapCard.Visibility == Visibility.Visible);
    }

    /// <summary>Updates the transport stage badge text, border accent, and one-second countdown timer from <paramref name="status"/>.</summary>
    /// <param name="status">Current VPN status snapshot.</param>
    void UpdateStagePill(VpnStatus status)
    {
        VpnStageStatus? stage = status.Stage;
        if (status.State is VpnState.Disconnected or VpnState.Disconnecting or VpnState.Failed || stage is null)
        {
            StatusPillBorder.Visibility = Visibility.Collapsed;
            StageClockTimer.Stop();
            return;
        }

        string modeLabel = BridgeFallbacksCard.LabelFor(stage.Mode);
        string pillText;
        bool accentBorder = false;
        bool warningBorder = false;
        bool successBorder = false;
        bool needsClock = false;

        switch (status.State)
        {
            case VpnState.Connected when stage.Mode == BridgeMode.None:
                pillText = Strings.BridgeDirectLabel;
                successBorder = true;
                break;

            case VpnState.Connected when stage.IsTerminalStay:
                pillText = string.Format(CultureInfo.CurrentCulture, Strings.PillConnectedStayFormat, modeLabel);
                warningBorder = true;
                break;

            case VpnState.Connected when stage.IsFallback:
                pillText = string.Format(CultureInfo.CurrentCulture, Strings.PillConnectedFallbackFormat, modeLabel);
                warningBorder = true;
                break;

            case VpnState.Connected:
                pillText = string.Format(CultureInfo.CurrentCulture, Strings.PillConnectedPrimaryFormat, modeLabel);
                successBorder = true;
                break;

            case VpnState.Interrupted:
                string baseText = string.Format(CultureInfo.CurrentCulture, Strings.PillNextStepFormat, modeLabel);
                if (stage.NextRetryUtc is { } retryUtc)
                {
                    int seconds = Math.Max(0, (int)Math.Ceiling((retryUtc - DateTimeOffset.UtcNow).TotalSeconds));
                    pillText = seconds > 0
                        ? $"{baseText} \u00B7 {string.Format(CultureInfo.CurrentCulture, Strings.PillSecondsLeftFormat, seconds)}"
                        : baseText;
                    needsClock = seconds > 0;
                }
                else
                {
                    pillText = baseText;
                }

                warningBorder = true;
                break;

            case VpnState.WaitingForNetwork:
                pillText = stage.Mode == BridgeMode.None
                    ? Strings.BridgeDirectLabel
                    : string.Format(CultureInfo.CurrentCulture, Strings.PillConnectedPrimaryFormat, modeLabel);
                warningBorder = true;
                break;

            default:
                if (stage.Mode == BridgeMode.None)
                {
                    pillText = Strings.BridgeDirectLabel;
                }
                else if (stage.IsTerminalStay)
                {
                    pillText = string.Format(CultureInfo.CurrentCulture, Strings.PillTerminalStayFormat, modeLabel);
                    warningBorder = true;
                }
                else
                {
                    string prefix = string.Format(
                        CultureInfo.CurrentCulture,
                        stage.IsFallback ? Strings.PillFallbackStepFormat : Strings.PillPrimaryStepFormat,
                        stage.StepNumber,
                        stage.TotalSteps,
                        modeLabel);

                    if (stage.StepDeadlineUtc is { } deadlineUtc)
                    {
                        int seconds = Math.Max(0, (int)Math.Ceiling((deadlineUtc - DateTimeOffset.UtcNow).TotalSeconds));
                        pillText = $"{prefix} \u00B7 {string.Format(CultureInfo.CurrentCulture, Strings.PillSecondsLeftFormat, seconds)}";
                        needsClock = seconds > 0;
                    }
                    else
                    {
                        pillText = prefix;
                    }

                    accentBorder = !stage.IsFallback;
                    warningBorder = stage.IsFallback;
                }

                break;
        }

        StatusPillText.Text = pillText;
        StatusPillBorder.BorderBrush = successBorder
            ? UiTheme.SuccessBrush
            : warningBorder
                ? UiTheme.WarningBrush
                : accentBorder
                    ? UiTheme.AccentBrush
                    : UiTheme.BorderBrush;
        StatusPillText.Foreground = warningBorder ? UiTheme.WarningBrush : UiTheme.TextBrush;
        StatusPillBorder.Visibility = Visibility.Visible;

        if (needsClock)
        {
            if (!StageClockTimer.IsEnabled)
            {
                StageClockTimer.Start();
            }
        }
        else
        {
            StageClockTimer.Stop();
        }
    }

    /// <summary>Records distinct Status-tab visual transitions in the diagnostic log without repeating identical frames.</summary>
    /// <param name="status">Rendered VPN status snapshot.</param>
    /// <param name="powerChecked">Whether the power toggle is checked.</param>
    /// <param name="powerTag">Tag applied to the power toggle.</param>
    /// <param name="progressVisible">Whether the bootstrap progress bar is visible.</param>
    /// <param name="sessionVisible">Whether connected session cards are visible.</param>
    /// <param name="mapVisible">Whether the world map card is visible.</param>
    void LogUiRenderTransition(
        VpnStatus status,
        bool powerChecked,
        string? powerTag,
        bool progressVisible,
        bool sessionVisible,
        bool mapVisible)
    {
        string powerVisual = !powerChecked
            ? "OffGrey"
            : powerTag == UiTheme.PowerButtonWorkingTag ? "WorkingAmber" : "ConnectedGreen";
        string stageKey = status.Stage is { } stage
            ? $"{stage.Mode}:{stage.StepNumber}/{stage.TotalSteps}:fb={stage.IsFallback}:stay={stage.IsTerminalStay}"
            : "none";
        string exitCountry = status.Exit?.CountryCode ?? "none";
        string signature = $"{status.State}|{powerVisual}|{status.BootstrapProgress}|{progressVisible}|{sessionVisible}|{mapVisible}|{stageKey}|{exitCountry}|{status.Message}";
        if (signature == LastLoggedUiState)
        {
            return;
        }

        LastLoggedUiState = signature;
        Log(
            $"UI rendered: state={status.State}, powerButton={powerVisual} (checked={powerChecked}), " +
            $"progress={status.BootstrapProgress}% (visible={progressVisible}), sessionCards={sessionVisible}, " +
            $"mapVisible={mapVisible} (country={exitCountry}), stage={stageKey}",
            isRun: IsLogEnabled);
    }

    /// <summary>Formats a byte count into a localized binary-unit string (<c>B</c> through <c>TB</c>).</summary>
    /// <param name="bytes">Byte quantity to format.</param>
    /// <returns>Human-readable byte string.</returns>
    static string FormatBytes(double bytes)
    {
        double value = Math.Max(0, bytes);
        int unitIndex = 0;

        while (value >= BytesPerKilobyte && unitIndex < ByteUnits.Length - 1)
        {
            value /= BytesPerKilobyte;
            unitIndex++;
        }

        return unitIndex == 0
            ? string.Format(CultureInfo.CurrentCulture, "{0:0} {1}", value, ByteUnits[unitIndex])
            : string.Format(CultureInfo.CurrentCulture, "{0:0.#} {1}", value, ByteUnits[unitIndex]);
    }

    /// <summary>Formats a throughput rate in bytes per second using <see cref="FormatBytes"/>.</summary>
    /// <param name="bytesPerSecond">Throughput in bytes per second.</param>
    /// <returns>Human-readable rate string suffixed with <c>/s</c>.</returns>
    static string FormatRate(double bytesPerSecond) => FormatBytes(bytesPerSecond) + "/s";

    /// <summary>Enqueues a live <see cref="LogEntry"/> into the bounded UI queue and schedules at most one coalesced dispatcher drain.</summary>
    /// <param name="entry">Newly published log entry.</param>
    void OnLogEntry(LogEntry entry)
    {
        if (IsClosed)
        {
            return;
        }

        PendingLogEntries.Enqueue(entry);
        int capacity = Math.Max(MinRetainedLogEntries, Logger.MaxInMemory);
        while (PendingLogEntries.Count > capacity && PendingLogEntries.TryDequeue(out _))
        {
        }

        ScheduleLogDrain();
    }

    /// <summary>Schedules a single background-priority UI drain of <see cref="PendingLogEntries"/> when none is already queued.</summary>
    void ScheduleLogDrain()
    {
        if (!IsClosed && Interlocked.Exchange(ref LogDrainScheduled, 1) == 0)
        {
            _ = Dispatcher.BeginInvoke(DrainPendingLogEntries, DispatcherPriority.Background);
        }
    }

    /// <summary>Drains queued <see cref="LogEntry"/> records into <see cref="LogEntries"/> without invoking <see cref="Logger.Log"/> or <see cref="RunSafely(Action, CancellationToken, string)"/>.</summary>
    void DrainPendingLogEntries()
    {
        try
        {
            if (IsClosed)
            {
                while (PendingLogEntries.TryDequeue(out _))
                {
                }

                return;
            }

            bool appended = false;
            while (PendingLogEntries.TryDequeue(out LogEntry? entry))
            {
                LogEntries.Add(entry);
                appended = true;
            }

            int capacity = Math.Max(MinRetainedLogEntries, Logger.MaxInMemory);
            while (LogEntries.Count > capacity)
            {
                LogEntries.RemoveAt(0);
            }

            if (appended && AutoScrollToggle.IsChecked == true && LogEntries.Count > 0)
            {
                LogList.ScrollIntoView(LogEntries[^1]);
            }
        }
        catch (Exception exception)
        {
            ReportLogFailure("Updating the live log view failed", exception);
        }
        finally
        {
            Interlocked.Exchange(ref LogDrainScheduled, 0);
            if (!IsClosed && !PendingLogEntries.IsEmpty)
            {
                ScheduleLogDrain();
            }
        }
    }

    #endregion

    #region Connection and Log Actions

    /// <summary>Starts connecting when the user clicks Connect in the notification tray menu.</summary>
    async void OnTrayConnectRequested()
    {
        if (IsClosed || ClosingInProgress)
        {
            return;
        }

        await ConnectAsync();
    }

    /// <summary>Disconnects the VPN session when the user clicks Disconnect in the notification tray menu.</summary>
    async void OnTrayDisconnectRequested()
    {
        if (IsClosed || ClosingInProgress)
        {
            return;
        }

        OperationResult<bool> result = await RunSafelyAsync(_ => Vpn.DisconnectAsync(), operationName: nameof(OnTrayDisconnectRequested));
        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    /// <summary>Toggles the VPN session between connected and disconnected when the primary power button is clicked.</summary>
    /// <param name="sender">Clicked power toggle button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    async void OnPowerToggleClick(object sender, RoutedEventArgs arguments)
    {
        // WPF flips ToggleButton.IsChecked before firing Click; immediately restore the real
        // VpnStatus visual so disconnected -> connecting never flashes green before Preparing arrives.
        SyncPowerToggleVisual(Vpn.CurrentStatus);

        if (IsClosed || PowerActionInFlight || Vpn.State == VpnState.Disconnecting)
        {
            return;
        }

        PowerActionInFlight = true;
        SyncPowerToggleVisual(Vpn.CurrentStatus);
        try
        {
            Log($"UI action: PowerToggle clicked (wantsConnection={Vpn.WantsConnection}, currentState={Vpn.State})", isRun: IsLogEnabled);
            if (Vpn.WantsConnection)
            {
                OperationResult<bool> disconnectResult = await RunSafelyAsync(
                    _ => Vpn.DisconnectAsync(),
                    operationName: nameof(OnPowerToggleClick));
                if (!disconnectResult.Succeeded)
                {
                    ShowErrorDialog(Strings.ErrorActionFailed);
                }
            }
            else
            {
                await ConnectAsync();
            }
        }
        finally
        {
            PowerActionInFlight = false;
            if (!IsClosed)
            {
                Render(Vpn.CurrentStatus);
            }
        }
    }

    /// <summary>Flushes pending UI setting edits and starts the VPN connection supervisor.</summary>
    async Task ConnectAsync()
    {
        FlushPendingEdits(commitPendingCustomSelection: true);
        OperationResult<bool> result = await RunSafelyAsync(_ => Vpn.ConnectAsync(), operationName: nameof(ConnectAsync));
        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    /// <summary>Synchronously commits any in-progress text box or card edits to <see cref="Settings"/>.</summary>
    /// <param name="commitPendingCustomSelection">Whether to commit a deferred empty <see cref="BridgeMode.Custom"/> selection.</param>
    void FlushPendingEdits(bool commitPendingCustomSelection = false)
    {
        if (IsLoadingControls || IsClosed)
        {
            return;
        }

        SaveProfileName();
        if (!Settings.IsDefaultProfile)
        {
            CommitAdvancedNetworkBoxes();
            CommitCustomBridges(forceCommitSelectedCustomMode: commitPendingCustomSelection);
            BridgeFallbacksCardControl.FlushPendingEdits();
            AdvancedSettingsCardControl.FlushPendingEdits();
        }
    }

    /// <summary>Restarts the connection attempt from the primary bridge mode when Retry is clicked.</summary>
    /// <param name="sender">Clicked Retry button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    async void OnRetryClick(object sender, RoutedEventArgs arguments)
    {
        Log($"UI action: RetryButton clicked (state={Vpn.State})", isRun: IsLogEnabled);
        OperationResult<bool> result = await RunSafelyAsync(_ => Vpn.RetryAsync(), operationName: nameof(OnRetryClick));
        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    /// <summary>Requests a fresh Tor circuit via <c>SIGNAL NEWNYM</c> when New Circuit is clicked.</summary>
    /// <param name="sender">Clicked New Circuit button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    async void OnNewIdentityClick(object sender, RoutedEventArgs arguments)
    {
        if (NewIdentityInFlight)
        {
            return;
        }

        Log("UI action: NewIdentityButton clicked", isRun: IsLogEnabled);
        NewIdentityInFlight = true;
        NewIdentityButton.IsEnabled = false;

        try
        {
            OperationResult<bool> result = await RunSafelyAsync(
                _ => Vpn.NewIdentityAsync(),
                operationName: nameof(OnNewIdentityClick));
            if (!result.Succeeded)
            {
                ShowErrorDialog(Strings.ErrorActionFailed);
            }
        }
        finally
        {
            NewIdentityInFlight = false;
            if (!IsClosed)
            {
                NewIdentityButton.IsEnabled = Vpn.State == VpnState.Connected;
            }
        }
    }

    /// <summary>Copies all currently buffered log lines in the Log tab to the Windows clipboard.</summary>
    /// <param name="sender">Clicked Copy button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnLogCopyClick(object sender, RoutedEventArgs arguments)
    {
        OperationResult<bool> result = RunSafely(
            () => Clipboard.SetText(string.Join(Environment.NewLine, LogEntries.Select(static entry => entry.Display))),
            operationName: nameof(OnLogCopyClick));
        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    /// <summary>Clears the visible in-memory log list without deleting persisted log files on disk.</summary>
    /// <param name="sender">Clicked Clear button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnLogClearClick(object sender, RoutedEventArgs arguments) => LogEntries.Clear();

    /// <summary>Opens <see cref="AppPaths.LogDir"/> in Windows Explorer.</summary>
    /// <param name="sender">Clicked Open Folder button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnLogFolderClick(object sender, RoutedEventArgs arguments)
    {
        OperationResult<bool> result = RunSafely(() =>
        {
            Directory.CreateDirectory(AppPaths.LogDir);
            Process.Start(new ProcessStartInfo
            {
                FileName = AppPaths.LogDir,
                UseShellExecute = true
            });
        }, operationName: nameof(OnLogFolderClick));
        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    #endregion

    #region Settings and Profile Handlers

    /// <summary>Persists a newly selected UI language to the active profile.</summary>
    /// <param name="sender">Language dropdown control.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
    void OnLanguageChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile || LanguageCombo.SelectedItem is not SelectionOption<string> item)
        {
            return;
        }

        RunUserAction(() => Settings.Set(SettingDefinitions.Language, item.Value));
    }

    /// <summary>Persists a newly selected Tor exit country to the active profile.</summary>
    /// <param name="sender">Exit-country dropdown control.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
    void OnExitCountryChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile || ExitCountryCombo.SelectedItem is not SelectionOption<string> item)
        {
            return;
        }

        RunUserAction(() => Settings.Set(SettingDefinitions.ExitCountry, string.IsNullOrEmpty(item.Value) ? null : item.Value));
    }

    /// <summary>Updates sub-panels for the selected bridge mode and persists the change once valid.</summary>
    /// <param name="sender">Bridge-mode dropdown control.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
    void OnBridgeModeChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile || BridgeCombo.SelectedItem is not SelectionOption<BridgeMode> item)
        {
            return;
        }

        BridgeMode mode = item.Value;
        CustomBridgePanel.Visibility = mode == BridgeMode.Custom ? Visibility.Visible : Visibility.Collapsed;
        MeekFrontPanel.Visibility = mode == BridgeMode.Meek ? Visibility.Visible : Visibility.Collapsed;
        BridgeFallbacksCardControl.Visibility = mode != BridgeMode.None ? Visibility.Visible : Visibility.Collapsed;
        BridgeFallbacksCardControl.Bind(Settings.Values with { BridgeMode = mode });

        if (mode != BridgeMode.Custom)
        {
            PendingCustomModeWithoutLines = false;
            PendingCustomModeProfile = null;
        }

        if (mode != Settings.Values.BridgeMode)
        {
            if (mode == BridgeMode.Custom && Vpn.WantsConnection && !BridgeProvider.HasCustomLines(Settings.Values))
            {
                PendingCustomModeWithoutLines = true;
                PendingCustomModeProfile = Settings.ActiveProfileName;
                Log("UI action: Custom bridge editor opened while connected; awaiting custom bridge lines before switching live transport", isRun: IsLogEnabled);
                return;
            }

            PendingCustomModeWithoutLines = false;
            PendingCustomModeProfile = null;
            Log($"UI action: BridgeMode changed {Settings.Values.BridgeMode} -> {mode}", isRun: IsLogEnabled);
            RunUserAction(() => Settings.Set(SettingDefinitions.BridgeMode, mode));
        }
    }

    /// <summary>Persists a newly selected Meek CDN front domain to the active profile.</summary>
    /// <param name="sender">Meek-front dropdown control.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
    void OnMeekFrontChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile || MeekFrontCombo.SelectedItem is not SelectionOption<string> item)
        {
            return;
        }

        string? front = string.IsNullOrEmpty(item.Value) ? null : item.Value;
        if (string.Equals(front, Settings.Values.MeekFront, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        RunUserAction(() => Settings.Set(SettingDefinitions.MeekFront, front));
    }

    /// <summary>Commits edited custom bridge lines when focus leaves <c>CustomBridgeBox</c>.</summary>
    /// <param name="sender">Custom bridge text editor.</param>
    /// <param name="arguments">Lost-focus event arguments.</param>
    void OnCustomBridgesLostFocus(object sender, RoutedEventArgs arguments) => CommitCustomBridges();

    /// <summary>Parses and persists custom bridge lines, activating <see cref="BridgeMode.Custom"/> when deferred.</summary>
    /// <param name="forceCommitSelectedCustomMode">Whether to commit a selected Custom mode even when no lines were entered.</param>
    void CommitCustomBridges(bool forceCommitSelectedCustomMode = false)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile)
        {
            return;
        }

        List<string> lines = BridgeProvider.ParseCustomBridgeLines(CustomBridgeBox.Text);

        bool customComboSelected = BridgeCombo.SelectedItem is SelectionOption<BridgeMode> { Value: BridgeMode.Custom };
        bool needsModeCommit = customComboSelected &&
                               Settings.Values.BridgeMode != BridgeMode.Custom &&
                               (lines.Count > 0 || forceCommitSelectedCustomMode || !Vpn.WantsConnection);

        if (needsModeCommit)
        {
            PendingCustomModeWithoutLines = false;
            PendingCustomModeProfile = null;
        }

        if (!needsModeCommit && lines.SequenceEqual(Settings.Values.CustomBridges, StringComparer.Ordinal))
        {
            return;
        }

        RunDeferredReloadUserAction(() => Settings.SetCustomBridgesAndMode([.. lines], activateCustomMode: needsModeCommit));
    }

    /// <summary>Persists a boolean setting toggle bound via <see cref="FrameworkElement.Tag"/>.</summary>
    /// <param name="sender">Toggled checkbox switch.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnSettingToggled(object sender, RoutedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile)
        {
            return;
        }

        if (sender is CheckBox { Tag: SettingDefinition<bool> setting } control)
        {
            RunUserAction(() => Settings.Set(setting, control.IsChecked == true));
        }
    }

    /// <summary>Commits adapter name or MTU edits when focus leaves the network text boxes.</summary>
    /// <param name="sender">TextBox that lost focus.</param>
    /// <param name="arguments">Lost-focus event arguments.</param>
    void OnAdvancedLostFocus(object sender, RoutedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile)
        {
            return;
        }

        CommitAdvancedNetworkBoxes(sender);
    }

    /// <summary>Validates and persists <c>TunNameBox</c> and <c>MtuBox</c> values, normalizing displayed text afterward.</summary>
    /// <param name="specificSender">Optional specific TextBox that triggered validation, or <c>null</c> to flush both.</param>
    void CommitAdvancedNetworkBoxes(object? specificSender = null)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile)
        {
            return;
        }

        string adapterName = TunNameBox.Text.Trim();
        if ((specificSender is null || ReferenceEquals(specificSender, TunNameBox)) &&
            adapterName.Length > 0 &&
            !string.Equals(adapterName, Settings.Values.TunInterfaceName, StringComparison.Ordinal))
        {
            RunDeferredReloadUserAction(() => Settings.Set(SettingDefinitions.TunInterfaceName, adapterName));
        }

        if ((specificSender is null || ReferenceEquals(specificSender, MtuBox)) &&
            int.TryParse(MtuBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int mtu) &&
            mtu != Settings.Values.Mtu)
        {
            RunDeferredReloadUserAction(() => Settings.Set(SettingDefinitions.Mtu, mtu));
        }

        TunNameBox.Text = Settings.Values.TunInterfaceName;
        MtuBox.Text = Settings.Values.Mtu.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>Synchronizes the profile selector, profile rename editor, header badge, and read-only lock state.</summary>
    void RefreshProfileControls()
    {
        bool wasLoading = IsLoadingControls;
        IsLoadingControls = true;
        try
        {
            List<SelectionOption<string>> profiles = Settings.Profiles
                .Select(static profile => new SelectionOption<string>(
                    profile.Name,
                    profile.Name,
                    string.Equals(profile.Name, AppSettings.DefaultProfileName, StringComparison.OrdinalIgnoreCase)
                        ? Strings.TipProfileDefaultItem
                        : Strings.TipProfileCustomItem))
                .ToList();
            ProfileCombo.ItemsSource = profiles;
            ProfileCombo.DisplayMemberPath = nameof(SelectionOption<string>.Label);
            ProfileCombo.SelectedItem = profiles.FirstOrDefault(profile => profile.Value == Settings.ActiveProfileName);
            ComboTooltip.Refresh(ProfileCombo);
            ProfileNameBox.Text = Settings.ActiveProfileName;
            HeaderProfile.Text = string.Format(Strings.ProfileHeading, DisplayProfileName());
            ProfileShortcutButton.Content = Strings.ProfileShortcut;
            ProfileNameBox.IsEnabled = !Settings.IsDefaultProfile;
            SettingsEditor.IsEnabled = !Settings.IsDefaultProfile;
            AdvancedSettingsCardControl.Bind(Settings.Values, !Settings.IsDefaultProfile);
            ProfileNameBox.ToolTip = Strings.TipProfileNameBox;
        }
        finally
        {
            IsLoadingControls = wasLoading;
        }
    }

    /// <summary>Applies localized labels and tooltips to the profile bar and reset-button dynamic resource.</summary>
    void ApplyProfileStrings()
    {
        ProfileLabel.Text = Strings.SettingProfile;
        ProfileNameLabel.Text = Strings.ProfileName;
        NewProfileButton.ToolTip = Strings.TipNewProfileButton;
        AutomationProperties.SetName(NewProfileButton, Strings.ProfileNew);
        Application.Current.Resources[UiTheme.SettingResetTextResourceKey] = Strings.SettingReset;
        RefreshProfileControls();
    }

    /// <summary>Flushes uncommitted edits on the current profile and activates the newly selected profile.</summary>
    /// <param name="sender">Profile dropdown control.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
    void OnProfileChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsLoadingControls || ProfileCombo.SelectedItem is not SelectionOption<string> item || item.Value == Settings.ActiveProfileName)
        {
            return;
        }

        string targetProfile = item.Value;
        FlushPendingEdits();
        Log($"UI action: Profile switched {Settings.ActiveProfileName} -> {targetProfile}", isRun: IsLogEnabled);
        RunUserAction(() => Settings.SelectProfile(targetProfile));
    }

    /// <summary>Creates a fresh editable profile, selects it, and focuses the profile name box for immediate renaming.</summary>
    /// <param name="sender">Clicked New Profile button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnNewProfileClick(object sender, RoutedEventArgs arguments)
    {
        FlushPendingEdits();
        RunUserAction(() => Settings.CreateProfile());
        ProfileNameBox.Focus();
        ProfileNameBox.SelectAll();
    }

    /// <summary>Reloads all Settings-tab controls, localized dropdowns, and profile indicators from <see cref="Settings"/>.</summary>
    void ReloadProfileSettings()
    {
        LoadSettingsIntoControls();
        RebuildLocalizedCombos();
        RefreshProfileControls();
    }

    /// <summary>Commits any pending profile rename when focus leaves <c>ProfileNameBox</c>.</summary>
    /// <param name="sender">Profile name text box.</param>
    /// <param name="arguments">Lost-focus event arguments.</param>
    void OnProfileNameLostFocus(object sender, RoutedEventArgs arguments) => SaveProfileName();

    /// <summary>Commits any pending profile rename when Enter is pressed inside <c>ProfileNameBox</c>.</summary>
    /// <param name="sender">Profile name text box.</param>
    /// <param name="arguments">Key-down event arguments.</param>
    void OnProfileNameKeyDown(object sender, KeyEventArgs arguments)
    {
        if (arguments.Key == Key.Enter)
        {
            SaveProfileName();
            arguments.Handled = true;
        }
    }

    /// <summary>Persists a modified profile display name or restores the previous name when blank.</summary>
    void SaveProfileName()
    {
        if (IsLoadingControls || Settings.IsDefaultProfile)
        {
            return;
        }

        SettingsProfile activeProfile = Settings.CurrentProfile;
        if (ProfileNameBox.Text.Trim() == activeProfile.Name)
        {
            return;
        }

        RunUserAction(() =>
        {
            bool renamed = Settings.RenameActiveProfile(ProfileNameBox.Text);
            if (!renamed)
            {
                ProfileNameBox.Text = activeProfile.Name;
            }

            RefreshProfileControls();
            if (!renamed)
            {
                ProfileNameBox.ToolTip = Strings.ProfileNameInvalid;
            }
        });
    }

    /// <summary>Resets the single setting attached to <paramref name="sender"/>'s <see cref="FrameworkElement.Tag"/> back to its compiled default.</summary>
    /// <param name="sender">Clicked reset button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnResetSettingClick(object sender, RoutedEventArgs arguments)
    {
        if (IsLoadingControls || sender is not Button { Tag: SettingDefinition setting })
        {
            return;
        }

        if (ReferenceEquals(setting, SettingDefinitions.BridgeMode))
        {
            PendingCustomModeWithoutLines = false;
            PendingCustomModeProfile = null;
        }

        RunUserAction(() => Settings.ResetSetting(setting));
        ReloadProfileSettings();
    }

    /// <summary>Refreshes localized strings or profile controls on the UI thread after a settings commit.</summary>
    /// <param name="effect">Subsystem flags affected by the committed change.</param>
    void OnSettingsChanged(SettingsEffect effect)
    {
        void ApplyOnUi()
        {
            if (IsClosed)
            {
                return;
            }

            _ = RunSafely(() =>
            {
                if (effect.HasFlag(SettingsEffect.Language))
                {
                    LocManager.Apply(Settings.Values.Language);
                    LoadSettingsIntoControls();
                }
                else
                {
                    ReloadProfileSettings();
                }
            }, operationName: nameof(OnSettingsChanged));
        }

        if (Dispatcher.CheckAccess() && DeferSettingsReloadDepth == 0)
        {
            ApplyOnUi();
        }
        else
        {
            _ = Dispatcher.BeginInvoke(DispatcherPriority.Background, ApplyOnUi);
        }
    }

    /// <summary>Executes <paramref name="action"/> while deferring synchronous UI reloads until focus-change processing completes.</summary>
    /// <param name="action">Settings mutation to execute.</param>
    /// <param name="operationName">Caller member name for diagnostic logging.</param>
    void RunDeferredReloadUserAction(Action action, [CallerMemberName] string operationName = "")
    {
        DeferSettingsReloadDepth++;
        try
        {
            RunUserAction(action, operationName);
        }
        finally
        {
            DeferSettingsReloadDepth--;
        }
    }

    /// <summary>Executes a user settings mutation inside <c>RunSafely</c>, restoring UI state and showing an error dialog on failure.</summary>
    /// <param name="action">Settings mutation to execute.</param>
    /// <param name="operationName">Caller member name for diagnostic logging.</param>
    void RunUserAction(Action action, [CallerMemberName] string operationName = "")
    {
        OperationResult<bool> result = RunSafely(action, operationName: operationName);
        if (!result.Succeeded)
        {
            ReloadProfileSettings();
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    /// <summary>Displays a localized error message box parented to this window when visible.</summary>
    /// <param name="message">Localized error message text.</param>
    void ShowErrorDialog(string message)
    {
        if (IsVisible && IsLoaded)
        {
            MessageBox.Show(this, message, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
        }
        else
        {
            MessageBox.Show(message, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>Formats the active profile name with an uppercase leading text element for headers and shortcuts.</summary>
    /// <returns>Capitalized active profile display name.</returns>
    string DisplayProfileName()
    {
        string name = Settings.ActiveProfileName.Trim();
        if (string.IsNullOrEmpty(name))
        {
            return name;
        }

        string firstElement = StringInfo.GetNextTextElement(name);
        return firstElement.ToUpper(CultureInfo.CurrentCulture) + name[firstElement.Length..];
    }

    /// <summary>Creates a <c>.lnk</c> shortcut targeting the active profile, copies it to the clipboard file drop list, and shows a confirmation toast.</summary>
    /// <param name="sender">Clicked shortcut button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnProfileShortcutClick(object sender, RoutedEventArgs arguments)
    {
        OperationResult<bool> result = RunSafely(() =>
        {
            SaveProfileName();
            string safeName = SanitizeShortcutBaseName(DisplayProfileName());
            string shortcutPath = Path.Combine(AppPaths.ShortcutsDir, safeName + ".lnk");
            string executable = Environment.ProcessPath ?? throw new InvalidOperationException("Executable path unavailable.");
            WindowChromeHelper.CreateShortcut(
                shortcutPath,
                executable,
                $"{AppConstants.ProfileSwitch} {QuoteProfileArgument(Settings.ActiveProfileName)}");
            Clipboard.SetFileDropList(new StringCollection { shortcutPath });
            string shortcutFileName = Path.GetFileName(shortcutPath);
            ShowToast(string.Format(CultureInfo.CurrentCulture, Strings.ProfileShortcutCopied, shortcutFileName), shortcutFileName);
        }, operationName: nameof(OnProfileShortcutClick));

        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    /// <summary>Synchronizes the companion Chrome extension directory, copies its path to the clipboard, shows a toast, and opens it in Explorer.</summary>
    /// <param name="sender">Clicked Chrome extension button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnOpenChromeExtensionClick(object sender, RoutedEventArgs arguments)
    {
        OperationResult<bool> result = RunSafely(() =>
        {
            (Application.Current as App)?.SyncChromeExtensionFiles();
            string directory = AppPaths.ChromeExtensionDir;
            Directory.CreateDirectory(directory);
            Clipboard.SetText(directory);
            ShowToast(string.Format(CultureInfo.CurrentCulture, Strings.WebsiteExtensionPathCopied, directory));
            Process.Start(new ProcessStartInfo
            {
                FileName = directory,
                UseShellExecute = true
            });
        }, operationName: nameof(OnOpenChromeExtensionClick));

        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    /// <summary>Displays the floating bottom toast notification with an auto-dismiss timer.</summary>
    /// <param name="message">Localized toast message text.</param>
    /// <param name="shortcutFileName">Shortcut filename retained only for live language refreshes of profile-shortcut toasts.</param>
    void ShowToast(string message, string? shortcutFileName = null)
    {
        LastShortcutFileName = shortcutFileName;
        ShortcutToastText.Text = message;
        ShortcutToast.Visibility = Visibility.Visible;
        ShortcutToastTimer ??= new DispatcherTimer { Interval = TimeSpan.FromSeconds(ShortcutToastDurationSeconds) };
        ShortcutToastTimer.Stop();
        ShortcutToastTimer.Tick -= HideShortcutToast;
        ShortcutToastTimer.Tick += HideShortcutToast;
        ShortcutToastTimer.Start();
    }

    /// <summary>Opens the unified modal filter editor for <paramref name="kind"/>.</summary>
    /// <param name="kind">Initial filter list selected in the editor.</param>
    /// <param name="openWebsitesTab">Whether to open directly on the Websites tab.</param>
    /// <param name="prefilledDomain">Optional domain or URL pre-filled in the manual input box.</param>
    void OpenFilterListEditor(FilterListKind kind, bool openWebsitesTab = false, string? prefilledDomain = null) =>
        RunSafely(() =>
        {
            if (IsClosed || ActiveListWindow is not null)
            {
                return;
            }

            var window = new ProgramListWindow(Settings, kind, openWebsitesTab, prefilledDomain)
            {
                Owner = IsVisible ? this : null
            };
            window.Closed += (_, _) =>
            {
                if (ReferenceEquals(ActiveListWindow, window))
                {
                    ActiveListWindow = null;
                }
            };
            ActiveListWindow = window;
            window.ShowDialog();
        }, operationName: nameof(OpenFilterListEditor));

    /// <summary>Restores the main window and opens or focuses the requested unified filter editor's Websites tab for the Chrome extension.</summary>
    /// <param name="targetKind">Target filter list requested from the Chrome extension menu.</param>
    /// <param name="prefilledDomain">Optional active tab domain or URL to pre-fill and select.</param>
    internal void OpenWebsiteFilterSelectorFromExtension(FilterListKind targetKind, string? prefilledDomain) =>
        _ = Dispatcher.BeginInvoke(() =>
        {
            if (IsClosed)
            {
                return;
            }

            ShowFromTray();
            Tabs.SelectedItem = TabSettings;
            Topmost = true;
            Topmost = false;
            Activate();

            if (ActiveListWindow is not null)
            {
                ActiveListWindow.FocusFilterList(targetKind, prefilledDomain);
                return;
            }

            OpenFilterListEditor(
                targetKind,
                openWebsitesTab: true,
                prefilledDomain: prefilledDomain);
        });

    /// <summary>Sanitizes a profile name into a valid Windows shortcut base filename free of invalid characters and reserved device names.</summary>
    /// <param name="displayName">Candidate profile display name.</param>
    /// <returns>Safe non-empty base filename without extension.</returns>
    static string SanitizeShortcutBaseName(string displayName)
    {
        char[] invalidChars = Path.GetInvalidFileNameChars();
        string sanitized = string.Concat(displayName.Select(character => invalidChars.Contains(character) ? '_' : character))
            .Trim(' ', '.');
        if (sanitized.Length == 0)
        {
            sanitized = AppConstants.FallbackProfileBaseName;
        }

        string stem = sanitized.Split('.')[0];
        return ReservedWindowsDeviceNames.Contains(stem) ? "_" + sanitized : sanitized;
    }

    /// <summary>Hides the floating shortcut-copied toast notification and stops its auto-dismiss timer.</summary>
    /// <param name="sender">Timer or toast border source.</param>
    /// <param name="arguments">Event arguments.</param>
    void HideShortcutToast(object? sender, EventArgs arguments)
    {
        ShortcutToastTimer?.Stop();
        ShortcutToast.Visibility = Visibility.Collapsed;
    }

    /// <summary>Dismisses the floating shortcut-copied toast immediately when clicked.</summary>
    /// <param name="sender">Clicked toast border.</param>
    /// <param name="arguments">Mouse button event arguments.</param>
    void OnShortcutToastClick(object sender, MouseButtonEventArgs arguments) => HideShortcutToast(sender, arguments);

    /// <summary>Quotes a profile argument according to Win32 <c>CommandLineToArgvW</c> escaping rules.</summary>
    /// <param name="name">Raw profile name argument.</param>
    /// <returns>Command-line quoted string preserving embedded quotes and trailing backslashes.</returns>
    static string QuoteProfileArgument(string name) => "\"" +
        Regex.Replace(name, @"(\\*)(""|$)", static match =>
            new string('\\', (match.Groups[1].Length * 2) + (match.Groups[2].Value == "\"" ? 1 : 0)) +
            match.Groups[2].Value) + "\"";

    #endregion

    #region Lifetime and Tray

    /// <summary>Restores and activates the window from the notification tray.</summary>
    void ShowFromTray()
    {
        if (IsClosed)
        {
            return;
        }

        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    /// <summary>Initiates a real application exit bypassing minimize-to-tray when Exit is chosen in the tray menu.</summary>
    void RequestExitFromTray()
    {
        if (IsClosed)
        {
            return;
        }

        ReallyClosing = true;
        if (!ClosingInProgress)
        {
            Close();
        }
    }

    /// <summary>Flushes uncommitted edits synchronously and either hides to the tray or initiates orderly shutdown.</summary>
    /// <param name="arguments">Cancellation arguments for the close request.</param>
    protected override void OnClosing(CancelEventArgs arguments)
    {
        if (IsClosed)
        {
            return;
        }

        if (ClosingInProgress)
        {
            arguments.Cancel = true;
            return;
        }

        if (!ReallyClosing && Settings.Values.MinimizeToTray)
        {
            FlushPendingEdits();
            arguments.Cancel = true;
            Hide();
            return;
        }

        ClosingInProgress = true;
        try
        {
            if (!ReallyClosing && Vpn.WantsConnection)
            {
                MessageBoxResult answer = MessageBox.Show(
                    this,
                    Strings.ConfirmQuitWhileConnected,
                    Strings.ConfirmQuitTitle,
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);

                if (answer != MessageBoxResult.Yes && !ReallyClosing)
                {
                    arguments.Cancel = true;
                    return;
                }
            }

            ShutdownUiForExit();

            base.OnClosing(arguments);
            Application.Current.Shutdown();
        }
        finally
        {
            ClosingInProgress = false;
        }
    }

    #endregion
}
