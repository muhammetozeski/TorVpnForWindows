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

    readonly AppSettings Settings;
    readonly VpnService Vpn;
    readonly ObservableCollection<LogEntry> LogEntries = [];
    readonly TrayIcon Tray;
    readonly DispatcherTimer StageClockTimer;

    DispatcherTimer? ShortcutToastTimer;
    bool IsLoadingControls;
    bool IsMapReady;
    bool ReallyClosing;
    bool ClosingInProgress;
    bool IsClosed;
    bool PowerActionInFlight;
    bool NewIdentityInFlight;
    bool PendingCustomModeWithoutLines;
    string? PendingCustomModeProfile;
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
        TunnelListsCard.ListsChanged += lists => RunUserAction(() => Settings.Set(SettingDefinitions.TunnelLists, lists));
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

    #region Layout and Localization

    void FitToWorkAreaHeight()
    {
        Rect workArea = SystemParameters.WorkArea;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Height = workArea.Height;
        Top = workArea.Top;
        Left = Math.Max(workArea.Left, workArea.Left + ((workArea.Width - Width) / 2));
    }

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
            Strings.ListWindowInternetWhite,
            Strings.ListWindowInternetWhiteHint,
            Strings.ListWindowInternetBlack,
            Strings.ListWindowInternetBlackHint));

        TunnelListsCard.ApplyTexts(new ProgramListsCard.CardTexts(
            Strings.SettingTunnelLists,
            Strings.SettingTunnelListsHint,
            Strings.ListWindowTunnelWhite,
            Strings.ListWindowTunnelWhiteHint,
            Strings.ListWindowTunnelBlack,
            Strings.ListWindowTunnelBlackHint));

        BridgeFallbacksCardControl.ApplyStrings();
        AdvancedSettingsCardControl.ApplyStrings();

        AutoConnectLabel.Text = Strings.SettingAutoConnect;
        MinimizeToTrayLabel.Text = Strings.SettingMinimizeToTray;
        StartMinimizedLabel.Text = Strings.SettingStartMinimized;

        TunNameLabel.Text = Strings.SettingTunName;
        MtuLabel.Text = Strings.SettingMtu;
        RestartNeededText.Text = Strings.SettingRestartNeeded;

        LogCopyButton.Content = Strings.LogCopy;
        LogClearButton.Content = Strings.LogClear;
        LogFolderButton.Content = Strings.LogOpenFolder;
        AutoScrollLabel.Text = Strings.LogAutoScroll;

        RebuildLocalizedCombos();
        Render(Vpn.CurrentStatus);
        Tray.ApplyStrings();
    }

    void RebuildLocalizedCombos()
    {
        bool wasLoading = IsLoadingControls;
        IsLoadingControls = true;

        try
        {
            List<SelectionOption<string>> languages =
            [
                new(LocManager.SystemLanguage, Strings.LanguageSystem)
            ];

            foreach ((string code, string name) in LocManager.Available)
            {
                languages.Add(new SelectionOption<string>(code, name));
            }

            LanguageCombo.ItemsSource = languages;
            LanguageCombo.DisplayMemberPath = nameof(SelectionOption<string>.Label);
            LanguageCombo.SelectedItem =
                languages.FirstOrDefault(language => string.Equals(language.Value, Settings.Values.Language, StringComparison.OrdinalIgnoreCase))
                ?? languages[0];

            List<SelectionOption<string>> countries = ExitCountries.Build(Strings.ExitCountryAny)
                .Select(static country => new SelectionOption<string>(country.Code ?? string.Empty, country.DisplayName))
                .ToList();

            ExitCountryCombo.ItemsSource = countries;
            ExitCountryCombo.DisplayMemberPath = nameof(SelectionOption<string>.Label);
            ExitCountryCombo.SelectedItem =
                countries.FirstOrDefault(country => string.Equals(country.Value, Settings.Values.ExitCountry ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                ?? countries[0];

            List<SelectionOption<BridgeMode>> bridgeModes =
            [
                new(BridgeMode.None, Strings.BridgeNone),
                new(BridgeMode.Obfs4, Strings.BridgeObfs4),
                new(BridgeMode.Snowflake, Strings.BridgeSnowflake),
                new(BridgeMode.Meek, Strings.BridgeMeek),
                new(BridgeMode.Custom, Strings.BridgeCustom)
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

            List<SelectionOption<string>> fronts =
            [
                new(string.Empty, Strings.MeekFrontDefault),
                new(MeekFronts.Mixed, Strings.MeekFrontMixed)
            ];
            fronts.AddRange(MeekFronts.All.Select(static front => new SelectionOption<string>(front.Domain, $"{front.Domain} ({front.Description})")));

            MeekFrontCombo.ItemsSource = fronts;
            MeekFrontCombo.DisplayMemberPath = nameof(SelectionOption<string>.Label);
            MeekFrontCombo.SelectedItem =
                fronts.FirstOrDefault(front => string.Equals(front.Value, Settings.Values.MeekFront ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                ?? fronts[0];
        }
        finally
        {
            IsLoadingControls = wasLoading;
        }
    }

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
            AdvancedSettingsCardControl.Bind(Settings.Values, !Settings.IsDefaultProfile);
        }
        finally
        {
            IsLoadingControls = false;
        }
    }

    #endregion

    #region Status, Map, and Traffic Rendering

    void OnStatusChanged(VpnStatus status) => Dispatcher.BeginInvoke(() =>
    {
        if (!IsClosed)
        {
            Render(status);
        }
    });

    void OnTrafficChanged(TrafficSnapshot traffic) => Dispatcher.BeginInvoke(() =>
    {
        if (!IsClosed)
        {
            RenderTraffic(traffic);
        }
    });

    void RenderTraffic(TrafficSnapshot traffic)
    {
        DownloadSpeed.Text = FormatRate(traffic.ReadPerSecond);
        UploadSpeed.Text = FormatRate(traffic.WritePerSecond);

        DownloadTotal.Text = string.Format(CultureInfo.CurrentCulture, Strings.StatusTotalFormat, FormatBytes(traffic.TotalRead));
        UploadTotal.Text = string.Format(CultureInfo.CurrentCulture, Strings.StatusTotalFormat, FormatBytes(traffic.TotalWritten));
    }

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

    void SyncPowerToggleVisual(VpnStatus status)
    {
        bool connected = status.State == VpnState.Connected;
        bool working = status.State is VpnState.WaitingForNetwork or VpnState.Preparing
            or VpnState.Bootstrapping or VpnState.EstablishingTunnel or VpnState.Interrupted;

        PowerToggle.IsChecked = connected || working;
        PowerToggle.Tag = connected ? null : working ? UiTheme.PowerButtonWorkingTag : null;
        PowerToggle.IsEnabled = !PowerActionInFlight && status.State != VpnState.Disconnecting;
    }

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

        if (status.State == VpnState.Connected)
        {
            if (stage.Mode == BridgeMode.None)
            {
                pillText = Strings.BridgeDirectLabel;
                successBorder = true;
            }
            else if (stage.IsTerminalStay)
            {
                pillText = string.Format(CultureInfo.CurrentCulture, Strings.PillConnectedStayFormat, modeLabel);
                warningBorder = true;
            }
            else if (stage.IsFallback)
            {
                pillText = string.Format(CultureInfo.CurrentCulture, Strings.PillConnectedFallbackFormat, modeLabel);
                warningBorder = true;
            }
            else
            {
                pillText = string.Format(CultureInfo.CurrentCulture, Strings.PillConnectedPrimaryFormat, modeLabel);
                successBorder = true;
            }
        }
        else if (status.State == VpnState.Interrupted)
        {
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
        }
        else if (status.State == VpnState.WaitingForNetwork)
        {
            pillText = stage.Mode == BridgeMode.None
                ? Strings.BridgeDirectLabel
                : string.Format(CultureInfo.CurrentCulture, Strings.PillConnectedPrimaryFormat, modeLabel);
            warningBorder = true;
        }
        else
        {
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

    static string FormatBytes(long bytes) => FormatBytes((double)bytes);

    static string FormatBytes(double bytes)
    {
        double value = bytes;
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

    static string FormatRate(double bytesPerSecond) => FormatBytes(bytesPerSecond) + "/s";

    void OnLogEntry(LogEntry entry) => Dispatcher.BeginInvoke(() =>
    {
        if (IsClosed)
        {
            return;
        }

        LogEntries.Add(entry);

        while (LogEntries.Count > Math.Max(MinRetainedLogEntries, Logger.MaxInMemory))
        {
            LogEntries.RemoveAt(0);
        }

        if (AutoScrollToggle.IsChecked == true && LogEntries.Count > 0)
        {
            LogList.ScrollIntoView(LogEntries[^1]);
        }
    });

    #endregion

    #region Connection and Log Actions

    async void OnTrayConnectRequested()
    {
        if (IsClosed || ClosingInProgress)
        {
            return;
        }

        await ConnectAsync();
    }

    async void OnTrayDisconnectRequested()
    {
        if (IsClosed || ClosingInProgress)
        {
            return;
        }

        await RunSafelyAsync(_ => Vpn.DisconnectAsync(), operationName: nameof(OnTrayDisconnectRequested));
    }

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
                await RunSafelyAsync(_ => Vpn.DisconnectAsync(), operationName: nameof(OnPowerToggleClick));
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

    async Task ConnectAsync()
    {
        FlushPendingEdits(commitPendingCustomSelection: true);
        OperationResult<bool> result = await RunSafelyAsync(_ => Vpn.ConnectAsync(), operationName: nameof(ConnectAsync));
        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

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

    async void OnRetryClick(object sender, RoutedEventArgs arguments)
    {
        Log($"UI action: RetryButton clicked (state={Vpn.State})", isRun: IsLogEnabled);
        OperationResult<bool> result = await RunSafelyAsync(_ => Vpn.RetryAsync(), operationName: nameof(OnRetryClick));
        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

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
            await RunSafelyAsync(_ => Vpn.NewIdentityAsync(), operationName: nameof(OnNewIdentityClick));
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

    void OnLogCopyClick(object sender, RoutedEventArgs arguments)
    {
        try
        {
            Clipboard.SetText(string.Join(Environment.NewLine, LogEntries.Select(static entry => entry.Display)));
        }
        catch (Exception exception)
        {
            Log("Copying the log failed", exception, isRun: IsLogEnabled);
        }
    }

    void OnLogClearClick(object sender, RoutedEventArgs arguments) => LogEntries.Clear();

    void OnLogFolderClick(object sender, RoutedEventArgs arguments)
    {
        try
        {
            Directory.CreateDirectory(AppPaths.LogDir);
            Process.Start(new ProcessStartInfo
            {
                FileName = AppPaths.LogDir,
                UseShellExecute = true
            });
        }
        catch (Exception exception)
        {
            Log("Opening the log folder failed", exception, isRun: IsLogEnabled);
        }
    }

    #endregion

    #region Settings and Profile Handlers

    void OnLanguageChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile || LanguageCombo.SelectedItem is not SelectionOption<string> item)
        {
            return;
        }

        RunUserAction(() => Settings.Set(SettingDefinitions.Language, item.Value));
    }

    void OnExitCountryChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile || ExitCountryCombo.SelectedItem is not SelectionOption<string> item)
        {
            return;
        }

        RunUserAction(() => Settings.Set(SettingDefinitions.ExitCountry, string.IsNullOrEmpty(item.Value) ? null : item.Value));
    }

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

    void OnCustomBridgesLostFocus(object sender, RoutedEventArgs arguments) => CommitCustomBridges();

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

    void OnAdvancedLostFocus(object sender, RoutedEventArgs arguments)
    {
        if (IsLoadingControls || Settings.IsDefaultProfile)
        {
            return;
        }

        CommitAdvancedNetworkBoxes(sender);
    }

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

    void RefreshProfileControls()
    {
        bool wasLoading = IsLoadingControls;
        IsLoadingControls = true;
        try
        {
            List<SelectionOption<string>> profiles = Settings.Profiles
                .Select(static profile => new SelectionOption<string>(profile.Name, profile.Name))
                .ToList();
            ProfileCombo.ItemsSource = profiles;
            ProfileCombo.DisplayMemberPath = nameof(SelectionOption<string>.Label);
            ProfileCombo.SelectedItem = profiles.FirstOrDefault(profile => profile.Value == Settings.ActiveProfileName);
            ProfileNameBox.Text = Settings.ActiveProfileName;
            HeaderProfile.Text = string.Format(Strings.ProfileHeading, DisplayProfileName());
            ProfileShortcutButton.Content = Strings.ProfileShortcut;
            ProfileNameBox.IsEnabled = !Settings.IsDefaultProfile;
            SettingsEditor.IsEnabled = !Settings.IsDefaultProfile;
            AdvancedSettingsCardControl.Bind(Settings.Values, !Settings.IsDefaultProfile);
            ProfileNameBox.ToolTip = Strings.ProfileName;
        }
        finally
        {
            IsLoadingControls = wasLoading;
        }
    }

    void ApplyProfileStrings()
    {
        ProfileLabel.Text = Strings.SettingProfile;
        ProfileNameLabel.Text = Strings.ProfileName;
        NewProfileButton.ToolTip = Strings.ProfileNew;
        AutomationProperties.SetName(NewProfileButton, Strings.ProfileNew);
        Application.Current.Resources[UiTheme.SettingResetTextResourceKey] = Strings.SettingReset;
        RefreshProfileControls();
    }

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

    void OnNewProfileClick(object sender, RoutedEventArgs arguments)
    {
        FlushPendingEdits();
        RunUserAction(() => Settings.CreateProfile());
        ProfileNameBox.Focus();
        ProfileNameBox.SelectAll();
    }

    void ReloadProfileSettings()
    {
        LoadSettingsIntoControls();
        RebuildLocalizedCombos();
        RefreshProfileControls();
    }

    void OnProfileNameLostFocus(object sender, RoutedEventArgs arguments) => SaveProfileName();

    void OnProfileNameKeyDown(object sender, KeyEventArgs arguments)
    {
        if (arguments.Key == Key.Enter)
        {
            SaveProfileName();
            arguments.Handled = true;
        }
    }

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

    void OnResetSettingClick(object sender, RoutedEventArgs arguments)
    {
        if (IsLoadingControls || sender is not Button { Tag: SettingDefinition setting })
        {
            return;
        }

        RunUserAction(() => Settings.ResetSetting(setting));
    }

    void OnSettingsChanged(SettingsEffect effect)
    {
        void ApplyOnUi()
        {
            if (IsClosed)
            {
                return;
            }

            if (effect.HasFlag(SettingsEffect.Language))
            {
                LocManager.Apply(Settings.Values.Language);
                LoadSettingsIntoControls();
            }
            else
            {
                ReloadProfileSettings();
            }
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

    void RunUserAction(Action action, [CallerMemberName] string operationName = "")
    {
        OperationResult<bool> result = RunSafely(action, operationName: operationName);
        if (!result.Succeeded)
        {
            ReloadProfileSettings();
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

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

    string DisplayProfileName()
    {
        string name = ProfileNameBox.Text;
        if (string.IsNullOrEmpty(name))
        {
            return name;
        }

        string firstElement = StringInfo.GetNextTextElement(name);
        return firstElement.ToUpper(CultureInfo.CurrentCulture) + name[firstElement.Length..];
    }

    void OnProfileShortcutClick(object sender, RoutedEventArgs arguments)
    {
        OperationResult<bool> result = RunSafely(() =>
        {
            SaveProfileName();
            string name = DisplayProfileName();
            char[] invalidChars = Path.GetInvalidFileNameChars();
            string safeName = string.Concat(name.Select(character => invalidChars.Contains(character) ? '_' : character));
            string shortcutPath = Path.Combine(AppPaths.ShortcutsDir, safeName + ".lnk");
            string executable = Environment.ProcessPath ?? throw new InvalidOperationException("Executable path unavailable.");
            WindowChromeHelper.CreateShortcut(
                shortcutPath,
                executable,
                $"{AppConstants.ProfileSwitch} {QuoteProfileArgument(ProfileNameBox.Text)}");
            Clipboard.SetFileDropList(new StringCollection { shortcutPath });
            ShortcutToastText.Text = string.Format(Strings.ProfileShortcutCopied, Path.GetFileName(shortcutPath));
            ShortcutToast.Visibility = Visibility.Visible;
            ShortcutToastTimer ??= new DispatcherTimer { Interval = TimeSpan.FromSeconds(ShortcutToastDurationSeconds) };
            ShortcutToastTimer.Stop();
            ShortcutToastTimer.Tick -= HideShortcutToast;
            ShortcutToastTimer.Tick += HideShortcutToast;
            ShortcutToastTimer.Start();
        }, operationName: nameof(OnProfileShortcutClick));

        if (!result.Succeeded)
        {
            ShowErrorDialog(Strings.ErrorActionFailed);
        }
    }

    void HideShortcutToast(object? sender, EventArgs arguments)
    {
        ShortcutToastTimer?.Stop();
        ShortcutToast.Visibility = Visibility.Collapsed;
    }

    void OnShortcutToastClick(object sender, MouseButtonEventArgs arguments) => HideShortcutToast(sender, arguments);

    static string QuoteProfileArgument(string name) => "\"" +
        Regex.Replace(name, @"(\\*)(""|$)", static match =>
            new string('\\', (match.Groups[1].Length * 2) + (match.Groups[2].Value == "\"" ? 1 : 0)) +
            match.Groups[2].Value) + "\"";

    #endregion

    #region Lifetime and Tray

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

            // Detach UI listeners first, then flush pending edits synchronously before shutdown.
            Settings.Changed -= OnSettingsChanged;
            FlushPendingEdits();

            IsClosed = true;
            StageClockTimer.Stop();
            ShortcutToastTimer?.Stop();
            Logger.Entry -= OnLogEntry;
            LocManager.LanguageChanged -= ApplyStrings;
            Vpn.StatusChanged -= OnStatusChanged;
            Vpn.TrafficChanged -= OnTrafficChanged;
            Tray.Dispose();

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
