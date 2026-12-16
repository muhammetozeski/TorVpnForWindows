using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;
using TorVpnForWindows.Ui;
using System.Windows.Input;
using System.Collections.Specialized;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows.Threading;

namespace TorVpnForWindows;

public partial class MainWindow : Window
{
    const bool IsLogEnabled = true;
    private readonly AppSettings _settings;
    private readonly VpnService _vpn;
    private readonly ObservableCollection<LogEntry> _logEntries = [];
    private readonly TrayIcon _tray;

    /// <summary>Suppresses change handlers while controls are being filled in from settings.</summary>
    private bool _loading;

    private bool _reallyClosing;
    private bool _closingInProgress;
    private bool _closed;
    private bool _powerActionInFlight;
    private bool _newIdentityInFlight;
    private bool _pendingCustomModeWithoutLines;
    private string? _pendingCustomModeProfile;
    private int _deferSettingsReloadDepth;
    private readonly DispatcherTimer _stageClockTimer;
    private string? _lastLoggedUiState;

    public MainWindow(AppSettings settings, VpnService vpn)
    {
        _settings = settings;
        _vpn = vpn;
        _settings.Changed += OnSettingsChanged;

        InitializeComponent();

        LogList.ItemsSource = _logEntries;

        InternetListsCard.ListsChanged += lists => _ = RunUserActionAsync(() => _settings.Set(SettingDefinitions.InternetLists, lists));
        TunnelListsCard.ListsChanged += lists => _ = RunUserActionAsync(() => _settings.Set(SettingDefinitions.TunnelLists, lists));
        BridgeFallbacksCardControl.FallbacksChanged += fallbacks => _ = RunDeferredReloadUserActionAsync(() => _settings.Set(SettingDefinitions.BridgeFallbacks, fallbacks));
        AdvancedSettingsCardControl.ValueSubmitted += (entry, value) => _ = RunDeferredReloadUserActionAsync(() => _settings.SetAdvanced(entry, value));
        AdvancedSettingsCardControl.ValueReset += entry => _ = RunUserActionAsync(() => _settings.ResetAdvanced(entry));
        AdvancedSettingsCardControl.ResetAllRequested += () => _ = RunUserActionAsync(() => _settings.ResetAllAdvanced());

        foreach (var entry in Logger.Snapshot())
        {
            _logEntries.Add(entry);
        }

        Logger.Entry += OnLogEntry;
        LocManager.LanguageChanged += ApplyStrings;
        _vpn.StatusChanged += OnStatusChanged;
        _vpn.TrafficChanged += OnTrafficChanged;

        _tray = new TrayIcon();
        _tray.ShowRequested += ShowFromTray;
        _tray.ConnectRequested += () => { if (!_closed && !_closingInProgress) _ = ConnectAsync(); };
        _tray.DisconnectRequested += () => { if (!_closed && !_closingInProgress) _ = _vpn.DisconnectAsync(); };
        _tray.ExitRequested += RequestExitFromTray;

        _stageClockTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _stageClockTimer.Tick += (_, _) => UpdateStagePill(_vpn.CurrentStatus);

        FitToWorkAreaHeight();
        LoadWorldMap();
        LoadSettingsIntoControls();
        ApplyStrings();
        Render(_vpn.CurrentStatus);
        RenderTraffic(_vpn.Traffic);

        SourceInitialized += (_, _) => WindowChromeHelper.UseDarkTitleBar(this);
    }

    /// <summary>
    /// Opens the window spanning the full usable vertical work-area height without locking resize,
    /// so the user sees the status cards or settings without scrolling while remaining free to resize.
    /// </summary>
    private void FitToWorkAreaHeight()
    {
        var workArea = SystemParameters.WorkArea;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Height = workArea.Height;
        Top = workArea.Top;
        Left = Math.Max(workArea.Left, workArea.Left + ((workArea.Width - Width) / 2));
    }

    // ---------------------------------------------------------------- strings

    private void ApplyStrings()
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
        RenderTraffic(_vpn.Traffic);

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
        Render(_vpn.CurrentStatus);
        _tray.ApplyStrings();
    }

    private void RebuildLocalizedCombos()
    {
        var wasLoading = _loading;
        _loading = true;

        try
        {
            // Language picker: "follow Windows" plus every lang.<code>.xml that exists.
            var languages = new List<ComboItem<string>>
            {
                new(LocManager.SystemLanguage, Strings.LanguageSystem)
            };

            foreach (var (code, name) in LocManager.Available)
            {
                languages.Add(new ComboItem<string>(code, name));
            }

            LanguageCombo.ItemsSource = languages;
            LanguageCombo.DisplayMemberPath = nameof(ComboItem<string>.Label);
            LanguageCombo.SelectedItem =
                languages.FirstOrDefault(l => string.Equals(l.Value, _settings.Values.Language, StringComparison.OrdinalIgnoreCase))
                ?? languages[0];

            var countries = ExitCountries.Build(Strings.ExitCountryAny)
                .Select(c => new ComboItem<string>(c.Code ?? string.Empty, c.DisplayName))
                .ToList();

            ExitCountryCombo.ItemsSource = countries;
            ExitCountryCombo.DisplayMemberPath = nameof(ComboItem<string>.Label);
            ExitCountryCombo.SelectedItem =
                countries.FirstOrDefault(c => string.Equals(c.Value, _settings.Values.ExitCountry ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                ?? countries[0];

            var bridgeModes = new List<ComboItem<BridgeMode>>
            {
                new(BridgeMode.None, Strings.BridgeNone),
                new(BridgeMode.Obfs4, Strings.BridgeObfs4),
                new(BridgeMode.Snowflake, Strings.BridgeSnowflake),
                new(BridgeMode.Meek, Strings.BridgeMeek),
                new(BridgeMode.Custom, Strings.BridgeCustom)
            };

            if (_pendingCustomModeWithoutLines &&
                (!string.Equals(_pendingCustomModeProfile, _settings.ActiveProfileName, StringComparison.OrdinalIgnoreCase) ||
                 _settings.Values.BridgeMode == BridgeMode.Custom))
            {
                _pendingCustomModeWithoutLines = false;
                _pendingCustomModeProfile = null;
            }

            var displayBridgeMode = _pendingCustomModeWithoutLines ? BridgeMode.Custom : _settings.Values.BridgeMode;
            BridgeCombo.ItemsSource = bridgeModes;
            BridgeCombo.DisplayMemberPath = nameof(ComboItem<BridgeMode>.Label);
            BridgeCombo.SelectedItem =
                bridgeModes.FirstOrDefault(b => b.Value == displayBridgeMode)
                ?? bridgeModes[0];

            // The published line first, then everything at once, then the individual names. Each
            // one says what the site is, because a bare domain gives no idea what it would look
            // like to somebody reading the network logs.
            var fronts = new List<ComboItem<string>> { new(string.Empty, Strings.MeekFrontDefault) };
            fronts.Add(new ComboItem<string>(MeekFronts.Mixed, Strings.MeekFrontMixed));
            fronts.AddRange(MeekFronts.All.Select(f => new ComboItem<string>(f.Domain, $"{f.Domain} ({f.Description})")));

            MeekFrontCombo.ItemsSource = fronts;
            MeekFrontCombo.DisplayMemberPath = nameof(ComboItem<string>.Label);
            MeekFrontCombo.SelectedItem =
                fronts.FirstOrDefault(f => string.Equals(f.Value, _settings.Values.MeekFront ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                ?? fronts[0];
        }
        finally
        {
            _loading = wasLoading;
        }
    }

    private void LoadSettingsIntoControls()
    {
        _loading = true;

        try
        {
            KillSwitchToggle.IsChecked = _settings.Values.KillSwitch;
            StrictRouteToggle.IsChecked = _settings.Values.StrictRoute;
            AllowLanToggle.IsChecked = _settings.Values.AllowLan;
            AutoConnectToggle.IsChecked = _settings.Values.AutoConnect;
            MinimizeToTrayToggle.IsChecked = _settings.Values.MinimizeToTray;
            StartMinimizedToggle.IsChecked = _settings.Values.StartMinimized;

            TunNameBox.Text = _settings.Values.TunInterfaceName;
            MtuBox.Text = _settings.Values.Mtu.ToString(CultureInfo.InvariantCulture);
            CustomBridgeBox.Text = string.Join(Environment.NewLine, _settings.Values.CustomBridges);

            if (_pendingCustomModeWithoutLines &&
                (!string.Equals(_pendingCustomModeProfile, _settings.ActiveProfileName, StringComparison.OrdinalIgnoreCase) ||
                 _settings.Values.BridgeMode == BridgeMode.Custom))
            {
                _pendingCustomModeWithoutLines = false;
                _pendingCustomModeProfile = null;
            }

            var effectiveUiBridgeMode = _pendingCustomModeWithoutLines ? BridgeMode.Custom : _settings.Values.BridgeMode;

            CustomBridgePanel.Visibility =
                effectiveUiBridgeMode == BridgeMode.Custom ? Visibility.Visible : Visibility.Collapsed;

            MeekFrontPanel.Visibility =
                effectiveUiBridgeMode == BridgeMode.Meek ? Visibility.Visible : Visibility.Collapsed;

            BridgeFallbacksCardControl.Visibility =
                effectiveUiBridgeMode != BridgeMode.None ? Visibility.Visible : Visibility.Collapsed;
            BridgeFallbacksCardControl.Bind(_settings.Values with { BridgeMode = effectiveUiBridgeMode });

            InternetListsCard.Bind(_settings.Values.InternetLists);
            TunnelListsCard.Bind(_settings.Values.TunnelLists);
            AdvancedSettingsCardControl.Bind(_settings.Values, !_settings.IsDefaultProfile);
        }
        finally
        {
            _loading = false;
        }
    }

    // ---------------------------------------------------------------- rendering

    private void OnStatusChanged(VpnStatus status) => Dispatcher.BeginInvoke(() =>
    {
        if (!_closed) Render(status);
    });

    private void OnTrafficChanged(TrafficSnapshot traffic) => Dispatcher.BeginInvoke(() =>
    {
        if (!_closed) RenderTraffic(traffic);
    });

    private void RenderTraffic(TrafficSnapshot traffic)
    {
        DownloadSpeed.Text = FormatRate(traffic.ReadPerSecond);
        UploadSpeed.Text = FormatRate(traffic.WritePerSecond);

        DownloadTotal.Text = string.Format(CultureInfo.CurrentCulture, Strings.StatusTotalFormat, FormatBytes(traffic.TotalRead));
        UploadTotal.Text = string.Format(CultureInfo.CurrentCulture, Strings.StatusTotalFormat, FormatBytes(traffic.TotalWritten));
    }

    /// <summary>Loads the land outlines once and keeps them; the geometry never changes.</summary>
    private void LoadWorldMap()
    {
        try
        {
            using var stream = System.Reflection.Assembly.GetExecutingAssembly()
                .GetManifestResourceStream("TorVpnForWindows.world-map.path");

            if (stream is null)
            {
                Log("The world map outlines are missing from the assembly; the map is hidden.", isRun: IsLogEnabled);
                return;
            }

            using var reader = new StreamReader(stream);
            var data = reader.ReadToEnd();

            var geometry = System.Windows.Media.Geometry.Parse(data);
            geometry.Freeze();
            MapLand.Data = geometry;
            _mapReady = true;
        }
        catch (Exception ex)
        {
            Log("Could not load the world map", ex, isRun: IsLogEnabled);
        }
    }

    private void RenderMap(ExitInfo? exit, bool visible)
    {
        // Never open an empty world map before an exit result actually exists.
        var showMap = visible && exit is not null && _mapReady;
        MapCard.Visibility = showMap ? Visibility.Visible : Visibility.Collapsed;

        if (!showMap)
        {
            return;
        }

        var position = CountryLocations.Project(exit?.CountryCode, MapCanvas.Width, 360);

        if (position is null)
        {
            MapMarker.Visibility = Visibility.Collapsed;
            MapHalo.Visibility = Visibility.Collapsed;
            MapUnknownText.Text = Strings.StatusMapUnknown;
            MapUnknownText.Visibility = exit is null ? Visibility.Collapsed : Visibility.Visible;
            return;
        }

        MapUnknownText.Visibility = Visibility.Collapsed;

        // The canvas shows the map shifted up by the same amount as the outlines, so the empty
        // Antarctic band is cropped. The marker has to move with it.
        const double mapOffsetY = 12;

        Canvas.SetLeft(MapMarker, position.Value.X - (MapMarker.Width / 2));
        Canvas.SetTop(MapMarker, position.Value.Y - mapOffsetY - (MapMarker.Height / 2));
        Canvas.SetLeft(MapHalo, position.Value.X - (MapHalo.Width / 2));
        Canvas.SetTop(MapHalo, position.Value.Y - mapOffsetY - (MapHalo.Height / 2));

        MapMarker.Visibility = Visibility.Visible;
        MapHalo.Visibility = Visibility.Visible;
    }

    private bool _mapReady;

    private void SyncPowerToggleVisual(VpnStatus status)
    {
        var connected = status.State == VpnState.Connected;
        var working = status.State is VpnState.WaitingForNetwork or VpnState.Preparing
            or VpnState.Bootstrapping or VpnState.EstablishingTunnel or VpnState.Interrupted;

        PowerToggle.IsChecked = connected || working;
        PowerToggle.Tag = connected ? null : working ? "Working" : null;
        PowerToggle.IsEnabled = !_powerActionInFlight && status.State != VpnState.Disconnecting;
    }

    private void Render(VpnStatus status)
    {
        if (_closed)
        {
            return;
        }

        var connected = status.State == VpnState.Connected;
        var working = status.State is VpnState.WaitingForNetwork or VpnState.Preparing
            or VpnState.Bootstrapping or VpnState.EstablishingTunnel or VpnState.Interrupted;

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

        // While connected the message carries the result of the tunnel verification, which is
        // where an outside product blocking the traffic gets reported.
        StateHint.Text = status.State switch
        {
            VpnState.Connected => status.Message ?? Strings.HintConnected,
            VpnState.Interrupted => _vpn.TrafficBlocked ? Strings.HintReconnectingBlocked : Strings.HintReconnecting,
            VpnState.WaitingForNetwork => _vpn.TrafficBlocked ? Strings.HintWaitingForNetworkBlocked : Strings.HintWaitingForNetwork,
            VpnState.Failed => status.Message ?? Strings.HintDisconnected,

            // Saying "your traffic is going out normally" while the block is on would be the
            // opposite of what is happening.
            _ => _vpn.TrafficBlocked ? Strings.HintBlockedUntilConnected : Strings.HintDisconnected
        };

        var connectedButBlocked = status.State == VpnState.Connected && status.Message is not null;

        StateHint.Foreground = connectedButBlocked
            ? (System.Windows.Media.Brush)FindResource("WarningBrush")
            : (System.Windows.Media.Brush)FindResource("MutedBrush");

        StateText.Foreground = status.State switch
        {
            VpnState.Connected when connectedButBlocked => (System.Windows.Media.Brush)FindResource("WarningBrush"),
            VpnState.Connected => (System.Windows.Media.Brush)FindResource("SuccessBrush"),
            VpnState.Failed => (System.Windows.Media.Brush)FindResource("DangerBrush"),
            VpnState.Interrupted or VpnState.WaitingForNetwork => (System.Windows.Media.Brush)FindResource("WarningBrush"),
            _ => (System.Windows.Media.Brush)FindResource("TextBrush")
        };

        var showProgress = status.State is VpnState.Preparing or VpnState.Bootstrapping
            or VpnState.EstablishingTunnel or VpnState.Interrupted;
        ProgressPanel.Visibility = showProgress ? Visibility.Visible : Visibility.Collapsed;
        BootstrapBar.Value = status.BootstrapProgress;
        BootstrapText.Text = showProgress
            ? $"{status.BootstrapProgress}%  {status.BootstrapSummary}".TrimEnd()
            : string.Empty;

        var showSession = connected;
        ExitCard.Visibility = showSession ? Visibility.Visible : Visibility.Collapsed;
        TrafficPanel.Visibility = showSession ? Visibility.Visible : Visibility.Collapsed;
        UdpNotice.Visibility = showSession ? Visibility.Visible : Visibility.Collapsed;
        RenderMap(status.Exit, showSession);
        UpdateStagePill(status);

        // The address the local network sees the connection going to: the bridge from the settings,
        // or Tor's guard relay without bridges.
        EntryAddressValue.Text = status.Entry is { } entry
            ? entry.CountryCode is null ? entry.Address : $"{entry.Address} ({entry.CountryCode})"
            : showSession ? Strings.StatusChecking : "—";

        if (status.Exit is { } exit)
        {
            ExitAddressValue.Text = exit.IpAddress;
            ExitCountryValue.Text = exit.CountryCode is null
                ? Strings.StatusUnknown
                : $"{ExitCountries.DisplayNameOf(exit.CountryCode)} ({exit.CountryCode.ToUpperInvariant()})";

            // Only the Tor Project's endpoint can answer this. When a fallback address service was
            // used instead, the line is left out rather than shown as an unresolved warning.
            if (!exit.TorStatusReported)
            {
                ExitConfirmText.Text = string.Empty;
            }
            else
            {
                ExitConfirmText.Text = exit.ConfirmedTor ? Strings.StatusConfirmed : Strings.StatusNotConfirmed;
                ExitConfirmText.Foreground = exit.ConfirmedTor
                    ? (System.Windows.Media.Brush)FindResource("MutedBrush")
                    : (System.Windows.Media.Brush)FindResource("WarningBrush");
            }
        }
        else if (showSession)
        {
            ExitAddressValue.Text = Strings.StatusChecking;
            ExitCountryValue.Text = "—";
            ExitConfirmText.Text = string.Empty;
        }

        NewIdentityButton.IsEnabled = connected && !_newIdentityInFlight;
        NewIdentityButton.Content = Strings.ButtonNewIdentity;

        // The title bar and task bar follow the same three icons as the notification area, so the
        // state is readable without opening or hovering anything.
        var windowIcon = StateIcons.ForWindow(status.State);
        if (windowIcon is not null)
        {
            Icon = windowIcon;
        }

        _tray.Update(connected, status.State);
        LogUiRenderTransition(status, PowerToggle.IsChecked == true, PowerToggle.Tag as string, showProgress, showSession, MapCard.Visibility == Visibility.Visible);
    }

    private void UpdateStagePill(VpnStatus status)
    {
        var stage = status.Stage;
        if (status.State is VpnState.Disconnected or VpnState.Disconnecting or VpnState.Failed || stage is null)
        {
            StatusPillBorder.Visibility = Visibility.Collapsed;
            _stageClockTimer.Stop();
            return;
        }

        var modeLabel = BridgeFallbacksCard.LabelFor(stage.Mode);
        string pillText;
        var accentBorder = false;
        var warningBorder = false;
        var successBorder = false;
        var needsClock = false;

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
            var baseText = string.Format(CultureInfo.CurrentCulture, Strings.PillNextStepFormat, modeLabel);
            if (stage.NextRetryUtc is { } retryUtc)
            {
                var seconds = Math.Max(0, (int)Math.Ceiling((retryUtc - DateTimeOffset.UtcNow).TotalSeconds));
                pillText = seconds > 0
                    ? $"{baseText} · {string.Format(CultureInfo.CurrentCulture, Strings.PillSecondsLeftFormat, seconds)}"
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
                var prefix = string.Format(
                    CultureInfo.CurrentCulture,
                    stage.IsFallback ? Strings.PillFallbackStepFormat : Strings.PillPrimaryStepFormat,
                    stage.StepNumber,
                    stage.TotalSteps,
                    modeLabel);

                if (stage.StepDeadlineUtc is { } deadlineUtc)
                {
                    var seconds = Math.Max(0, (int)Math.Ceiling((deadlineUtc - DateTimeOffset.UtcNow).TotalSeconds));
                    pillText = $"{prefix} · {string.Format(CultureInfo.CurrentCulture, Strings.PillSecondsLeftFormat, seconds)}";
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
            ? (System.Windows.Media.Brush)FindResource("SuccessBrush")
            : warningBorder
                ? (System.Windows.Media.Brush)FindResource("WarningBrush")
                : accentBorder
                    ? (System.Windows.Media.Brush)FindResource("AccentBrush")
                    : (System.Windows.Media.Brush)FindResource("BorderBrush");
        StatusPillText.Foreground = warningBorder
            ? (System.Windows.Media.Brush)FindResource("WarningBrush")
            : (System.Windows.Media.Brush)FindResource("TextBrush");
        StatusPillBorder.Visibility = Visibility.Visible;

        if (needsClock)
        {
            if (!_stageClockTimer.IsEnabled) _stageClockTimer.Start();
        }
        else
        {
            _stageClockTimer.Stop();
        }
    }

    private void LogUiRenderTransition(
        VpnStatus status,
        bool powerChecked,
        string? powerTag,
        bool progressVisible,
        bool sessionVisible,
        bool mapVisible)
    {
        var powerVisual = !powerChecked ? "OffGrey" : powerTag == "Working" ? "WorkingAmber" : "ConnectedGreen";
        var stageKey = status.Stage is { } s
            ? $"{s.Mode}:{s.StepNumber}/{s.TotalSteps}:fb={s.IsFallback}:stay={s.IsTerminalStay}"
            : "none";
        var exitCountry = status.Exit?.CountryCode ?? "none";
        var signature = $"{status.State}|{powerVisual}|{status.BootstrapProgress}|{progressVisible}|{sessionVisible}|{mapVisible}|{stageKey}|{exitCountry}|{status.Message}";
        if (signature == _lastLoggedUiState)
        {
            return;
        }

        _lastLoggedUiState = signature;
        Log(
            $"UI rendered: state={status.State}, powerButton={powerVisual} (checked={powerChecked}), " +
            $"progress={status.BootstrapProgress}% (visible={progressVisible}), sessionCards={sessionVisible}, " +
            $"mapVisible={mapVisible} (country={exitCountry}), stage={stageKey}",
            isRun: IsLogEnabled);
    }

    private static string FormatBytes(long bytes) => FormatBytes((double)bytes);

    private static string FormatBytes(double bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        var value = bytes;
        var unit = 0;

        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return unit == 0
            ? string.Format(CultureInfo.CurrentCulture, "{0:0} {1}", value, units[unit])
            : string.Format(CultureInfo.CurrentCulture, "{0:0.#} {1}", value, units[unit]);
    }

    private static string FormatRate(double bytesPerSecond) => FormatBytes(bytesPerSecond) + "/s";

    private void OnLogEntry(LogEntry entry) => Dispatcher.BeginInvoke(() =>
    {
        if (_closed)
        {
            return;
        }

        _logEntries.Add(entry);

        while (_logEntries.Count > Math.Max(100, Logger.MaxInMemory))
        {
            _logEntries.RemoveAt(0);
        }

        if (AutoScrollToggle.IsChecked == true && _logEntries.Count > 0)
        {
            LogList.ScrollIntoView(_logEntries[^1]);
        }
    });

    // ---------------------------------------------------------------- actions

    private async void OnPowerToggleClick(object sender, RoutedEventArgs e)
    {
        // WPF flips ToggleButton.IsChecked before firing Click; immediately restore the real
        // VpnStatus visual so disconnected -> connecting never flashes green before Preparing arrives.
        SyncPowerToggleVisual(_vpn.CurrentStatus);

        if (_closed || _powerActionInFlight || _vpn.State == VpnState.Disconnecting)
        {
            return;
        }

        _powerActionInFlight = true;
        SyncPowerToggleVisual(_vpn.CurrentStatus);
        try
        {
            Log($"UI action: PowerToggle clicked (wantsConnection={_vpn.WantsConnection}, currentState={_vpn.State})", isRun: IsLogEnabled);
            if (_vpn.WantsConnection)
            {
                await _vpn.DisconnectAsync();
            }
            else
            {
                await ConnectAsync();
            }
        }
        finally
        {
            _powerActionInFlight = false;
            if (!_closed)
            {
                Render(_vpn.CurrentStatus);
            }
        }
    }

    private async Task ConnectAsync()
    {
        try
        {
            await FlushPendingEditsAsync(commitPendingCustomSelection: true);
            await _vpn.ConnectAsync();
        }
        catch (Exception ex)
        {
            Log("Connect threw", ex, isRun: IsLogEnabled);
            if (IsVisible && IsLoaded)
            {
                MessageBox.Show(this, ex.Message, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            }
            else
            {
                MessageBox.Show(ex.Message, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    private async Task FlushPendingEditsAsync(bool commitPendingCustomSelection = false)
    {
        if (_loading || _closed)
        {
            return;
        }

        await SaveProfileNameAsync();
        if (!_settings.IsDefaultProfile)
        {
            await CommitAdvancedNetworkBoxesAsync();
            CommitCustomBridges(forceCommitSelectedCustomMode: commitPendingCustomSelection);
            BridgeFallbacksCardControl.FlushPendingEdits();
            AdvancedSettingsCardControl.FlushPendingEdits();
        }
    }

    /// <summary>
    /// Never disables the button. It used to be disabled until the retry finished, and a retry
    /// finishes only when Tor has bootstrapped, so with no network it stayed grey after one press.
    /// The retry itself only asks the supervisor to start over and returns at once, so pressing it
    /// again while the new attempt runs simply starts over once more.
    /// </summary>
    private async void OnRetryClick(object sender, RoutedEventArgs e)
    {
        Log($"UI action: RetryButton clicked (state={_vpn.State})", isRun: IsLogEnabled);
        try
        {
            await _vpn.RetryAsync();
        }
        catch (Exception ex)
        {
            Log("Retry threw", ex, isRun: IsLogEnabled);
            MessageBox.Show(this, ex.Message, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void OnNewIdentityClick(object sender, RoutedEventArgs e)
    {
        if (_newIdentityInFlight)
        {
            return;
        }

        Log("UI action: NewIdentityButton clicked", isRun: IsLogEnabled);
        _newIdentityInFlight = true;
        NewIdentityButton.IsEnabled = false;

        try
        {
            await _vpn.NewIdentityAsync();
        }
        catch (Exception ex)
        {
            Log("Requesting a new circuit threw", ex, isRun: IsLogEnabled);
        }
        finally
        {
            _newIdentityInFlight = false;
            if (!_closed)
            {
                NewIdentityButton.IsEnabled = _vpn.State == VpnState.Connected;
            }
        }
    }

    private void OnLanguageChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _settings.IsDefaultProfile || LanguageCombo.SelectedItem is not ComboItem<string> item)
        {
            return;
        }

        _ = RunUserActionAsync(() => _settings.Set(SettingDefinitions.Language, item.Value));
    }

    private void OnExitCountryChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _settings.IsDefaultProfile || ExitCountryCombo.SelectedItem is not ComboItem<string> item)
        {
            return;
        }

        _ = RunUserActionAsync(() => _settings.Set(SettingDefinitions.ExitCountry, string.IsNullOrEmpty(item.Value) ? null : item.Value));
    }

    private void OnBridgeModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _settings.IsDefaultProfile || BridgeCombo.SelectedItem is not ComboItem<BridgeMode> item)
        {
            return;
        }

        var mode = item.Value;
        CustomBridgePanel.Visibility = mode == BridgeMode.Custom ? Visibility.Visible : Visibility.Collapsed;
        MeekFrontPanel.Visibility = mode == BridgeMode.Meek ? Visibility.Visible : Visibility.Collapsed;
        BridgeFallbacksCardControl.Visibility = mode != BridgeMode.None ? Visibility.Visible : Visibility.Collapsed;
        BridgeFallbacksCardControl.Bind(_settings.Values with { BridgeMode = mode });

        if (mode != BridgeMode.Custom)
        {
            _pendingCustomModeWithoutLines = false;
            _pendingCustomModeProfile = null;
        }

        if (mode != _settings.Values.BridgeMode)
        {
            // If a connection is live and the user opens "Custom" before pasting any bridge lines,
            // reveal the input box first without tearing down the live tunnel into an empty-bridge error;
            // OnCustomBridgesLostFocus or an explicit reconnect commits BridgeMode.Custom.
            if (mode == BridgeMode.Custom && _vpn.WantsConnection && !BridgeProvider.HasCustomLines(_settings.Values))
            {
                _pendingCustomModeWithoutLines = true;
                _pendingCustomModeProfile = _settings.ActiveProfileName;
                Log("UI action: Custom bridge editor opened while connected; awaiting custom bridge lines before switching live transport", isRun: IsLogEnabled);
                return;
            }

            _pendingCustomModeWithoutLines = false;
            _pendingCustomModeProfile = null;
            Log($"UI action: BridgeMode changed {_settings.Values.BridgeMode} -> {mode}", isRun: IsLogEnabled);
            _ = RunUserActionAsync(() => _settings.Set(SettingDefinitions.BridgeMode, mode));
        }
    }

    private void OnMeekFrontChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _settings.IsDefaultProfile || MeekFrontCombo.SelectedItem is not ComboItem<string> item)
        {
            return;
        }

        var front = string.IsNullOrEmpty(item.Value) ? null : item.Value;

        if (string.Equals(front, _settings.Values.MeekFront, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        _ = RunUserActionAsync(() => _settings.Set(SettingDefinitions.MeekFront, front));
    }

    private void OnCustomBridgesLostFocus(object sender, RoutedEventArgs e) => CommitCustomBridges();

    private void CommitCustomBridges(bool forceCommitSelectedCustomMode = false)
    {
        if (_loading || _settings.IsDefaultProfile)
        {
            return;
        }

        var lines = BridgeProvider.ParseCustomBridgeLines(CustomBridgeBox.Text);

        var customComboSelected = BridgeCombo.SelectedItem is ComboItem<BridgeMode> { Value: BridgeMode.Custom };
        var needsModeCommit = customComboSelected &&
                              _settings.Values.BridgeMode != BridgeMode.Custom &&
                              (lines.Count > 0 || forceCommitSelectedCustomMode || !_vpn.WantsConnection);

        if (needsModeCommit)
        {
            _pendingCustomModeWithoutLines = false;
            _pendingCustomModeProfile = null;
        }

        // Leaving the box without editing it must not restart a working session.
        if (!needsModeCommit && lines.SequenceEqual(_settings.Values.CustomBridges, StringComparer.Ordinal))
        {
            return;
        }

        _ = RunDeferredReloadUserActionAsync(() => _settings.SetCustomBridgesAndMode([.. lines], activateCustomMode: needsModeCommit));
    }

    private void OnSettingToggled(object sender, RoutedEventArgs e)
    {
        if (_loading || _settings.IsDefaultProfile)
        {
            return;
        }

        if (sender is CheckBox { Tag: SettingDefinition<bool> setting } control)
            _ = RunUserActionAsync(() => _settings.Set(setting, control.IsChecked == true));
    }

    private async void OnAdvancedLostFocus(object sender, RoutedEventArgs e)
    {
        if (_loading || _settings.IsDefaultProfile)
        {
            return;
        }

        await CommitAdvancedNetworkBoxesAsync(sender);
    }

    private async Task CommitAdvancedNetworkBoxesAsync(object? specificSender = null)
    {
        if (_loading || _settings.IsDefaultProfile)
        {
            return;
        }

        var name = TunNameBox.Text.Trim();
        if ((specificSender is null || ReferenceEquals(specificSender, TunNameBox)) &&
            name.Length > 0 &&
            !string.Equals(name, _settings.Values.TunInterfaceName, StringComparison.Ordinal))
        {
            await RunDeferredReloadUserActionAsync(() => _settings.Set(SettingDefinitions.TunInterfaceName, name));
        }

        if ((specificSender is null || ReferenceEquals(specificSender, MtuBox)) &&
            int.TryParse(MtuBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var mtu) &&
            mtu != _settings.Values.Mtu)
        {
            await RunDeferredReloadUserActionAsync(() => _settings.Set(SettingDefinitions.Mtu, mtu));
        }

        TunNameBox.Text = _settings.Values.TunInterfaceName;
        MtuBox.Text = _settings.Values.Mtu.ToString(CultureInfo.InvariantCulture);
    }

    private void OnLogCopyClick(object sender, RoutedEventArgs e)
    {
        try
        {
            Clipboard.SetText(string.Join(Environment.NewLine, _logEntries.Select(entry => entry.Display)));
        }
        catch (Exception ex)
        {
            Log("Copying the log failed", ex, isRun: IsLogEnabled);
        }
    }

    private void OnLogClearClick(object sender, RoutedEventArgs e) => _logEntries.Clear();

    private void OnLogFolderClick(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(AppPaths.LogDir);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = AppPaths.LogDir,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            Log("Opening the log folder failed", ex, isRun: IsLogEnabled);
        }
    }

    private void ShowFromTray()
    {
        if (_closed) return;
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    internal void PrepareForSystemShutdown() => _reallyClosing = true;

    private void RequestExitFromTray()
    {
        if (_closed) return;
        _reallyClosing = true;
        if (!_closingInProgress)
        {
            Close();
        }
    }

    // ---------------------------------------------------------------- lifetime

    protected override void OnClosing(CancelEventArgs e)
    {
        if (_closed)
        {
            return;
        }

        if (_closingInProgress)
        {
            e.Cancel = true;
            return;
        }

        if (!_reallyClosing && _settings.Values.MinimizeToTray)
        {
            _ = FlushPendingEditsAsync();
            e.Cancel = true;
            Hide();
            return;
        }

        _closingInProgress = true;
        try
        {
            if (!_reallyClosing && _vpn.WantsConnection)
            {
                var answer = MessageBox.Show(
                    this,
                    Strings.ConfirmQuitWhileConnected,
                    Strings.ConfirmQuitTitle,
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);

                if (answer != MessageBoxResult.Yes && !_reallyClosing)
                {
                    e.Cancel = true;
                    return;
                }
            }

            // Detach UI listeners first, then persist any uncommitted edits without starting a new
            // connection cycle right before Application.Current.Shutdown().
            _settings.Changed -= OnSettingsChanged;
            _ = FlushPendingEditsAsync();

            _closed = true;
            _stageClockTimer.Stop();
            Logger.Entry -= OnLogEntry;
            LocManager.LanguageChanged -= ApplyStrings;
            _vpn.StatusChanged -= OnStatusChanged;
            _vpn.TrafficChanged -= OnTrafficChanged;
            _tray.Dispose();

            base.OnClosing(e);
            Application.Current.Shutdown();
        }
        finally
        {
            _closingInProgress = false;
        }
    }

    /// <summary>
    /// An entry in one of the settings pickers.
    ///
    /// ToString is overridden rather than relying on DisplayMemberPath alone: the custom ComboBox
    /// template renders the closed state through a ContentPresenter, and without a string of its own
    /// the record printed its compiler generated form into the box.
    /// </summary>
    private sealed record ComboItem<T>(T Value, string Label)
    {
        public override string ToString() => Label;
    }

    /// <summary>Rebuilds the profile picker and protects every editor while Default is selected.</summary>
    void RefreshProfileControls()
    {
        var wasLoading = _loading;
        _loading = true;
        try
        {
            var profiles = _settings.Profiles.Select(profile => new ComboItem<string>(profile.Name, profile.Name)).ToList();
            ProfileCombo.ItemsSource = profiles;
            ProfileCombo.DisplayMemberPath = nameof(ComboItem<string>.Label);
            ProfileCombo.SelectedItem = profiles.FirstOrDefault(profile => profile.Value == _settings.ActiveProfileName);
            ProfileNameBox.Text = _settings.ActiveProfileName;
            HeaderProfile.Text = string.Format(Strings.ProfileHeading, DisplayProfileName());
            ProfileShortcutButton.Content = Strings.ProfileShortcut;
            ProfileNameBox.IsEnabled = !_settings.IsDefaultProfile;
            SettingsEditor.IsEnabled = !_settings.IsDefaultProfile;
            AdvancedSettingsCardControl.Bind(_settings.Values, !_settings.IsDefaultProfile);
            ProfileNameBox.ToolTip = Strings.ProfileName;
        }
        finally
        {
            _loading = wasLoading;
        }
    }

    /// <summary>Applies profile texts using the existing language change notification.</summary>
    void ApplyProfileStrings()
    {
        ProfileLabel.Text = Strings.SettingProfile;
        ProfileNameLabel.Text = Strings.ProfileName;
        NewProfileButton.ToolTip = Strings.ProfileNew;
        System.Windows.Automation.AutomationProperties.SetName(NewProfileButton, Strings.ProfileNew);
        Application.Current.Resources["SettingResetText"] = Strings.SettingReset;
        RefreshProfileControls();
    }

    /// <summary>Switches the complete profile and refreshes the running connection when needed.</summary>
    async void OnProfileChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || ProfileCombo.SelectedItem is not ComboItem<string> item || item.Value == _settings.ActiveProfileName)
        {
            return;
        }

        var targetProfile = item.Value;
        await FlushPendingEditsAsync();
        Log($"UI action: Profile switched {_settings.ActiveProfileName} -> {targetProfile}", isRun: IsLogEnabled);
        await RunUserActionAsync(() => _settings.SelectProfile(targetProfile));
    }

    /// <summary>Creates an editable copy of Default and selects its name for editing.</summary>
    async void OnNewProfileClick(object sender, RoutedEventArgs e)
    {
        await FlushPendingEditsAsync();
        await RunUserActionAsync(() => _settings.CreateProfile());
        ProfileNameBox.Focus();
        ProfileNameBox.SelectAll();
    }

    /// <summary>Rebinds mutable lists and controls after changing or resetting profile values.</summary>
    void ReloadProfileSettings()
    {
        LoadSettingsIntoControls();
        RebuildLocalizedCombos();
        RefreshProfileControls();
    }

    /// <summary>Saves the edited name when focus leaves the name field.</summary>
    async void OnProfileNameLostFocus(object sender, RoutedEventArgs e) => await SaveProfileNameAsync();

    /// <summary>Accepts a profile name with Enter without requiring a separate save button.</summary>
    async void OnProfileNameKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            await SaveProfileNameAsync();
            e.Handled = true;
        }
    }

    /// <summary>Persists a valid name or keeps the existing name and explains the rejected value.</summary>
    async Task SaveProfileNameAsync()
    {
        if (_loading || _settings.IsDefaultProfile)
        {
            return;
        }

        var active = _settings.CurrentProfile;
        if (ProfileNameBox.Text.Trim() == active.Name)
        {
            return;
        }

        await RunUserActionAsync(() =>
        {
            var renamed = _settings.RenameActiveProfile(ProfileNameBox.Text);
            if (!renamed)
            {
                ProfileNameBox.Text = active.Name;
            }

            RefreshProfileControls();
            if (!renamed)
            {
                ProfileNameBox.ToolTip = Strings.ProfileNameInvalid;
            }
        });
    }

    /// <summary>Resets the single setting identified by the clicked button, then updates its controls.</summary>
    async void OnResetSettingClick(object sender, RoutedEventArgs e)
    {
        if (_loading || sender is not Button { Tag: SettingDefinition setting })
        {
            return;
        }

        await RunUserActionAsync(() => _settings.ResetSetting(setting));
    }

    /// <summary>Refreshes editors after the common owner commits a profile or preference.</summary>
    /// <param name="effect">The effects declared alongside that preference.</param>
    void OnSettingsChanged(SettingsEffect effect)
    {
        void ApplyOnUi()
        {
            if (_closed) return;
            if (effect.HasFlag(SettingsEffect.Language))
            {
                LocManager.Apply(_settings.Values.Language);
                LoadSettingsIntoControls();
            }
            else
            {
                ReloadProfileSettings();
            }
        }

        if (Dispatcher.CheckAccess() && _deferSettingsReloadDepth == 0)
        {
            ApplyOnUi();
        }
        else
        {
            _ = Dispatcher.BeginInvoke(DispatcherPriority.Background, ApplyOnUi);
        }
    }

    async Task RunDeferredReloadUserActionAsync(Action action, [CallerMemberName] string operationName = "")
    {
        _deferSettingsReloadDepth++;
        try
        {
            await RunUserActionAsync(action, operationName);
        }
        finally
        {
            _deferSettingsReloadDepth--;
        }
    }

    /// <summary>Runs an edit through the shared final boundary and restores editors after an error.</summary>
    /// <param name="action">The requested profile or setting transaction.</param>
    /// <param name="operationName">The requesting UI operation for diagnostics.</param>
    /// <returns>Completion after persistence and outcome presentation.</returns>
    async Task RunUserActionAsync(Action action, [CallerMemberName] string operationName = "")
    {
        var result = await RunSafelyAsync(_ => { action(); return Task.CompletedTask; }, operationName: operationName);
        if (!result.Succeeded)
        {
            ReloadProfileSettings();
            if (IsVisible && IsLoaded)
            {
                MessageBox.Show(this, Strings.ErrorActionFailed, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            }
            else
            {
                MessageBox.Show(Strings.ErrorActionFailed, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    private DispatcherTimer? _shortcutToastTimer;

    string DisplayProfileName()
    {
        var name = ProfileNameBox.Text;
        return string.IsNullOrEmpty(name) ? name :
            StringInfo.GetNextTextElement(name).ToUpper(CultureInfo.CurrentCulture) +
            name[StringInfo.GetNextTextElement(name).Length..];
    }

    async void OnProfileShortcutClick(object sender, RoutedEventArgs e)
    {
        try
        {
            await SaveProfileNameAsync();
            var name = DisplayProfileName();
            var safeName = string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
            var path = Path.Combine(AppPaths.ShortcutsDir, safeName + ".lnk");
            var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Executable path unavailable.");
            WindowChromeHelper.CreateShortcut(path, executable, "--profile " + QuoteProfileArgument(ProfileNameBox.Text));
            Clipboard.SetFileDropList(new StringCollection { path });
            ShortcutToastText.Text = string.Format(Strings.ProfileShortcutCopied, Path.GetFileName(path));
            ShortcutToast.Visibility = Visibility.Visible;
            _shortcutToastTimer ??= new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
            _shortcutToastTimer.Stop();
            _shortcutToastTimer.Tick -= HideShortcutToast;
            _shortcutToastTimer.Tick += HideShortcutToast;
            _shortcutToastTimer.Start();
        }
        catch (Exception ex)
        {
            Log("Could not create or copy the profile shortcut", ex, isRun: IsLogEnabled);
            MessageBox.Show(ex.Message, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    void HideShortcutToast(object? sender, EventArgs e)
    {
        _shortcutToastTimer?.Stop();
        ShortcutToast.Visibility = Visibility.Collapsed;
    }

    void OnShortcutToastClick(object sender, MouseButtonEventArgs e) => HideShortcutToast(sender, e);

    /// <summary>Quotes the actual profile name using Windows command-line escaping rules.</summary>
    static string QuoteProfileArgument(string name) => "\"" +
        Regex.Replace(name, @"(\\*)(""|$)", match =>
            new string('\\', match.Groups[1].Length * 2 + (match.Groups[2].Value == "\"" ? 1 : 0)) +
            match.Groups[2].Value) + "\"";
}
