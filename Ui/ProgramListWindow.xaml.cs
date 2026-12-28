using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Unified live modal editor for a single Internet Access or Tunnel filter list, supporting both
/// executable-path rules and domain/IP website rules backed directly by <see cref="AppSettings"/>.
/// </summary>
public partial class ProgramListWindow : Window
{
    const bool IsLogEnabled = true;

    readonly AppSettings Settings;
    readonly HashSet<string> ListedProgramIdentities = new(StringComparer.OrdinalIgnoreCase);
    readonly ObservableCollection<ProgramRow> ListedRows = [];
    readonly ObservableCollection<ProgramRow> RunningRows = [];
    readonly ObservableCollection<WebsiteRuleRow> WebsiteRows = [];

    FilterListKind ActiveKind;
    IReadOnlyList<RunningProgram> AllRunningPrograms = [];
    bool IsLoadingRunning;
    bool IsUpdatingHeaderControls;
    bool IsRebuildingWebsiteRows;
    bool IsWindowClosed;

    /// <summary>Initializes the unified live filter editor window for <paramref name="initialKind"/>.</summary>
    /// <param name="settings">Shared live application settings store.</param>
    /// <param name="initialKind">Filter list edited by this window.</param>
    /// <param name="openWebsitesTab"><c>true</c> to open directly on the Websites tab; <c>false</c> for Programs.</param>
    /// <param name="prefilledDomain">Optional domain text pre-filled and selected in the manual input box.</param>
    public ProgramListWindow(
        AppSettings settings,
        FilterListKind initialKind,
        bool openWebsitesTab = false,
        string? prefilledDomain = null)
    {
        Settings = settings;
        ActiveKind = initialKind;

        InitializeComponent();

        ListedBox.ItemsSource = ListedRows;
        RunningBox.ItemsSource = RunningRows;
        WebsiteRulesBox.ItemsSource = WebsiteRows;

        EditorTabs.SelectedItem = openWebsitesTab ? TabWebsites : TabPrograms;

        ApplyStrings();
        if (!string.IsNullOrWhiteSpace(prefilledDomain))
        {
            DomainInputBox.Text = prefilledDomain.Trim();
            UpdateDomainPlaceholder();
        }

        Settings.Changed += OnSettingsChanged;
        LocManager.LanguageChanged += OnLanguageChanged;
        Loaded += (_, _) => OnDialogLoaded(openWebsitesTab && !string.IsNullOrWhiteSpace(prefilledDomain));
        SourceInitialized += (_, _) => WindowChromeHelper.UseDarkTitleBar(this);
    }

    /// <summary>
    /// Switches this open editor to <paramref name="targetKind"/> on the Websites tab, pre-fills
    /// <paramref name="prefilledDomain"/>, and brings the window to the foreground.
    /// </summary>
    /// <param name="targetKind">Target filter list requested from the Chrome extension menu.</param>
    /// <param name="prefilledDomain">Optional hostname or URL to populate in the domain input box.</param>
    public void FocusFilterList(FilterListKind targetKind, string? prefilledDomain)
    {
        if (IsWindowClosed)
        {
            return;
        }

        if (ActiveKind != targetKind)
        {
            ActiveKind = targetKind;
            ApplyActiveHeader();
            RefreshFromSettings();
        }

        EditorTabs.SelectedItem = TabWebsites;
        if (!string.IsNullOrWhiteSpace(prefilledDomain))
        {
            DomainInputBox.Text = prefilledDomain.Trim();
            UpdateDomainPlaceholder();
            DomainInputBox.Focus();
            DomainInputBox.SelectAll();
        }

        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Topmost = true;
        Topmost = false;
        Activate();
    }

    /// <summary>Detaches live settings and localization notifications and marks the dialog closed.</summary>
    /// <param name="arguments">Event arguments.</param>
    protected override void OnClosed(EventArgs arguments)
    {
        IsWindowClosed = true;
        Settings.Changed -= OnSettingsChanged;
        LocManager.LanguageChanged -= OnLanguageChanged;
        base.OnClosed(arguments);
    }

    #region State and Localization

    /// <summary>Handles live settings updates (including Chrome extension edits) on the dialog dispatcher thread.</summary>
    /// <param name="effect">Subsystem flags affected by the committed settings change.</param>
    void OnSettingsChanged(SettingsEffect effect) => _ = Dispatcher.BeginInvoke(() =>
    {
        if (!IsWindowClosed)
        {
            _ = RunSafely(RefreshFromSettings, operationName: nameof(OnSettingsChanged));
        }
    });

    /// <summary>Marshals live language-change notifications onto the dialog's dispatcher thread.</summary>
    void OnLanguageChanged() => _ = Dispatcher.BeginInvoke(() =>
    {
        if (!IsWindowClosed)
        {
            _ = RunSafely(ApplyStrings, operationName: nameof(OnLanguageChanged));
        }
    });

    /// <summary>Applies localized headings, tabs, dropdown options, tooltips, placeholders, and button labels.</summary>
    void ApplyStrings()
    {
        IsUpdatingHeaderControls = true;
        try
        {
            TabPrograms.Header = Strings.ListTabPrograms;
            TabWebsites.Header = Strings.ListTabWebsites;

            MatchNoteText.Text = Strings.ListWindowMatchNote;
            ListedHeader.Text = Strings.ListWindowListed;
            RunningHeader.Text = Strings.ListWindowRunning;
            SearchLabel.Text = Strings.ListWindowSearch;
            RefreshButton.Content = Strings.ListWindowRefresh;
            BrowseButton.Content = Strings.ListWindowBrowse;
            ListedEmpty.Text = Strings.ListWindowEmpty;
            if (IsLoadingRunning)
            {
                RunningEmpty.Text = Strings.ListWindowLoading;
            }

            DomainPlaceholderText.Text = Strings.WebsiteDomainPlaceholder;
            AddWebsiteButton.Content = Strings.ListWindowAdd;
            WebsiteRulesHeader.Text = Strings.WebsiteRulesHeader;
            WebsiteRulesEmpty.Text = Strings.WebsiteRulesEmpty;

            ReadOnlyNoteText.Text = Strings.ExtensionReadOnlyProfile;
            CloseButton.Content = Strings.ListWindowClose;

            bool selectedIncludeSubdomains = AddScopeCombo.SelectedItem is SelectionOption<bool> currentScope
                ? currentScope.Value
                : true;
            SelectionOption<bool>[] addScopeOptions = CreateScopeOptions();
            AddScopeCombo.ItemsSource = addScopeOptions;
            AddScopeCombo.SelectedItem = addScopeOptions.First(option => option.Value == selectedIncludeSubdomains);
            ComboTooltip.Refresh(AddScopeCombo);

            ApplyActiveHeader();
            ApplyTooltips();
        }
        finally
        {
            IsUpdatingHeaderControls = false;
        }

        UpdateDomainPlaceholder();
        RefreshFromSettings();
    }

    /// <summary>Updates the window title, heading, and description for <see cref="ActiveKind"/>.</summary>
    void ApplyActiveHeader()
    {
        (string title, string description) = ActiveKind switch
        {
            FilterListKind.InternetWhitelist => (Strings.ListWindowInternetWhite, Strings.ListWindowInternetWhiteHint),
            FilterListKind.InternetBlacklist => (Strings.ListWindowInternetBlack, Strings.ListWindowInternetBlackHint),
            FilterListKind.TunnelWhitelist => (Strings.ListWindowTunnelWhite, Strings.ListWindowTunnelWhiteHint),
            _ => (Strings.ListWindowTunnelBlack, Strings.ListWindowTunnelBlackHint)
        };

        Title = title;
        TitleText.Text = title;
        DescriptionText.Text = description;
    }

    /// <summary>Refreshes read-only controls, active toggle state, saved program rows, and saved website rows from <see cref="Settings"/>.</summary>
    void RefreshFromSettings()
    {
        bool canEdit = !Settings.IsDefaultProfile;
        ReadOnlyNoteText.Visibility = canEdit ? Visibility.Collapsed : Visibility.Visible;
        ActiveListToggle.IsEnabled = canEdit;
        BrowseButton.IsEnabled = canEdit;
        DomainInputBox.IsEnabled = canEdit;
        AddScopeCombo.IsEnabled = canEdit;
        AddWebsiteButton.IsEnabled = canEdit;

        ProgramLists parent = GetParentLists(ActiveKind);
        IsUpdatingHeaderControls = true;
        try
        {
            ActiveListToggle.IsChecked = IsKindEnabled(parent, ActiveKind);
        }
        finally
        {
            IsUpdatingHeaderControls = false;
        }

        RebuildListedPrograms(parent, canEdit);
        RebuildWebsiteRows(parent, canEdit);
    }

    /// <summary>Builds localized subdomain-scope options using <see cref="SelectionOption{T}"/> so custom ComboBox templates display clean labels and tooltips.</summary>
    /// <returns>Two-element array: index 0 includes subdomains, index 1 matches exact host only.</returns>
    static SelectionOption<bool>[] CreateScopeOptions() =>
    [
        new(true, Strings.WebsiteScopeSubdomains, Strings.TipWebsiteScopeSubdomains),
        new(false, Strings.WebsiteScopeExact, Strings.TipWebsiteScopeExact)
    ];

    /// <summary>Hides or shows the manual domain input placeholder overlay based on current text content.</summary>
    void UpdateDomainPlaceholder() =>
        DomainPlaceholderText.Visibility = string.IsNullOrEmpty(DomainInputBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;

    #endregion

    #region Filter List Helpers

    static bool IsInternetKind(FilterListKind kind) =>
        kind is FilterListKind.InternetWhitelist or FilterListKind.InternetBlacklist;

    static bool IsWhitelistKind(FilterListKind kind) =>
        kind is FilterListKind.InternetWhitelist or FilterListKind.TunnelWhitelist;

    ProgramLists GetParentLists(FilterListKind kind) =>
        IsInternetKind(kind) ? Settings.Values.InternetLists : Settings.Values.TunnelLists;

    static bool IsKindEnabled(ProgramLists parent, FilterListKind kind) =>
        IsWhitelistKind(kind) ? parent.WhitelistEnabled : parent.BlacklistEnabled;

    static ProgramLists WithKindEnabled(ProgramLists parent, FilterListKind kind, bool enabled)
    {
        ProgramListMode nextMode = IsWhitelistKind(kind)
            ? ProgramLists.ComposeMode(enabled, parent.BlacklistEnabled)
            : ProgramLists.ComposeMode(parent.WhitelistEnabled, enabled);
        return parent with { Mode = nextMode };
    }

    static ImmutableArray<string> GetPrograms(ProgramLists parent, FilterListKind kind) =>
        IsWhitelistKind(kind) ? parent.Whitelist : parent.Blacklist;

    static ImmutableArray<WebsiteRule> GetWebsites(ProgramLists parent, FilterListKind kind) =>
        IsWhitelistKind(kind) ? parent.WebsiteWhitelist : parent.WebsiteBlacklist;

    static ProgramLists WithPrograms(ProgramLists parent, FilterListKind kind, ImmutableArray<string> entries) =>
        IsWhitelistKind(kind) ? parent with { Whitelist = entries } : parent with { Blacklist = entries };

    static ProgramLists WithWebsites(ProgramLists parent, FilterListKind kind, ImmutableArray<WebsiteRule> rules) =>
        IsWhitelistKind(kind) ? parent with { WebsiteWhitelist = rules } : parent with { WebsiteBlacklist = rules };

    void CommitParentLists(FilterListKind kind, ProgramLists updated)
    {
        if (IsInternetKind(kind))
        {
            Settings.Set(SettingDefinitions.InternetLists, updated);
        }
        else
        {
            Settings.Set(SettingDefinitions.TunnelLists, updated);
        }
    }

    #endregion

    #region Programs Tab

    void RebuildListedPrograms(ProgramLists parent, bool canEdit)
    {
        ImmutableArray<string> entries = GetPrograms(parent, ActiveKind);
        ListedRows.Clear();
        ListedProgramIdentities.Clear();

        foreach (string path in entries)
        {
            ListedProgramIdentities.Add(path);
            IReadOnlyList<string> resolvedTargets = ExecutablePaths.ResolveInstalledTargets(path);
            foreach (string resolved in resolvedTargets)
            {
                ListedProgramIdentities.Add(resolved);
            }

            string displayTarget = resolvedTargets.Count > 0 ? resolvedTargets[0] : path;
            bool exists = resolvedTargets.Count > 0 || File.Exists(path);

            ListedRows.Add(new ProgramRow(
                path,
                RunningPrograms.DisplayNameOf(displayTarget),
                ProgramIcons.For(displayTarget),
                exists ? null : Strings.ListWindowFileMissing,
                Strings.ListWindowRemove,
                actionEnabled: canEdit,
                isListed: true));
        }

        ListedCount.Text = entries.Length == 0
            ? string.Empty
            : string.Format(CultureInfo.CurrentCulture, Strings.ListCountFormat, entries.Length);

        ListedEmpty.Visibility = entries.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        ApplyProgramSearch();
    }

    async Task RefreshRunningAsync()
    {
        if (IsLoadingRunning || IsWindowClosed)
        {
            return;
        }

        IsLoadingRunning = true;
        RefreshButton.IsEnabled = false;
        RunningEmpty.Text = Strings.ListWindowLoading;
        RunningEmpty.Visibility = Visibility.Visible;

        try
        {
            IReadOnlyList<RunningProgram> snapshot = await Task.Run(RunningPrograms.Enumerate);
            if (!IsWindowClosed)
            {
                AllRunningPrograms = snapshot;
            }
        }
        catch (Exception exception)
        {
            Log("Listing the running programs failed", exception, isRun: IsLogEnabled);
            AllRunningPrograms = [];
        }
        finally
        {
            IsLoadingRunning = false;
            if (!IsWindowClosed)
            {
                RefreshButton.IsEnabled = true;
            }
        }

        if (!IsWindowClosed)
        {
            ApplyProgramSearch();
        }
    }

    void ApplyProgramSearch()
    {
        if (IsLoadingRunning)
        {
            return;
        }

        bool canEdit = !Settings.IsDefaultProfile;
        string query = SearchBox.Text.Trim();
        RunningRows.Clear();

        foreach (RunningProgram program in AllRunningPrograms)
        {
            if (query.Length > 0 &&
                !program.Name.Contains(query, StringComparison.CurrentCultureIgnoreCase) &&
                !program.Path.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool listed = IsProgramListed(program.Path);
            RunningRows.Add(new ProgramRow(
                program.Path,
                program.Name,
                ProgramIcons.For(program.Path),
                note: null,
                listed ? Strings.ListWindowAlreadyListed : Strings.ListWindowAdd,
                actionEnabled: canEdit && !listed,
                isListed: false));
        }

        RunningEmpty.Text = Strings.ListWindowNoMatch;
        RunningEmpty.Visibility = RunningRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    bool IsProgramListed(string path) =>
        ListedProgramIdentities.Contains(path) ||
        (ExecutablePaths.Canonicalize(path) is string resolved && ListedProgramIdentities.Contains(resolved));

    void AddProgram(string path)
    {
        if (Settings.IsDefaultProfile)
        {
            return;
        }

        string? normalized = ExecutablePaths.NormalizeForList(path);
        if (normalized is null)
        {
            MessageBox.Show(
                this,
                string.Format(CultureInfo.CurrentCulture, Strings.ListWindowCannotResolve, path),
                Title,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        if (IsProgramListed(normalized))
        {
            return;
        }

        ProgramLists parent = GetParentLists(ActiveKind);
        ImmutableArray<string> currentPrograms = GetPrograms(parent, ActiveKind);
        bool wasEmptyAndOff = !IsKindEnabled(parent, ActiveKind) &&
                              currentPrograms.IsDefaultOrEmpty &&
                              GetWebsites(parent, ActiveKind).IsDefaultOrEmpty;
        ProgramLists updated = WithPrograms(parent, ActiveKind, currentPrograms.Add(normalized));
        if (wasEmptyAndOff)
        {
            updated = WithKindEnabled(updated, ActiveKind, enabled: true);
        }

        CommitParentLists(ActiveKind, updated);
        Log($"{ActiveKind}: added program {normalized}", isRun: IsLogEnabled);
        RefreshFromSettings();
    }

    void RemoveProgram(string path)
    {
        if (Settings.IsDefaultProfile)
        {
            return;
        }

        ProgramLists parent = GetParentLists(ActiveKind);
        ImmutableArray<string> currentEntries = GetPrograms(parent, ActiveKind);
        ImmutableArray<string> nextEntries =
        [
            .. currentEntries.Where(entry => !entry.Equals(path, StringComparison.OrdinalIgnoreCase))
        ];

        if (nextEntries.Length == currentEntries.Length)
        {
            return;
        }

        CommitParentLists(ActiveKind, WithPrograms(parent, ActiveKind, nextEntries));
        Log($"{ActiveKind}: removed program {path}", isRun: IsLogEnabled);
        RefreshFromSettings();
    }

    #endregion

    #region Websites Tab

    void RebuildWebsiteRows(ProgramLists parent, bool canEdit)
    {
        ImmutableArray<WebsiteRule> rules = GetWebsites(parent, ActiveKind);
        SelectionOption<bool>[] scopeOptions = CreateScopeOptions();

        IsRebuildingWebsiteRows = true;
        try
        {
            WebsiteRows.Clear();
            foreach (WebsiteRule rule in rules)
            {
                bool isIpLiteral = IPAddress.TryParse(rule.Domain, out _);
                WebsiteRows.Add(new WebsiteRuleRow(
                    rule.Domain,
                    includeSubdomains: !isIpLiteral && rule.IncludeSubdomains,
                    isIpLiteral,
                    canEdit,
                    scopeOptions,
                    Strings.ListWindowRemove,
                    Strings.TipWebsiteRemoveButton));
            }
        }
        finally
        {
            IsRebuildingWebsiteRows = false;
        }

        WebsiteRulesCount.Text = rules.Length == 0
            ? string.Empty
            : string.Format(CultureInfo.CurrentCulture, Strings.ListCountWebsitesFormat, rules.Length);
        WebsiteRulesEmpty.Visibility = rules.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    void AddWebsiteFromInput()
    {
        string rawInput = DomainInputBox.Text.Trim();
        if (rawInput.Length == 0)
        {
            return;
        }

        bool includeSubdomains = AddScopeCombo.SelectedItem is not SelectionOption<bool> option || option.Value;
        if (AddWebsiteRule(rawInput, includeSubdomains))
        {
            DomainInputBox.Text = string.Empty;
            UpdateDomainPlaceholder();
        }
    }

    bool AddWebsiteRule(string rawInput, bool includeSubdomains)
    {
        if (Settings.IsDefaultProfile)
        {
            return false;
        }

        if (!DomainRules.TryNormalizeDomain(rawInput, out string domain, out bool explicitWildcard, out bool isIpLiteral))
        {
            MessageBox.Show(
                this,
                string.Format(CultureInfo.CurrentCulture, Strings.WebsiteInvalidDomain, rawInput),
                Title,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return false;
        }

        if (ActiveKind == FilterListKind.TunnelBlacklist && DomainRules.IsTorOnlyDomain(domain))
        {
            MessageBox.Show(
                this,
                Strings.WebsiteTorOnlyCannotBypass,
                Title,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return false;
        }

        ProgramLists parent = GetParentLists(ActiveKind);
        ImmutableArray<WebsiteRule> currentRules = GetWebsites(parent, ActiveKind);
        if (currentRules.Any(existing => existing.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        bool wasEmptyAndOff = !IsKindEnabled(parent, ActiveKind) &&
                              GetPrograms(parent, ActiveKind).IsDefaultOrEmpty &&
                              currentRules.IsDefaultOrEmpty;
        var newRule = new WebsiteRule(domain, !isIpLiteral && (explicitWildcard || includeSubdomains));
        ProgramLists updated = WithWebsites(parent, ActiveKind, currentRules.Add(newRule));
        if (wasEmptyAndOff)
        {
            updated = WithKindEnabled(updated, ActiveKind, enabled: true);
        }

        CommitParentLists(ActiveKind, updated);
        Log($"{ActiveKind}: added website rule (subdomains={newRule.IncludeSubdomains}, autoEnabled={wasEmptyAndOff})", isRun: IsLogEnabled);
        RefreshFromSettings();
        return true;
    }

    void UpdateWebsiteScope(string domain, bool includeSubdomains)
    {
        if (Settings.IsDefaultProfile || IPAddress.TryParse(domain, out _))
        {
            return;
        }

        ProgramLists parent = GetParentLists(ActiveKind);
        ImmutableArray<WebsiteRule> currentRules = GetWebsites(parent, ActiveKind);
        ImmutableArray<WebsiteRule> nextRules =
        [
            .. currentRules.Select(rule =>
                rule.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)
                    ? new WebsiteRule(rule.Domain, includeSubdomains)
                    : rule)
        ];

        CommitParentLists(ActiveKind, WithWebsites(parent, ActiveKind, nextRules));
        Log($"{ActiveKind}: updated website rule scope to subdomains={includeSubdomains}", isRun: IsLogEnabled);
        RefreshFromSettings();
    }

    void RemoveWebsite(string domain)
    {
        if (Settings.IsDefaultProfile)
        {
            return;
        }

        ProgramLists parent = GetParentLists(ActiveKind);
        ImmutableArray<WebsiteRule> currentRules = GetWebsites(parent, ActiveKind);
        ImmutableArray<WebsiteRule> nextRules =
        [
            .. currentRules.Where(rule => !rule.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase))
        ];

        if (nextRules.Length == currentRules.Length)
        {
            return;
        }

        CommitParentLists(ActiveKind, WithWebsites(parent, ActiveKind, nextRules));
        Log($"{ActiveKind}: removed website rule", isRun: IsLogEnabled);
        RefreshFromSettings();
    }

    #endregion

    #region Event Handlers

    async void OnDialogLoaded(bool focusDomainInput)
    {
        ApplyTooltips();
        if (focusDomainInput)
        {
            DomainInputBox.Focus();
            DomainInputBox.SelectAll();
        }

        await RunSafelyAsync(_ => RefreshRunningAsync(), operationName: nameof(OnDialogLoaded));
    }

    /// <summary>Applies descriptive tooltips to every interactive control in the filter editor window.</summary>
    void ApplyTooltips()
    {
        ActiveListToggle.ToolTip = Strings.TipListWindowActiveToggle;
        TabPrograms.ToolTip = Strings.TipListTabPrograms;
        TabWebsites.ToolTip = Strings.TipListTabWebsites;
        SearchBox.ToolTip = Strings.TipListProgramSearch;
        RefreshButton.ToolTip = Strings.TipListProgramRefresh;
        BrowseButton.ToolTip = Strings.TipListProgramBrowse;
        DomainInputBox.ToolTip = Strings.TipWebsiteDomainInput;
        ComboTooltip.SetMenuDescription(AddScopeCombo, Strings.TipWebsiteScopeCombo);
        ComboTooltip.Refresh(AddScopeCombo);
        AddWebsiteButton.ToolTip = Strings.TipWebsiteAddButton;
        CloseButton.ToolTip = Strings.TipListWindowClose;
    }

    void OnRowScopeComboLoaded(object sender, RoutedEventArgs arguments)
    {
        if (sender is ComboBox combo)
        {
            ComboTooltip.SetMenuDescription(combo, Strings.TipWebsiteScopeCombo);
            ComboTooltip.Refresh(combo);
        }
    }

    void OnActiveListToggleClick(object sender, RoutedEventArgs arguments)
    {
        if (IsUpdatingHeaderControls || Settings.IsDefaultProfile)
        {
            return;
        }

        RunSafely(() =>
        {
            bool enabled = ActiveListToggle.IsChecked == true;
            ProgramLists parent = GetParentLists(ActiveKind);
            ProgramLists updated = WithKindEnabled(parent, ActiveKind, enabled);
            if (updated == parent)
            {
                return;
            }

            CommitParentLists(ActiveKind, updated);
            Log($"{ActiveKind}: switch toggled to {enabled}", isRun: IsLogEnabled);
            RefreshFromSettings();
        }, operationName: nameof(OnActiveListToggleClick));
    }

    void OnRowActionClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(() =>
        {
            if ((sender as FrameworkElement)?.DataContext is not ProgramRow row)
            {
                return;
            }

            if (row.IsListed)
            {
                RemoveProgram(row.Path);
            }
            else
            {
                AddProgram(row.Path);
            }
        }, operationName: nameof(OnRowActionClick));

    void OnSearchChanged(object sender, TextChangedEventArgs arguments) =>
        RunSafely(ApplyProgramSearch, operationName: nameof(OnSearchChanged));

    async void OnRefreshClick(object sender, RoutedEventArgs arguments) =>
        await RunSafelyAsync(_ => RefreshRunningAsync(), operationName: nameof(OnRefreshClick));

    void OnBrowseClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(() =>
        {
            var dialog = new OpenFileDialog
            {
                Filter = Strings.ListWindowFileFilter,
                Multiselect = true,
                CheckFileExists = true,
                DereferenceLinks = true
            };

            if (dialog.ShowDialog(this) != true)
            {
                return;
            }

            foreach (string filePath in dialog.FileNames)
            {
                AddProgram(filePath);
            }
        }, operationName: nameof(OnBrowseClick));

    void OnDomainInputTextChanged(object sender, TextChangedEventArgs arguments) => UpdateDomainPlaceholder();

    void OnDomainInputKeyDown(object sender, KeyEventArgs arguments)
    {
        if (arguments.Key == Key.Enter)
        {
            RunSafely(AddWebsiteFromInput, operationName: nameof(OnDomainInputKeyDown));
            arguments.Handled = true;
        }
    }

    void OnAddWebsiteClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(AddWebsiteFromInput, operationName: nameof(OnAddWebsiteClick));

    void OnWebsiteScopeChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsRebuildingWebsiteRows ||
            Settings.IsDefaultProfile ||
            sender is not ComboBox { DataContext: WebsiteRuleRow row, SelectedItem: SelectionOption<bool> option } ||
            option.Value == row.IncludeSubdomains)
        {
            return;
        }

        RunSafely(() => UpdateWebsiteScope(row.Domain, option.Value), operationName: nameof(OnWebsiteScopeChanged));
    }

    void OnRemoveWebsiteClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(() =>
        {
            if ((sender as FrameworkElement)?.DataContext is WebsiteRuleRow row)
            {
                RemoveWebsite(row.Domain);
            }
        }, operationName: nameof(OnRemoveWebsiteClick));

    void OnCloseClick(object sender, RoutedEventArgs arguments) => Close();

    #endregion

    #region Row Models

    /// <summary>WPF data-bound row model representing one entry in either the saved or running program list.</summary>
    /// <param name="path">Executable path shown and added/removed on action click.</param>
    /// <param name="name">Friendly program display name.</param>
    /// <param name="icon">Cached executable icon, or <c>null</c>.</param>
    /// <param name="note">Optional warning note (for example when the executable file is missing).</param>
    /// <param name="actionText">Button caption shown on the row.</param>
    /// <param name="actionEnabled">Whether the row action button is clickable.</param>
    /// <param name="isListed">Whether this row belongs to the saved list rather than the running list.</param>
    public sealed class ProgramRow(
        string path,
        string name,
        ImageSource? icon,
        string? note,
        string actionText,
        bool actionEnabled,
        bool isListed)
    {
        /// <summary><c>true</c> for entries already in the saved list; <c>false</c> for running candidates.</summary>
        public readonly bool IsListed = isListed;

        /// <summary>Executable file path.</summary>
        public string Path { get; } = path;

        /// <summary>Friendly display name for the executable.</summary>
        public string Name { get; } = name;

        /// <summary>Cached shell icon for the executable, if available.</summary>
        public ImageSource? Icon { get; } = icon;

        /// <summary>Optional warning note rendered beneath the path.</summary>
        public string? Note { get; } = note;

        /// <summary>Visibility of <see cref="Note"/> in the row template.</summary>
        public Visibility NoteVisibility => Note is null ? Visibility.Collapsed : Visibility.Visible;

        /// <summary>Localized label of the row action button.</summary>
        public string ActionText { get; } = actionText;

        /// <summary>Whether the row action button is currently enabled.</summary>
        public bool ActionEnabled { get; } = actionEnabled;
    }

    /// <summary>WPF data-bound row model representing one saved website/domain rule.</summary>
    /// <param name="domain">Normalized domain or IP literal.</param>
    /// <param name="includeSubdomains">Current subdomain matching flag.</param>
    /// <param name="isIpLiteral"><c>true</c> when <paramref name="domain"/> is an IPv4/IPv6 literal.</param>
    /// <param name="canEdit">Whether the active profile permits editing.</param>
    /// <param name="scopeOptions">Localized scope dropdown items.</param>
    /// <param name="removeText">Localized Remove button label.</param>
    /// <param name="removeTooltip">Localized tooltip shown on the Remove button.</param>
    public sealed class WebsiteRuleRow(
        string domain,
        bool includeSubdomains,
        bool isIpLiteral,
        bool canEdit,
        IReadOnlyList<SelectionOption<bool>> scopeOptions,
        string removeText,
        string removeTooltip)
    {
        /// <summary>Normalized domain or IP literal.</summary>
        public string Domain { get; } = domain;

        /// <summary>Whether subdomains match this rule.</summary>
        public bool IncludeSubdomains { get; } = includeSubdomains;

        /// <summary>Whether <see cref="Domain"/> is an IPv4/IPv6 literal.</summary>
        public bool IsIpLiteral { get; } = isIpLiteral;

        /// <summary>Whether editing is permitted on the active profile.</summary>
        public bool CanEdit { get; } = canEdit;

        /// <summary>Whether the scope dropdown is interactive (disabled for IP literals and read-only profiles).</summary>
        public bool CanChangeScope => !IsIpLiteral && CanEdit;

        /// <summary>Localized scope dropdown choices.</summary>
        public IReadOnlyList<SelectionOption<bool>> ScopeOptions { get; } = scopeOptions;

        /// <summary>Zero-based dropdown index matching <see cref="IncludeSubdomains"/> (forced to exact for IP literals).</summary>
        public int SelectedScopeIndex => !IsIpLiteral && IncludeSubdomains ? 0 : 1;

        /// <summary>Localized Remove button caption.</summary>
        public string RemoveText { get; } = removeText;

        /// <summary>Localized tooltip text for the Remove button.</summary>
        public string RemoveTooltip { get; } = removeTooltip;
    }

    #endregion
}
