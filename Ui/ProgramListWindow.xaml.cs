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
/// Unified live modal editor for all four Internet Access and Tunnel filter lists, supporting both
/// executable-path rules and domain/IP website rules backed directly by <see cref="AppSettings"/>.
/// </summary>
public partial class ProgramListWindow : Window
{
    const bool IsLogEnabled = true;

    readonly AppSettings Settings;
    readonly HashSet<string> ListedProgramIdentities = new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> ListedWebsiteDomains = new(StringComparer.OrdinalIgnoreCase);
    readonly ObservableCollection<ProgramRow> ListedRows = [];
    readonly ObservableCollection<ProgramRow> RunningRows = [];
    readonly ObservableCollection<WebsiteRuleRow> WebsiteRows = [];
    readonly ObservableCollection<RecentDomainRow> RecentRows = [];

    FilterListKind ActiveKind;
    IReadOnlyList<RunningProgram> AllRunningPrograms = [];
    IReadOnlyList<RecentDomainObservation> AllRecentDomains = [];
    bool IsLoadingRunning;
    bool IsUpdatingHeaderControls;
    bool IsRebuildingWebsiteRows;
    bool IsWindowClosed;

    /// <summary>Initializes the unified live filter editor window for <paramref name="initialKind"/>.</summary>
    /// <param name="settings">Shared live application settings store.</param>
    /// <param name="initialKind">Filter list selected when the window opens.</param>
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
        RecentDomainsBox.ItemsSource = RecentRows;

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
    /// Switches to the Websites tab, optionally pre-fills and selects <paramref name="prefilledDomain"/>,
    /// and brings this window to the foreground.
    /// </summary>
    /// <param name="prefilledDomain">Optional hostname or URL to populate in the domain input box.</param>
    public void FocusWebsitesTab(string? prefilledDomain)
    {
        if (IsWindowClosed)
        {
            return;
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

    /// <summary>Applies localized headings, tabs, dropdown options, placeholders, and button labels.</summary>
    void ApplyStrings()
    {
        IsUpdatingHeaderControls = true;
        try
        {
            FilterTargetLabel.Text = Strings.ListFilterTargetLabel;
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
            WebsiteRecentHeader.Text = Strings.WebsiteRecentHeader;
            RecentSearchLabel.Text = Strings.ListWindowSearch;
            RecentRefreshButton.Content = Strings.ListWindowRefresh;
            RecentClearButton.Content = Strings.LogClear;
            WebsiteRecentEmpty.Text = Strings.WebsiteRecentEmpty;

            ReadOnlyNoteText.Text = Strings.ExtensionReadOnlyProfile;
            CloseButton.Content = Strings.ListWindowClose;

            FilterListOption[] targetOptions =
            [
                new(FilterListKind.InternetWhitelist, Strings.ListWindowInternetWhite),
                new(FilterListKind.InternetBlacklist, Strings.ListWindowInternetBlack),
                new(FilterListKind.TunnelWhitelist, Strings.ListWindowTunnelWhite),
                new(FilterListKind.TunnelBlacklist, Strings.ListWindowTunnelBlack)
            ];
            TargetListCombo.ItemsSource = targetOptions;
            TargetListCombo.SelectedItem = targetOptions.First(option => option.Kind == ActiveKind);

            bool selectedIncludeSubdomains = AddScopeCombo.SelectedItem is ScopeOption currentScope
                ? currentScope.IncludeSubdomains
                : true;
            ScopeOption[] addScopeOptions = CreateScopeOptions();
            AddScopeCombo.ItemsSource = addScopeOptions;
            AddScopeCombo.SelectedItem = addScopeOptions.First(option => option.IncludeSubdomains == selectedIncludeSubdomains);

            ApplyActiveHeader();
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

    /// <summary>Refreshes read-only controls, active toggle state, saved lists, and candidate lists from <see cref="Settings"/>.</summary>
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
        RefreshRecentDomains();
    }

    /// <summary>Builds the localized subdomain-scope options shared across the add bar and saved website rows.</summary>
    /// <returns>Two-element array: index 0 includes subdomains, index 1 matches exact host only.</returns>
    static ScopeOption[] CreateScopeOptions() =>
    [
        new(true, Strings.WebsiteScopeSubdomains),
        new(false, Strings.WebsiteScopeExact)
    ];

    /// <summary>Hides or shows the manual domain input placeholder overlay based on current text content.</summary>
    void UpdateDomainPlaceholder() =>
        DomainPlaceholderText.Visibility = string.IsNullOrEmpty(DomainInputBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;

    #endregion

    #region Filter List Helpers

    /// <summary>Returns whether <paramref name="kind"/> belongs to <see cref="SettingsValues.InternetLists"/>.</summary>
    /// <param name="kind">Filter list identifier.</param>
    /// <returns><c>true</c> for Internet lists; <c>false</c> for Tunnel lists.</returns>
    static bool IsInternetKind(FilterListKind kind) =>
        kind is FilterListKind.InternetWhitelist or FilterListKind.InternetBlacklist;

    /// <summary>Returns whether <paramref name="kind"/> edits a whitelist rather than a blacklist.</summary>
    /// <param name="kind">Filter list identifier.</param>
    /// <returns><c>true</c> for whitelists; <c>false</c> for blacklists.</returns>
    static bool IsWhitelistKind(FilterListKind kind) =>
        kind is FilterListKind.InternetWhitelist or FilterListKind.TunnelWhitelist;

    /// <summary>Returns the parent <see cref="ProgramLists"/> record owning <paramref name="kind"/>.</summary>
    /// <param name="kind">Filter list identifier.</param>
    /// <returns>Live <see cref="ProgramLists"/> snapshot from <see cref="Settings"/>.</returns>
    ProgramLists GetParentLists(FilterListKind kind) =>
        IsInternetKind(kind) ? Settings.Values.InternetLists : Settings.Values.TunnelLists;

    /// <summary>Returns whether the whitelist or blacklist switch identified by <paramref name="kind"/> is enabled.</summary>
    /// <param name="parent">Parent list pair.</param>
    /// <param name="kind">Filter list identifier.</param>
    /// <returns><c>true</c> when the targeted switch is active.</returns>
    static bool IsKindEnabled(ProgramLists parent, FilterListKind kind) =>
        IsWhitelistKind(kind) ? parent.WhitelistEnabled : parent.BlacklistEnabled;

    /// <summary>Returns a copy of <paramref name="parent"/> with the switch for <paramref name="kind"/> updated independently.</summary>
    /// <param name="parent">Parent list pair.</param>
    /// <param name="kind">Filter list identifier.</param>
    /// <param name="enabled">Desired switch state for <paramref name="kind"/>.</param>
    /// <returns>Updated <see cref="ProgramLists"/> snapshot.</returns>
    static ProgramLists WithKindEnabled(ProgramLists parent, FilterListKind kind, bool enabled)
    {
        ProgramListMode nextMode = IsWhitelistKind(kind)
            ? ProgramLists.ComposeMode(enabled, parent.BlacklistEnabled)
            : ProgramLists.ComposeMode(parent.WhitelistEnabled, enabled);
        return parent with { Mode = nextMode };
    }

    /// <summary>Reads the executable-path array for <paramref name="kind"/> from <paramref name="parent"/>.</summary>
    /// <param name="parent">Parent list pair.</param>
    /// <param name="kind">Filter list identifier.</param>
    /// <returns>Stored executable paths.</returns>
    static ImmutableArray<string> GetPrograms(ProgramLists parent, FilterListKind kind) =>
        IsWhitelistKind(kind) ? parent.Whitelist : parent.Blacklist;

    /// <summary>Reads the website-rule array for <paramref name="kind"/> from <paramref name="parent"/>.</summary>
    /// <param name="parent">Parent list pair.</param>
    /// <param name="kind">Filter list identifier.</param>
    /// <returns>Stored website rules.</returns>
    static ImmutableArray<WebsiteRule> GetWebsites(ProgramLists parent, FilterListKind kind) =>
        IsWhitelistKind(kind) ? parent.WebsiteWhitelist : parent.WebsiteBlacklist;

    /// <summary>Returns a copy of <paramref name="parent"/> with the executable array for <paramref name="kind"/> replaced.</summary>
    /// <param name="parent">Parent list pair.</param>
    /// <param name="kind">Filter list identifier.</param>
    /// <param name="entries">Replacement executable array.</param>
    /// <returns>Updated <see cref="ProgramLists"/> snapshot.</returns>
    static ProgramLists WithPrograms(ProgramLists parent, FilterListKind kind, ImmutableArray<string> entries) =>
        IsWhitelistKind(kind) ? parent with { Whitelist = entries } : parent with { Blacklist = entries };

    /// <summary>Returns a copy of <paramref name="parent"/> with the website rule array for <paramref name="kind"/> replaced.</summary>
    /// <param name="parent">Parent list pair.</param>
    /// <param name="kind">Filter list identifier.</param>
    /// <param name="rules">Replacement website rule array.</param>
    /// <returns>Updated <see cref="ProgramLists"/> snapshot.</returns>
    static ProgramLists WithWebsites(ProgramLists parent, FilterListKind kind, ImmutableArray<WebsiteRule> rules) =>
        IsWhitelistKind(kind) ? parent with { WebsiteWhitelist = rules } : parent with { WebsiteBlacklist = rules };

    /// <summary>Persists <paramref name="updated"/> into the appropriate live setting definition.</summary>
    /// <param name="kind">Filter list identifier identifying Internet vs. Tunnel.</param>
    /// <param name="updated">Updated <see cref="ProgramLists"/> value.</param>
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

    /// <summary>Rebuilds <see cref="ListedRows"/> and <see cref="ListedProgramIdentities"/> for the active filter list.</summary>
    /// <param name="parent">Current parent list pair.</param>
    /// <param name="canEdit">Whether row removal buttons should be enabled.</param>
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

    /// <summary>Enumerates active user-facing processes on a worker thread and updates <see cref="RunningRows"/>.</summary>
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

    /// <summary>Filters <see cref="AllRunningPrograms"/> against <c>SearchBox.Text</c> and populates <see cref="RunningRows"/>.</summary>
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

    /// <summary>Checks whether <paramref name="path"/> or its canonicalized target is already present in <see cref="ListedProgramIdentities"/>.</summary>
    /// <param name="path">Candidate executable path.</param>
    /// <returns><c>true</c> when already covered by the active list.</returns>
    bool IsProgramListed(string path) =>
        ListedProgramIdentities.Contains(path) ||
        (ExecutablePaths.Canonicalize(path) is string resolved && ListedProgramIdentities.Contains(resolved));

    /// <summary>Normalizes and persists <paramref name="path"/> into the active filter list immediately.</summary>
    /// <param name="path">Selected or running executable path.</param>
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
        ImmutableArray<string> nextEntries = GetPrograms(parent, ActiveKind).Add(normalized);
        CommitParentLists(ActiveKind, WithPrograms(parent, ActiveKind, nextEntries));
        Log($"{ActiveKind}: added program {normalized}", isRun: IsLogEnabled);
        RefreshFromSettings();
    }

    /// <summary>Removes <paramref name="path"/> from the active filter list immediately.</summary>
    /// <param name="path">Stored executable path to remove.</param>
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

    /// <summary>Rebuilds <see cref="WebsiteRows"/> and <see cref="ListedWebsiteDomains"/> for the active filter list.</summary>
    /// <param name="parent">Current parent list pair.</param>
    /// <param name="canEdit">Whether row controls should be enabled.</param>
    void RebuildWebsiteRows(ProgramLists parent, bool canEdit)
    {
        ImmutableArray<WebsiteRule> rules = GetWebsites(parent, ActiveKind);
        ScopeOption[] scopeOptions = CreateScopeOptions();

        IsRebuildingWebsiteRows = true;
        try
        {
            WebsiteRows.Clear();
            ListedWebsiteDomains.Clear();

            foreach (WebsiteRule rule in rules)
            {
                ListedWebsiteDomains.Add(rule.Domain);
                bool isIpLiteral = IPAddress.TryParse(rule.Domain, out _);
                WebsiteRows.Add(new WebsiteRuleRow(
                    rule.Domain,
                    includeSubdomains: !isIpLiteral && rule.IncludeSubdomains,
                    isIpLiteral,
                    canEdit,
                    scopeOptions,
                    Strings.ListWindowRemove));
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

    /// <summary>Snapshots recent in-memory domain observations from <see cref="DomainRouter"/> and reapplies search filtering.</summary>
    void RefreshRecentDomains()
    {
        AllRecentDomains = DomainRouter.GetRecentDomains();
        ApplyRecentSearch();
    }

    /// <summary>Filters <see cref="AllRecentDomains"/> against <c>RecentSearchBox.Text</c> and populates <see cref="RecentRows"/>.</summary>
    void ApplyRecentSearch()
    {
        bool canEdit = !Settings.IsDefaultProfile;
        string query = RecentSearchBox.Text.Trim();
        RecentRows.Clear();

        foreach (RecentDomainObservation observation in AllRecentDomains)
        {
            if (query.Length > 0 && !observation.Domain.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool listed = ListedWebsiteDomains.Contains(observation.Domain);
            (string routeLabel, Brush routeBrush) = observation.LastAction switch
            {
                WebsiteAction.Direct => (Strings.WebsiteRouteDirect, UiTheme.SuccessBrush),
                WebsiteAction.Block => (Strings.WebsiteRouteBlock, UiTheme.DangerBrush),
                _ => (Strings.WebsiteRouteTor, UiTheme.AccentBrush)
            };

            RecentRows.Add(new RecentDomainRow(
                observation.Domain,
                routeLabel,
                routeBrush,
                listed ? Strings.ListWindowAlreadyListed : Strings.ListWindowAdd,
                actionEnabled: canEdit && !listed));
        }

        WebsiteRecentEmpty.Visibility = RecentRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Validates <c>DomainInputBox.Text</c> and appends it to the active list when valid.</summary>
    void AddWebsiteFromInput()
    {
        string rawInput = DomainInputBox.Text.Trim();
        if (rawInput.Length == 0)
        {
            return;
        }

        bool includeSubdomains = AddScopeCombo.SelectedItem is not ScopeOption option || option.IncludeSubdomains;
        if (AddWebsiteRule(rawInput, includeSubdomains))
        {
            DomainInputBox.Text = string.Empty;
            UpdateDomainPlaceholder();
        }
    }

    /// <summary>
    /// Validates, normalizes, and persists <paramref name="rawInput"/> into the active filter list.
    /// Automatically turns on the target list's switch only when adding the very first rule to a disabled empty list.
    /// </summary>
    /// <param name="rawInput">User-entered hostname, wildcard pattern, URL, or IP literal.</param>
    /// <param name="includeSubdomains">Whether subdomains should match when the target is not an IP literal.</param>
    /// <returns><c>true</c> when input was valid and handled; <c>false</c> when validation rejected it.</returns>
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
        Log($"{ActiveKind}: added website {newRule.Domain} (subdomains={newRule.IncludeSubdomains}, autoEnabled={wasEmptyAndOff})", isRun: IsLogEnabled);
        RefreshFromSettings();
        return true;
    }

    /// <summary>Updates the subdomain-matching scope of an existing website rule inside the active list.</summary>
    /// <param name="domain">Normalized domain to update.</param>
    /// <param name="includeSubdomains">New subdomain matching flag.</param>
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
        Log($"{ActiveKind}: updated website scope for {domain} to subdomains={includeSubdomains}", isRun: IsLogEnabled);
        RefreshFromSettings();
    }

    /// <summary>Removes <paramref name="domain"/> from the active filter list immediately.</summary>
    /// <param name="domain">Normalized domain or IP literal to remove.</param>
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
        Log($"{ActiveKind}: removed website {domain}", isRun: IsLogEnabled);
        RefreshFromSettings();
    }

    #endregion

    #region Event Handlers

    /// <summary>Loads running programs asynchronously and optionally focuses the pre-filled domain input box.</summary>
    /// <param name="focusDomainInput">Whether to focus and select <c>DomainInputBox</c> on load.</param>
    async void OnDialogLoaded(bool focusDomainInput)
    {
        if (focusDomainInput)
        {
            DomainInputBox.Focus();
            DomainInputBox.SelectAll();
        }

        await RunSafelyAsync(_ => RefreshRunningAsync(), operationName: nameof(OnDialogLoaded));
    }

    /// <summary>Switches the active filter list when the user selects another entry in <c>TargetListCombo</c>.</summary>
    /// <param name="sender">Target list combo box.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
    void OnTargetListChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsUpdatingHeaderControls || TargetListCombo.SelectedItem is not FilterListOption option || option.Kind == ActiveKind)
        {
            return;
        }

        RunSafely(() =>
        {
            ActiveKind = option.Kind;
            ApplyActiveHeader();
            RefreshFromSettings();
        }, operationName: nameof(OnTargetListChanged));
    }

    /// <summary>Toggles enforcement for the currently selected whitelist or blacklist independently.</summary>
    /// <param name="sender">Active list toggle switch.</param>
    /// <param name="arguments">Click routed event arguments.</param>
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

    /// <summary>Adds or removes the clicked row's executable path depending on <see cref="ProgramRow.IsListed"/>.</summary>
    /// <param name="sender">Clicked row action button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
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

    /// <summary>Filters the running-programs list whenever the search box text changes.</summary>
    /// <param name="sender">Search text box.</param>
    /// <param name="arguments">Text-changed event arguments.</param>
    void OnSearchChanged(object sender, TextChangedEventArgs arguments) =>
        RunSafely(ApplyProgramSearch, operationName: nameof(OnSearchChanged));

    /// <summary>Re-enumerates active user-facing processes when Refresh is clicked.</summary>
    /// <param name="sender">Clicked Refresh button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    async void OnRefreshClick(object sender, RoutedEventArgs arguments) =>
        await RunSafelyAsync(_ => RefreshRunningAsync(), operationName: nameof(OnRefreshClick));

    /// <summary>Opens a file picker allowing the user to add one or more <c>.exe</c> files from disk.</summary>
    /// <param name="sender">Clicked Browse button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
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

    /// <summary>Updates placeholder visibility when the manual domain input box changes.</summary>
    /// <param name="sender">Domain input text box.</param>
    /// <param name="arguments">Text-changed event arguments.</param>
    void OnDomainInputTextChanged(object sender, TextChangedEventArgs arguments) => UpdateDomainPlaceholder();

    /// <summary>Submits the manual domain input box when the user presses Enter.</summary>
    /// <param name="sender">Domain input text box.</param>
    /// <param name="arguments">Key-down event arguments.</param>
    void OnDomainInputKeyDown(object sender, KeyEventArgs arguments)
    {
        if (arguments.Key == Key.Enter)
        {
            RunSafely(AddWebsiteFromInput, operationName: nameof(OnDomainInputKeyDown));
            arguments.Handled = true;
        }
    }

    /// <summary>Validates and adds the manually entered domain or IP rule when Add is clicked.</summary>
    /// <param name="sender">Clicked Add button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnAddWebsiteClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(AddWebsiteFromInput, operationName: nameof(OnAddWebsiteClick));

    /// <summary>Persists a scope change when the user flips a saved website row's scope dropdown.</summary>
    /// <param name="sender">Row scope combo box.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
    void OnWebsiteScopeChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsRebuildingWebsiteRows ||
            Settings.IsDefaultProfile ||
            sender is not ComboBox { DataContext: WebsiteRuleRow row, SelectedItem: ScopeOption option } ||
            option.IncludeSubdomains == row.IncludeSubdomains)
        {
            return;
        }

        RunSafely(() => UpdateWebsiteScope(row.Domain, option.IncludeSubdomains), operationName: nameof(OnWebsiteScopeChanged));
    }

    /// <summary>Removes the clicked row's website rule from the active filter list.</summary>
    /// <param name="sender">Clicked row Remove button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnRemoveWebsiteClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(() =>
        {
            if ((sender as FrameworkElement)?.DataContext is WebsiteRuleRow row)
            {
                RemoveWebsite(row.Domain);
            }
        }, operationName: nameof(OnRemoveWebsiteClick));

    /// <summary>Filters recent domain observations whenever the recent-domains search box text changes.</summary>
    /// <param name="sender">Recent domains search text box.</param>
    /// <param name="arguments">Text-changed event arguments.</param>
    void OnRecentSearchChanged(object sender, TextChangedEventArgs arguments) =>
        RunSafely(ApplyRecentSearch, operationName: nameof(OnRecentSearchChanged));

    /// <summary>Reloads recent domain observations from <see cref="DomainRouter"/>.</summary>
    /// <param name="sender">Clicked Refresh button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnRefreshRecentClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(RefreshRecentDomains, operationName: nameof(OnRefreshRecentClick));

    /// <summary>Clears all in-memory recent domain observations and refreshes the view.</summary>
    /// <param name="sender">Clicked Clear button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnClearRecentClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(() =>
        {
            DomainRouter.ClearRecentDomains();
            RefreshRecentDomains();
        }, operationName: nameof(OnClearRecentClick));

    /// <summary>Adds the clicked recent domain to the active filter list using the currently selected add scope.</summary>
    /// <param name="sender">Clicked row Add button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnAddRecentDomainClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(() =>
        {
            if ((sender as FrameworkElement)?.DataContext is not RecentDomainRow row)
            {
                return;
            }

            bool includeSubdomains = AddScopeCombo.SelectedItem is not ScopeOption option || option.IncludeSubdomains;
            _ = AddWebsiteRule(row.Domain, includeSubdomains);
        }, operationName: nameof(OnAddRecentDomainClick));

    /// <summary>Closes the unified filter editor dialog.</summary>
    /// <param name="sender">Clicked Close button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnCloseClick(object sender, RoutedEventArgs arguments) => Close();

    #endregion

    #region Row Models

    /// <summary>Dropdown choice mapping one <see cref="FilterListKind"/> to its localized title.</summary>
    /// <param name="Kind">Targeted filter list.</param>
    /// <param name="Label">Localized list title.</param>
    sealed record FilterListOption(FilterListKind Kind, string Label);

    /// <summary>Dropdown choice mapping a subdomain-matching flag to its localized label.</summary>
    /// <param name="IncludeSubdomains"><c>true</c> to match subdomains; <c>false</c> for exact host only.</param>
    /// <param name="Label">Localized scope caption.</param>
    public sealed record ScopeOption(bool IncludeSubdomains, string Label);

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
    public sealed class WebsiteRuleRow(
        string domain,
        bool includeSubdomains,
        bool isIpLiteral,
        bool canEdit,
        IReadOnlyList<ScopeOption> scopeOptions,
        string removeText)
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
        public IReadOnlyList<ScopeOption> ScopeOptions { get; } = scopeOptions;

        /// <summary>Zero-based dropdown index matching <see cref="IncludeSubdomains"/> (forced to exact for IP literals).</summary>
        public int SelectedScopeIndex => !IsIpLiteral && IncludeSubdomains ? 0 : 1;

        /// <summary>Localized Remove button caption.</summary>
        public string RemoveText { get; } = removeText;
    }

    /// <summary>WPF data-bound row model representing one recently observed hostname.</summary>
    /// <param name="domain">Normalized observed hostname.</param>
    /// <param name="routeLabel">Localized last routing action caption.</param>
    /// <param name="routeBrush">Accent brush representing the last routing action.</param>
    /// <param name="actionText">Localized Add or Already listed button caption.</param>
    /// <param name="actionEnabled">Whether the Add button is currently enabled.</param>
    public sealed class RecentDomainRow(
        string domain,
        string routeLabel,
        Brush routeBrush,
        string actionText,
        bool actionEnabled)
    {
        /// <summary>Normalized observed hostname.</summary>
        public string Domain { get; } = domain;

        /// <summary>Localized last routing decision label.</summary>
        public string RouteLabel { get; } = routeLabel;

        /// <summary>Foreground brush reflecting the last routing decision.</summary>
        public Brush RouteBrush { get; } = routeBrush;

        /// <summary>Localized action button caption.</summary>
        public string ActionText { get; } = actionText;

        /// <summary>Whether the action button is clickable.</summary>
        public bool ActionEnabled { get; } = actionEnabled;
    }

    #endregion
}
