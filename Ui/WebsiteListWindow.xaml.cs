using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Modal editor for per-profile website filtering rules, default routing mode, Chrome extension
/// single-click behavior, and live in-memory recent domain observations.
/// </summary>
public partial class WebsiteListWindow : Window
{
    const bool IsLogEnabled = true;

    readonly AppSettings Settings;
    readonly ObservableCollection<SavedRuleRow> SavedRows = [];
    readonly ObservableCollection<RecentDomainRow> RecentRows = [];

    IReadOnlyList<SelectionOption<bool>> ScopeOptions = [];
    IReadOnlyList<SelectionOption<WebsiteAction>> ActionOptions = [];
    bool IsBinding;
    bool IsWindowClosed;

    /// <summary>Initializes the website filter editor against <paramref name="settings"/>.</summary>
    /// <param name="settings">Shared profile settings store.</param>
    public WebsiteListWindow(AppSettings settings)
    {
        Settings = settings;
        InitializeComponent();

        RulesBox.ItemsSource = SavedRows;
        RecentBox.ItemsSource = RecentRows;

        ApplyStrings();
        RefreshAll();

        Settings.Changed += OnSettingsChanged;
        LocManager.LanguageChanged += OnLanguageChanged;
        SourceInitialized += (_, _) => WindowChromeHelper.UseDarkTitleBar(this);
    }

    /// <summary>Detaches settings and localization event listeners on window close.</summary>
    /// <param name="arguments">Close event arguments.</param>
    protected override void OnClosed(EventArgs arguments)
    {
        IsWindowClosed = true;
        Settings.Changed -= OnSettingsChanged;
        LocManager.LanguageChanged -= OnLanguageChanged;
        base.OnClosed(arguments);
    }

    /// <summary>Marshals external profile changes (such as Chrome extension clicks) to the UI thread.</summary>
    /// <param name="effect">Affected subsystem flags.</param>
    void OnSettingsChanged(SettingsEffect effect)
    {
        if (!effect.HasFlag(SettingsEffect.Websites))
        {
            return;
        }

        _ = Dispatcher.BeginInvoke(() =>
        {
            if (!IsWindowClosed)
            {
                RefreshAll();
            }
        });
    }

    /// <summary>Marshals live language changes onto the dialog dispatcher.</summary>
    void OnLanguageChanged() => Dispatcher.BeginInvoke(() =>
    {
        if (!IsWindowClosed)
        {
            ApplyStrings();
            RefreshAll();
        }
    });

    /// <summary>Applies localized headings, dropdown choices, buttons, and placeholders.</summary>
    void ApplyStrings()
    {
        IsBinding = true;
        try
        {
            Title = Strings.WebsiteWindowTitle;
            TitleText.Text = Strings.WebsiteWindowTitle;
            DescriptionText.Text = Strings.WebsiteWindowHint;
            DefaultActionLabel.Text = Strings.WebsiteDefaultAction;
            ChromeActionLabel.Text = Strings.WebsiteChromeAddAction;
            ChromeScopeLabel.Text = Strings.WebsiteChromeAddScope;
            AddButton.Content = Strings.ListWindowAdd;
            RulesHeader.Text = Strings.WebsiteRulesHeader;
            RulesEmptyText.Text = Strings.WebsiteRulesEmpty;
            RecentHeader.Text = Strings.WebsiteRecentHeader;
            RefreshRecentButton.Content = Strings.ListWindowRefresh;
            ClearRecentButton.Content = Strings.LogClear;
            RecentEmptyText.Text = Strings.WebsiteRecentEmpty;
            ReadOnlyNoteText.Text = Strings.ExtensionReadOnlyProfile;
            CloseButton.Content = Strings.ListWindowClose;

            ScopeOptions =
            [
                new(true, Strings.WebsiteScopeSubdomains),
                new(false, Strings.WebsiteScopeExact)
            ];

            ActionOptions =
            [
                new(WebsiteAction.Direct, Strings.WebsiteActionDirect),
                new(WebsiteAction.Tor, Strings.WebsiteActionTor),
                new(WebsiteAction.Block, Strings.WebsiteActionBlock)
            ];

            DefaultActionCombo.ItemsSource = new List<SelectionOption<WebsiteAction>>
            {
                new(WebsiteAction.Tor, Strings.WebsiteActionTor),
                new(WebsiteAction.Direct, Strings.WebsiteActionDirect)
            };
            ChromeActionCombo.ItemsSource = ActionOptions;
            ChromeScopeCombo.ItemsSource = new List<SelectionOption<WebsiteAddScope>>
            {
                new(WebsiteAddScope.SiteHost, Strings.WebsiteAddScopeSiteHost),
                new(WebsiteAddScope.RegistrableDomain, Strings.WebsiteAddScopeRegistrable),
                new(WebsiteAddScope.ExactHost, Strings.WebsiteAddScopeExact)
            };

            AddScopeCombo.ItemsSource = ScopeOptions;
            AddActionCombo.ItemsSource = ActionOptions;
            AddScopeCombo.SelectedIndex = 0;
            AddActionCombo.SelectedIndex = 0;
        }
        finally
        {
            IsBinding = false;
        }
    }

    /// <summary>Synchronizes policy dropdowns, saved rules, and live recent domain rows from <see cref="Settings"/>.</summary>
    void RefreshAll()
    {
        bool editable = !Settings.IsDefaultProfile;
        DefaultActionCombo.IsEnabled = editable;
        ChromeActionCombo.IsEnabled = editable;
        ChromeScopeCombo.IsEnabled = editable;
        DomainInputBox.IsEnabled = editable;
        AddScopeCombo.IsEnabled = editable;
        AddActionCombo.IsEnabled = editable;
        AddButton.IsEnabled = editable;
        RulesBox.IsEnabled = editable;
        ReadOnlyNoteText.Visibility = editable ? Visibility.Collapsed : Visibility.Visible;

        WebsiteFilters filters = Settings.Values.WebsiteFilters;
        IsBinding = true;
        try
        {
            DefaultActionCombo.SelectedItem = (DefaultActionCombo.ItemsSource as IEnumerable<SelectionOption<WebsiteAction>>)
                ?.FirstOrDefault(option => option.Value == filters.DefaultAction);
            ChromeActionCombo.SelectedItem = ActionOptions.FirstOrDefault(option => option.Value == filters.ChromeAddAction);
            ChromeScopeCombo.SelectedItem = (ChromeScopeCombo.ItemsSource as IEnumerable<SelectionOption<WebsiteAddScope>>)
                ?.FirstOrDefault(option => option.Value == filters.ChromeAddScope);

            SavedRows.Clear();
            foreach (WebsiteRule rule in filters.Rules)
            {
                SavedRows.Add(new SavedRuleRow(
                    rule.Domain,
                    rule.IncludeSubdomains,
                    rule.Action,
                    ScopeOptions,
                    ActionOptions,
                    Strings.ListWindowRemove));
            }
        }
        finally
        {
            IsBinding = false;
        }

        RulesCountText.Text = filters.Rules.Length == 0
            ? string.Empty
            : string.Format(CultureInfo.CurrentCulture, Strings.WebsiteCountFormat, filters.Rules.Length);
        RulesEmptyText.Visibility = filters.Rules.Length == 0 ? Visibility.Visible : Visibility.Collapsed;

        RefreshRecentRows();
    }

    /// <summary>Populates <see cref="RecentRows"/> from in-memory <see cref="DomainRouter.GetRecentDomains"/> filtered by search text.</summary>
    void RefreshRecentRows()
    {
        string query = RecentSearchBox.Text.Trim();
        var policy = new WebsitePolicy(Settings.Values.WebsiteFilters);
        bool editable = !Settings.IsDefaultProfile;

        RecentRows.Clear();
        foreach (RecentDomainObservation observation in DomainRouter.GetRecentDomains())
        {
            if (query.Length > 0 && !observation.Domain.Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool alreadyMatched = policy.FindMatchingRule(observation.Domain) is not null;
            string routeLabel = observation.LastAction switch
            {
                WebsiteAction.Direct => Strings.WebsiteActionDirect,
                WebsiteAction.Block => Strings.WebsiteActionBlock,
                _ => Strings.WebsiteActionTor
            };

            RecentRows.Add(new RecentDomainRow(
                observation.Domain,
                routeLabel,
                alreadyMatched ? Strings.ListWindowAlreadyListed : Strings.ListWindowAdd,
                canAdd: editable && !alreadyMatched));
        }

        RecentEmptyText.Visibility = RecentRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Persists changes made to default routing mode or Chrome single-click policy dropdowns.</summary>
    /// <param name="sender">Changed ComboBox.</param>
    /// <param name="arguments">Selection-changed arguments.</param>
    void OnPolicyOptionChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsBinding || Settings.IsDefaultProfile)
        {
            return;
        }

        WebsiteFilters current = Settings.Values.WebsiteFilters;
        WebsiteAction defaultAction = (DefaultActionCombo.SelectedItem as SelectionOption<WebsiteAction>)?.Value ?? current.DefaultAction;
        WebsiteAction chromeAction = (ChromeActionCombo.SelectedItem as SelectionOption<WebsiteAction>)?.Value ?? current.ChromeAddAction;
        WebsiteAddScope chromeScope = (ChromeScopeCombo.SelectedItem as SelectionOption<WebsiteAddScope>)?.Value ?? current.ChromeAddScope;

        CommitFilters(current with
        {
            DefaultAction = defaultAction,
            ChromeAddAction = chromeAction,
            ChromeAddScope = chromeScope
        });
    }

    /// <summary>Adds the manually typed domain or URL when Enter is pressed inside <c>DomainInputBox</c>.</summary>
    /// <param name="sender">Input TextBox.</param>
    /// <param name="arguments">Key-down event arguments.</param>
    void OnDomainInputKeyDown(object sender, KeyEventArgs arguments)
    {
        if (arguments.Key == Key.Enter)
        {
            AddManualDomain();
            arguments.Handled = true;
        }
    }

    /// <summary>Adds the manually typed domain or URL when Add is clicked.</summary>
    /// <param name="sender">Add button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnAddManualClick(object sender, RoutedEventArgs arguments) => AddManualDomain();

    /// <summary>Validates and appends the domain entered in <c>DomainInputBox</c>.</summary>
    void AddManualDomain()
    {
        if (Settings.IsDefaultProfile)
        {
            return;
        }

        string rawInput = DomainInputBox.Text.Trim();
        if (!WebsiteFilters.TryNormalizeDomain(rawInput, out string domain, out bool explicitWildcard, out bool isIpLiteral))
        {
            MessageBox.Show(
                this,
                string.Format(CultureInfo.CurrentCulture, Strings.WebsiteInvalidDomain, rawInput),
                Title,
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        bool includeSubdomains = !isIpLiteral && (explicitWildcard || ((AddScopeCombo.SelectedItem as SelectionOption<bool>)?.Value ?? true));
        WebsiteAction action = (AddActionCombo.SelectedItem as SelectionOption<WebsiteAction>)?.Value ?? WebsiteAction.Direct;
        if (WebsiteFilters.IsTorOnlyDomain(domain) && action == WebsiteAction.Direct)
        {
            action = WebsiteAction.Tor;
        }

        WebsiteFilters current = Settings.Values.WebsiteFilters;
        CommitFilters(current with { Rules = current.Rules.Add(new WebsiteRule(domain, includeSubdomains, action)) });
        DomainInputBox.Clear();
    }

    /// <summary>Persists inline scope or action changes made inside a saved rule row.</summary>
    /// <param name="sender">Row ComboBox.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
    void OnSavedRowChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (IsBinding || Settings.IsDefaultProfile)
        {
            return;
        }

        List<WebsiteRule> updatedRules = SavedRows
            .Select(static row => new WebsiteRule(row.Domain, row.IncludeSubdomains, row.Action))
            .ToList();
        CommitFilters(Settings.Values.WebsiteFilters with { Rules = [.. updatedRules] });
    }

    /// <summary>Removes the clicked saved website rule row.</summary>
    /// <param name="sender">Clicked Remove button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnRemoveRuleClick(object sender, RoutedEventArgs arguments)
    {
        if (Settings.IsDefaultProfile || (sender as FrameworkElement)?.DataContext is not SavedRuleRow row)
        {
            return;
        }

        SavedRows.Remove(row);
        List<WebsiteRule> remaining = SavedRows
            .Select(static item => new WebsiteRule(item.Domain, item.IncludeSubdomains, item.Action))
            .ToList();
        CommitFilters(Settings.Values.WebsiteFilters with { Rules = [.. remaining] });
    }

    /// <summary>Adds a recently observed domain using the profile's configured Chrome add action and scope.</summary>
    /// <param name="sender">Clicked Add button on a recent domain row.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnAddRecentClick(object sender, RoutedEventArgs arguments)
    {
        if (Settings.IsDefaultProfile || (sender as FrameworkElement)?.DataContext is not RecentDomainRow row)
        {
            return;
        }

        WebsiteFilters current = Settings.Values.WebsiteFilters;
        (string targetDomain, bool includeSubdomains) = WebsiteFilters.ExtractTargetForScope(row.Domain, current.ChromeAddScope);
        if (targetDomain.Length == 0)
        {
            return;
        }

        CommitFilters(current with { Rules = current.Rules.Add(new WebsiteRule(targetDomain, includeSubdomains, current.ChromeAddAction)) });
    }

    /// <summary>Filters recent domain observations whenever the search box changes.</summary>
    /// <param name="sender">Search text box.</param>
    /// <param name="arguments">Text-changed arguments.</param>
    void OnRecentSearchChanged(object sender, TextChangedEventArgs arguments) => RefreshRecentRows();

    /// <summary>Refreshes recent domain observations from memory.</summary>
    /// <param name="sender">Refresh button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnRefreshRecentClick(object sender, RoutedEventArgs arguments) => RefreshRecentRows();

    /// <summary>Clears in-memory recent domain observations.</summary>
    /// <param name="sender">Clear button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnClearRecentClick(object sender, RoutedEventArgs arguments)
    {
        DomainRouter.ClearRecentDomains();
        RefreshRecentRows();
    }

    /// <summary>Closes the modal editor window.</summary>
    /// <param name="sender">Close button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnCloseClick(object sender, RoutedEventArgs arguments) => Close();

    /// <summary>Commits updated <see cref="WebsiteFilters"/> safely and refreshes the window.</summary>
    /// <param name="nextFilters">Updated website filter snapshot.</param>
    void CommitFilters(WebsiteFilters nextFilters)
    {
        OperationResult<bool> result = RunSafely(() => Settings.Set(SettingDefinitions.WebsiteFilters, nextFilters), operationName: nameof(CommitFilters));
        if (!result.Succeeded)
        {
            Log("Saving website filters failed", result.Error, isRun: IsLogEnabled);
            MessageBox.Show(this, Strings.ErrorActionFailed, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
        }

        RefreshAll();
    }

    /// <summary>Data-bound model representing one saved <see cref="WebsiteRule"/> row.</summary>
    /// <param name="domain">Normalized domain or IP literal.</param>
    /// <param name="includeSubdomains">Whether subdomains match.</param>
    /// <param name="action">Assigned routing action.</param>
    /// <param name="scopeOptions">Localized scope dropdown options.</param>
    /// <param name="actionOptions">Localized action dropdown options.</param>
    /// <param name="removeText">Localized remove button label.</param>
    public sealed class SavedRuleRow(
        string domain,
        bool includeSubdomains,
        WebsiteAction action,
        IReadOnlyList<SelectionOption<bool>> scopeOptions,
        IReadOnlyList<SelectionOption<WebsiteAction>> actionOptions,
        string removeText)
    {
        /// <summary>Normalized rule domain or IP literal.</summary>
        public string Domain { get; } = domain;

        /// <summary>Whether subdomains match this rule.</summary>
        public bool IncludeSubdomains { get; set; } = includeSubdomains;

        /// <summary>Routing action assigned to this rule.</summary>
        public WebsiteAction Action { get; set; } = action;

        /// <summary>Localized scope dropdown items.</summary>
        public IReadOnlyList<SelectionOption<bool>> ScopeOptions { get; } = scopeOptions;

        /// <summary>Localized action dropdown items.</summary>
        public IReadOnlyList<SelectionOption<WebsiteAction>> ActionOptions { get; } = actionOptions;

        /// <summary>Localized remove button caption.</summary>
        public string RemoveText { get; } = removeText;
    }

    /// <summary>Data-bound model representing one recently observed domain row.</summary>
    /// <param name="domain">Observed hostname.</param>
    /// <param name="routeLabel">Localized label for the last applied route.</param>
    /// <param name="addText">Localized button caption.</param>
    /// <param name="canAdd">Whether the domain can currently be added.</param>
    public sealed class RecentDomainRow(string domain, string routeLabel, string addText, bool canAdd)
    {
        /// <summary>Observed lowercase hostname.</summary>
        public string Domain { get; } = domain;

        /// <summary>Localized last applied route caption.</summary>
        public string RouteLabel { get; } = routeLabel;

        /// <summary>Localized Add / Already listed caption.</summary>
        public string AddText { get; } = addText;

        /// <summary>Whether the Add button is enabled.</summary>
        public bool CanAdd { get; } = canAdd;
    }
}
