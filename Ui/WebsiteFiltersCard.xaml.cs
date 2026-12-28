using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Displays and toggles the active profile's website filtering rules, opens the full
/// <see cref="WebsiteListWindow"/> editor, and exposes the paired Chrome extension directory.
/// </summary>
public partial class WebsiteFiltersCard : UserControl
{
    const bool IsLogEnabled = true;

    WebsiteFilters? Filters;
    AppSettings? Settings;

    /// <summary>Initializes the card XAML layout.</summary>
    public WebsiteFiltersCard() => InitializeComponent();

    /// <summary>Raised when the master toggle or rule list is edited directly from this card.</summary>
    public event Action<WebsiteFilters>? FiltersChanged;

    /// <summary>Raised when the user asks to open and copy the Chrome extension folder path.</summary>
    public event Action? OpenExtensionRequested;

    /// <summary>Binds <paramref name="settings"/> so the card and modal editor observe live Chrome extension updates.</summary>
    /// <param name="settings">Shared profile settings owner.</param>
    public void Bind(AppSettings settings)
    {
        Settings = settings;
        Filters = settings.Values.WebsiteFilters;
        Render();
    }

    /// <summary>Applies localized captions, hints, and tooltips to all card controls.</summary>
    public void ApplyStrings()
    {
        TitleText.Text = Strings.SettingWebsiteFilters;
        HintText.Text = Strings.SettingWebsiteFiltersHint;
        EditButton.Content = Strings.ListEdit;
        ExtensionButton.Content = Strings.WebsiteExtensionButton;
        ExtensionHintText.Text = Strings.WebsiteExtensionHint;
        EnabledResetButton.ToolTip = Strings.WebsiteResetEnabled;
        ClearRulesButton.ToolTip = Strings.WebsiteResetRules;
        Render();
    }

    /// <summary>Updates the switch state, active/passive label, and rule count display.</summary>
    void Render()
    {
        if (Filters is null)
        {
            return;
        }

        EnabledToggle.IsChecked = Filters.Enabled;
        StatusLabel.Text = Filters.Enabled ? Strings.WebsiteStateActive : Strings.WebsiteStatePassive;
        CountText.Text = Filters.Rules.Length == 0
            ? Strings.WebsiteCountNone
            : string.Format(CultureInfo.CurrentCulture, Strings.WebsiteCountFormat, Filters.Rules.Length);
    }

    /// <summary>Commits the master active/passive switch change.</summary>
    /// <param name="sender">Toggle checkbox.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnEnabledToggleClick(object sender, RoutedEventArgs arguments)
    {
        if (Filters is null)
        {
            return;
        }

        bool enabled = EnabledToggle.IsChecked == true;
        if (enabled == Filters.Enabled)
        {
            return;
        }

        Filters = Filters with { Enabled = enabled };
        Log($"UI action: website filtering enabled={enabled}", isRun: IsLogEnabled);
        Render();
        FiltersChanged?.Invoke(Filters);
    }

    /// <summary>Resets <see cref="WebsiteFilters.Enabled"/> to its compiled default (<c>true</c>).</summary>
    /// <param name="sender">Reset button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnResetEnabledClick(object sender, RoutedEventArgs arguments)
    {
        if (Filters is null || !IsEnabled)
        {
            return;
        }

        Filters = Filters with { Enabled = WebsiteFilters.Default.Enabled };
        Log("UI action: reset website filtering toggle to default", isRun: IsLogEnabled);
        Render();
        FiltersChanged?.Invoke(Filters);
    }

    /// <summary>Clears every saved website rule while preserving the toggle and default preferences.</summary>
    /// <param name="sender">Clear rules reset button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnClearRulesClick(object sender, RoutedEventArgs arguments)
    {
        if (Filters is null || !IsEnabled)
        {
            return;
        }

        Filters = Filters with { Rules = [] };
        Log("UI action: cleared website filter rules", isRun: IsLogEnabled);
        Render();
        FiltersChanged?.Invoke(Filters);
    }

    /// <summary>Opens the live modal <see cref="WebsiteListWindow"/> editor.</summary>
    /// <param name="sender">Edit button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnEditClick(object sender, RoutedEventArgs arguments) =>
        RunSafely(() =>
        {
            if (Settings is null)
            {
                return;
            }

            var window = new WebsiteListWindow(Settings)
            {
                Owner = Window.GetWindow(this)
            };
            window.ShowDialog();
            Filters = Settings.Values.WebsiteFilters;
            Render();
        }, operationName: nameof(OnEditClick));

    /// <summary>Signals the hosting window to ensure, copy, and reveal the Chrome extension directory.</summary>
    /// <param name="sender">Extension button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnExtensionClick(object sender, RoutedEventArgs arguments) => OpenExtensionRequested?.Invoke();
}
