using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Displays and edits a whitelist/blacklist pair of program and website rules where each switch
/// can be toggled independently (allowing both off, either one on, or both on simultaneously).
/// </summary>
public partial class ProgramListsCard : UserControl
{
    const bool IsLogEnabled = true;

    ProgramLists? Lists;

    /// <summary>Initializes the card XAML layout.</summary>
    public ProgramListsCard() => InitializeComponent();

    /// <summary>Raised after the active list mode or stored rules change.</summary>
    public event Action<ProgramLists>? ListsChanged;

    /// <summary>Raised when the user clicks Edit on either row (<c>true</c> for whitelist, <c>false</c> for blacklist).</summary>
    public event Action<bool>? EditRequested;

    /// <summary>Localized display texts and per-control tooltips bound to this card.</summary>
    /// <param name="Title">Card heading text.</param>
    /// <param name="Hint">Explanatory card subtitle.</param>
    /// <param name="WhiteEditTooltip">Tooltip explaining what editing the whitelist opens.</param>
    /// <param name="WhiteToggleTooltip">Tooltip explaining the concrete effect of enabling the whitelist switch.</param>
    /// <param name="WhiteResetTooltip">Tooltip explaining what resetting whitelist entries clears.</param>
    /// <param name="BlackEditTooltip">Tooltip explaining what editing the blacklist opens.</param>
    /// <param name="BlackToggleTooltip">Tooltip explaining the concrete effect of enabling the blacklist switch.</param>
    /// <param name="BlackResetTooltip">Tooltip explaining what resetting blacklist entries clears.</param>
    /// <param name="ModeResetTooltip">Tooltip explaining what resetting both switches does while preserving entries.</param>
    public sealed record CardTexts(
        string Title,
        string Hint,
        string WhiteEditTooltip,
        string WhiteToggleTooltip,
        string WhiteResetTooltip,
        string BlackEditTooltip,
        string BlackToggleTooltip,
        string BlackResetTooltip,
        string ModeResetTooltip);

    #region Public Operations

    /// <summary>Binds a <see cref="ProgramLists"/> snapshot to the toggle switches and counters.</summary>
    /// <param name="lists">Program and website list rules to display.</param>
    public void Bind(ProgramLists lists)
    {
        Lists = lists;
        Render();
    }

    /// <summary>Applies localized headings, labels, buttons, and tooltips to the card.</summary>
    /// <param name="texts">Localized strings for this card instance.</param>
    public void ApplyTexts(CardTexts texts)
    {
        TitleText.Text = texts.Title;
        HintText.Text = texts.Hint;
        WhiteLabel.Text = Strings.ListWhite;
        BlackLabel.Text = Strings.ListBlack;
        WhiteEditButton.Content = Strings.ListEdit;
        BlackEditButton.Content = Strings.ListEdit;
        WhiteEditButton.ToolTip = texts.WhiteEditTooltip;
        BlackEditButton.ToolTip = texts.BlackEditTooltip;
        WhiteToggle.ToolTip = texts.WhiteToggleTooltip;
        BlackToggle.ToolTip = texts.BlackToggleTooltip;
        WhiteLabel.ToolTip = texts.WhiteToggleTooltip;
        BlackLabel.ToolTip = texts.BlackToggleTooltip;
        WhiteResetButton.ToolTip = texts.WhiteResetTooltip;
        BlackResetButton.ToolTip = texts.BlackResetTooltip;
        ModeResetButton.ToolTip = texts.ModeResetTooltip;

        Render();
    }

    #endregion

    #region Event Handlers and Rendering

    /// <summary>Synchronizes the independent whitelist/blacklist switches and entry count labels with <see cref="Lists"/>.</summary>
    void Render()
    {
        if (Lists is null)
        {
            return;
        }

        WhiteToggle.IsChecked = Lists.WhitelistEnabled;
        BlackToggle.IsChecked = Lists.BlacklistEnabled;
        WhiteCount.Text = FormatCounts(Lists.Whitelist.Length, Lists.WebsiteWhitelist.Length);
        BlackCount.Text = FormatCounts(Lists.Blacklist.Length, Lists.WebsiteBlacklist.Length);
    }

    /// <summary>Formats combined program and website entry counts using localized strings.</summary>
    /// <param name="programCount">Number of stored executable paths.</param>
    /// <param name="websiteCount">Number of stored website/domain rules.</param>
    /// <returns>Localized entry count caption.</returns>
    static string FormatCounts(int programCount, int websiteCount) => (programCount, websiteCount) switch
    {
        (0, 0) => Strings.ListCountEmpty,
        (> 0, 0) => string.Format(CultureInfo.CurrentCulture, Strings.ListCountFormat, programCount),
        (0, > 0) => string.Format(CultureInfo.CurrentCulture, Strings.ListCountWebsitesFormat, websiteCount),
        _ => string.Format(CultureInfo.CurrentCulture, Strings.ListCountBothFormat, programCount, websiteCount)
    };

    /// <summary>Toggles whitelist enforcement independently while preserving the blacklist switch state.</summary>
    /// <param name="sender">Whitelist checkbox switch.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnWhiteToggleClick(object sender, RoutedEventArgs arguments) =>
        SetMode(WhiteToggle.IsChecked == true, Lists?.BlacklistEnabled == true);

    /// <summary>Toggles blacklist enforcement independently while preserving the whitelist switch state.</summary>
    /// <param name="sender">Blacklist checkbox switch.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnBlackToggleClick(object sender, RoutedEventArgs arguments) =>
        SetMode(Lists?.WhitelistEnabled == true, BlackToggle.IsChecked == true);

    /// <summary>Composes the updated <see cref="ProgramListMode"/> from both switch states and raises <see cref="ListsChanged"/>.</summary>
    /// <param name="whitelistEnabled">Whether the whitelist switch is enabled.</param>
    /// <param name="blacklistEnabled">Whether the blacklist switch is enabled.</param>
    void SetMode(bool whitelistEnabled, bool blacklistEnabled)
    {
        if (Lists is null)
        {
            return;
        }

        ProgramListMode nextMode = ProgramLists.ComposeMode(whitelistEnabled, blacklistEnabled);
        if (nextMode == Lists.Mode)
        {
            Render();
            return;
        }

        Lists = Lists with { Mode = nextMode };
        Log($"UI action: program list mode changed to {nextMode}", isRun: IsLogEnabled);
        Render();
        ListsChanged?.Invoke(Lists);
    }

    /// <summary>Requests opening the unified filter editor on this card's whitelist.</summary>
    /// <param name="sender">Clicked whitelist Edit button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnWhiteEditClick(object sender, RoutedEventArgs arguments) => EditRequested?.Invoke(true);

    /// <summary>Requests opening the unified filter editor on this card's blacklist.</summary>
    /// <param name="sender">Clicked blacklist Edit button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnBlackEditClick(object sender, RoutedEventArgs arguments) => EditRequested?.Invoke(false);

    /// <summary>Clears stored program and website rules from either the whitelist or blacklist row whose reset button was clicked.</summary>
    /// <param name="sender">Clicked entry-list reset button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnResetEntriesClick(object sender, RoutedEventArgs arguments)
    {
        if (Lists is null || !IsEnabled)
        {
            return;
        }

        bool isWhitelist = ReferenceEquals(sender, WhiteResetButton);
        Lists = isWhitelist
            ? Lists with { Whitelist = [], WebsiteWhitelist = [] }
            : Lists with { Blacklist = [], WebsiteBlacklist = [] };

        Log($"UI action: cleared {(isWhitelist ? "whitelist" : "blacklist")} program and website entries", isRun: IsLogEnabled);
        Render();
        ListsChanged?.Invoke(Lists);
    }

    /// <summary>Resets <see cref="ProgramLists.Mode"/> to <see cref="ProgramListMode.Off"/> while keeping stored entries intact.</summary>
    /// <param name="sender">Clicked mode reset button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnResetModeClick(object sender, RoutedEventArgs arguments)
    {
        if (Lists is null || !IsEnabled)
        {
            return;
        }

        Lists = Lists with { Mode = ProgramListMode.Off };
        Log("UI action: reset program list mode to Off", isRun: IsLogEnabled);
        Render();
        ListsChanged?.Invoke(Lists);
    }

    #endregion
}
