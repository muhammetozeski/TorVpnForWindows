using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Displays and edits a whitelist/blacklist pair of program rules where turning one switch on
/// disables the other, while both switches may remain off.
/// </summary>
public partial class ProgramListsCard : UserControl
{
    const bool IsLogEnabled = true;

    ProgramLists? Lists;
    CardTexts? Texts;

    /// <summary>Initializes the card XAML layout.</summary>
    public ProgramListsCard() => InitializeComponent();

    /// <summary>Raised after the active list mode or stored executable entries change.</summary>
    public event Action<ProgramLists>? ListsChanged;

    /// <summary>Localized display texts bound to this card and its child editor windows.</summary>
    /// <param name="Title">Card heading text.</param>
    /// <param name="Hint">Explanatory card subtitle.</param>
    /// <param name="WhiteWindowTitle">Modal editor title for the whitelist.</param>
    /// <param name="WhiteWindowHint">Modal editor description for the whitelist.</param>
    /// <param name="BlackWindowTitle">Modal editor title for the blacklist.</param>
    /// <param name="BlackWindowHint">Modal editor description for the blacklist.</param>
    public sealed record CardTexts(
        string Title,
        string Hint,
        string WhiteWindowTitle,
        string WhiteWindowHint,
        string BlackWindowTitle,
        string BlackWindowHint);

    #region Public Operations

    /// <summary>Binds a <see cref="ProgramLists"/> snapshot to the toggle switches and counters.</summary>
    /// <param name="lists">Program list rules to display.</param>
    public void Bind(ProgramLists lists)
    {
        Lists = lists;
        Render();
    }

    /// <summary>Applies localized headings, labels, buttons, and tooltips to the card.</summary>
    /// <param name="texts">Localized strings for this card instance.</param>
    public void ApplyTexts(CardTexts texts)
    {
        Texts = texts;

        TitleText.Text = texts.Title;
        HintText.Text = texts.Hint;
        WhiteLabel.Text = Strings.ListWhite;
        BlackLabel.Text = Strings.ListBlack;
        WhiteEditButton.Content = Strings.ListEdit;
        BlackEditButton.Content = Strings.ListEdit;
        WhiteResetButton.ToolTip = Strings.ListResetEntries;
        BlackResetButton.ToolTip = Strings.ListResetEntries;
        ModeResetButton.ToolTip = Strings.ListResetMode;

        Render();
    }

    #endregion

    #region Event Handlers and Rendering

    /// <summary>Synchronizes the whitelist/blacklist switches and entry count labels with <see cref="Lists"/>.</summary>
    void Render()
    {
        if (Lists is null)
        {
            return;
        }

        WhiteToggle.IsChecked = Lists.Mode == ProgramListMode.Whitelist;
        BlackToggle.IsChecked = Lists.Mode == ProgramListMode.Blacklist;
        WhiteCount.Text = FormatCount(Lists.Whitelist.Length);
        BlackCount.Text = FormatCount(Lists.Blacklist.Length);
    }

    /// <summary>Formats an executable entry count using localized empty/count strings.</summary>
    /// <param name="count">Number of stored executable paths.</param>
    /// <returns>Localized entry count caption.</returns>
    static string FormatCount(int count) => count == 0
        ? Strings.ListCountNone
        : string.Format(CultureInfo.CurrentCulture, Strings.ListCountFormat, count);

    /// <summary>Toggles <see cref="ProgramListMode.Whitelist"/> on or off when the whitelist switch is clicked.</summary>
    /// <param name="sender">Whitelist checkbox switch.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnWhiteToggleClick(object sender, RoutedEventArgs arguments) =>
        SetMode(WhiteToggle.IsChecked == true, ProgramListMode.Whitelist);

    /// <summary>Toggles <see cref="ProgramListMode.Blacklist"/> on or off when the blacklist switch is clicked.</summary>
    /// <param name="sender">Blacklist checkbox switch.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnBlackToggleClick(object sender, RoutedEventArgs arguments) =>
        SetMode(BlackToggle.IsChecked == true, ProgramListMode.Blacklist);

    /// <summary>Applies a mutually exclusive <see cref="ProgramListMode"/> transition and raises <see cref="ListsChanged"/>.</summary>
    /// <param name="enabled">Whether <paramref name="mode"/> was switched on.</param>
    /// <param name="mode">Target list mode controlled by the switch.</param>
    void SetMode(bool enabled, ProgramListMode mode)
    {
        if (Lists is null)
        {
            return;
        }

        ProgramListMode nextMode = enabled
            ? mode
            : Lists.Mode == mode ? ProgramListMode.Off : Lists.Mode;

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

    /// <summary>Opens the modal executable editor for the whitelist.</summary>
    /// <param name="sender">Clicked whitelist Edit button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnWhiteEditClick(object sender, RoutedEventArgs arguments) => EditList(isWhitelist: true);

    /// <summary>Opens the modal executable editor for the blacklist.</summary>
    /// <param name="sender">Clicked blacklist Edit button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
    void OnBlackEditClick(object sender, RoutedEventArgs arguments) => EditList(isWhitelist: false);

    /// <summary>Shows <see cref="ProgramListWindow"/> for the selected list and publishes updated entries if unchanged externally.</summary>
    /// <param name="isWhitelist"><c>true</c> to edit <see cref="ProgramLists.Whitelist"/>; <c>false</c> for <see cref="ProgramLists.Blacklist"/>.</param>
    void EditList(bool isWhitelist) =>
        RunSafely(() =>
        {
            if (Lists is null || Texts is null)
            {
                return;
            }

            ProgramLists baseline = Lists;
            IEnumerable<string> currentEntries = isWhitelist ? baseline.Whitelist : baseline.Blacklist;
            (string Title, string Hint) ResolveWindowHeader() => Texts is { } activeTexts
                ? isWhitelist
                    ? (activeTexts.WhiteWindowTitle, activeTexts.WhiteWindowHint)
                    : (activeTexts.BlackWindowTitle, activeTexts.BlackWindowHint)
                : (string.Empty, string.Empty);

            (string initialTitle, string initialHint) = ResolveWindowHeader();
            List<string>? edited = ShowEditorDialog(initialTitle, initialHint, currentEntries, ResolveWindowHeader);
            if (edited is null || !ReferenceEquals(Lists, baseline))
            {
                return;
            }

            Lists = isWhitelist
                ? baseline with { Whitelist = [.. edited] }
                : baseline with { Blacklist = [.. edited] };
            Log($"UI action: {(isWhitelist ? "whitelist" : "blacklist")} updated ({edited.Count} entries)", isRun: IsLogEnabled);
            Render();
            ListsChanged?.Invoke(Lists);
        }, operationName: nameof(EditList));

    /// <summary>Clears all stored executable paths from either the whitelist or blacklist row whose reset button was clicked.</summary>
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
            ? Lists with { Whitelist = [] }
            : Lists with { Blacklist = [] };

        Log($"UI action: cleared {(isWhitelist ? "whitelist" : "blacklist")} entries", isRun: IsLogEnabled);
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

    /// <summary>Displays a modal <see cref="ProgramListWindow"/> parented to the hosting window and returns modified entries when changed.</summary>
    /// <param name="title">Initial localized dialog title.</param>
    /// <param name="hint">Initial localized dialog description.</param>
    /// <param name="entries">Current executable paths to populate.</param>
    /// <param name="headerProvider">Callback returning refreshed localized title and description on live language changes.</param>
    /// <returns>Updated executable path list when edited; otherwise <c>null</c>.</returns>
    List<string>? ShowEditorDialog(
        string title,
        string hint,
        IEnumerable<string> entries,
        Func<(string Title, string Description)> headerProvider)
    {
        var window = new ProgramListWindow(title, hint, entries, headerProvider)
        {
            Owner = Window.GetWindow(this)
        };

        window.ShowDialog();
        return window.Changed ? window.Entries.ToList() : null;
    }

    #endregion
}
