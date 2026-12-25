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

    static string FormatCount(int count) => count == 0
        ? Strings.ListCountNone
        : string.Format(CultureInfo.CurrentCulture, Strings.ListCountFormat, count);

    void OnWhiteToggleClick(object sender, RoutedEventArgs arguments) =>
        SetMode(WhiteToggle.IsChecked == true, ProgramListMode.Whitelist);

    void OnBlackToggleClick(object sender, RoutedEventArgs arguments) =>
        SetMode(BlackToggle.IsChecked == true, ProgramListMode.Blacklist);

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

    void OnWhiteEditClick(object sender, RoutedEventArgs arguments) => EditList(isWhitelist: true);

    void OnBlackEditClick(object sender, RoutedEventArgs arguments) => EditList(isWhitelist: false);

    void EditList(bool isWhitelist)
    {
        if (Lists is null || Texts is null)
        {
            return;
        }

        ProgramLists baseline = Lists;
        string title = isWhitelist ? Texts.WhiteWindowTitle : Texts.BlackWindowTitle;
        string hint = isWhitelist ? Texts.WhiteWindowHint : Texts.BlackWindowHint;
        IEnumerable<string> currentEntries = isWhitelist ? baseline.Whitelist : baseline.Blacklist;

        List<string>? edited = ShowEditorDialog(title, hint, currentEntries);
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
    }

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

    List<string>? ShowEditorDialog(string title, string hint, IEnumerable<string> entries)
    {
        var window = new ProgramListWindow(title, hint, entries)
        {
            Owner = Window.GetWindow(this)
        };

        window.ShowDialog();
        return window.Changed ? window.Entries.ToList() : null;
    }

    #endregion
}
