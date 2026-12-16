using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// One pair of program lists in the settings: a white list and a black list, each with its own
/// switch and its own entries. Turning one switch on turns the other off; both can be off.
/// </summary>
public partial class ProgramListsCard : UserControl
{
    private ProgramLists? _lists;
    private CardTexts? _texts;

    public ProgramListsCard() => InitializeComponent();

    /// <summary>Raised after the mode or the entries changed. The lists object already holds the change.</summary>
    public event Action<ProgramLists>? ListsChanged;

    /// <summary>The words this card shows. Kept apart from the lists so a language change can reapply them.</summary>
    public sealed record CardTexts(
        string Title,
        string Hint,
        string WhiteWindowTitle,
        string WhiteWindowHint,
        string BlackWindowTitle,
        string BlackWindowHint);

    public void Bind(ProgramLists lists)
    {
        _lists = lists;
        Render();
    }

    public void ApplyTexts(CardTexts texts)
    {
        _texts = texts;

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

    private void Render()
    {
        if (_lists is null)
        {
            return;
        }

        WhiteToggle.IsChecked = _lists.Mode == ProgramListMode.Whitelist;
        BlackToggle.IsChecked = _lists.Mode == ProgramListMode.Blacklist;
        WhiteCount.Text = CountText(_lists.Whitelist.Length);
        BlackCount.Text = CountText(_lists.Blacklist.Length);
    }

    private static string CountText(int count) => count == 0
        ? Strings.ListCountNone
        : string.Format(CultureInfo.CurrentCulture, Strings.ListCountFormat, count);

    private void OnWhiteToggleClick(object sender, RoutedEventArgs e) =>
        SetMode(WhiteToggle.IsChecked == true, ProgramListMode.Whitelist);

    private void OnBlackToggleClick(object sender, RoutedEventArgs e) =>
        SetMode(BlackToggle.IsChecked == true, ProgramListMode.Blacklist);

    private void SetMode(bool on, ProgramListMode mode)
    {
        if (_lists is null)
        {
            return;
        }

        var next = on ? mode : _lists.Mode == mode ? ProgramListMode.Off : _lists.Mode;

        if (next == _lists.Mode)
        {
            Render();
            return;
        }

        _lists = _lists with { Mode = next };
        Render();
        ListsChanged?.Invoke(_lists);
    }

    private void OnWhiteEditClick(object sender, RoutedEventArgs e)
    {
        if (_lists is null || _texts is null)
        {
            return;
        }

        var baseline = _lists;
        var edited = Edit(_texts.WhiteWindowTitle, _texts.WhiteWindowHint, baseline.Whitelist);
        if (edited is not null && ReferenceEquals(_lists, baseline))
        {
            _lists = baseline with { Whitelist = [.. edited] };
            Render();
            ListsChanged?.Invoke(_lists);
        }
    }

    private void OnBlackEditClick(object sender, RoutedEventArgs e)
    {
        if (_lists is null || _texts is null)
        {
            return;
        }

        var baseline = _lists;
        var edited = Edit(_texts.BlackWindowTitle, _texts.BlackWindowHint, baseline.Blacklist);
        if (edited is not null && ReferenceEquals(_lists, baseline))
        {
            _lists = baseline with { Blacklist = [.. edited] };
            Render();
            ListsChanged?.Invoke(_lists);
        }
    }

    /// <summary>Clears only the selected list; the mode and the other list remain unchanged.</summary>
    void OnResetEntriesClick(object sender, RoutedEventArgs e)
    {
        if (_lists is null || !IsEnabled)
        {
            return;
        }

        if (ReferenceEquals(sender, WhiteResetButton))
        {
            _lists = _lists with { Whitelist = [] };
        }
        else
        {
            _lists = _lists with { Blacklist = [] };
        }

        Render();
        ListsChanged?.Invoke(_lists);
    }

    /// <summary>Turns both list switches off without removing any saved program paths.</summary>
    void OnResetModeClick(object sender, RoutedEventArgs e)
    {
        if (_lists is null || !IsEnabled)
        {
            return;
        }

        _lists = _lists with { Mode = ProgramListMode.Off };
        Render();
        ListsChanged?.Invoke(_lists);
    }

    /// <summary>Opens the list editor and returns the new entries, or null when nothing changed.</summary>
    private List<string>? Edit(string title, string hint, IEnumerable<string> entries)
    {
        var window = new ProgramListWindow(title, hint, entries)
        {
            Owner = Window.GetWindow(this)
        };

        window.ShowDialog();

        return window.Changed ? window.Entries.ToList() : null;
    }
}
