using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Lazy-loaded Advanced Settings panel. Discovers <see cref="ShowInUIAttribute"/> members and builds
/// their controls only when the user first clicks to expand it.
/// </summary>
public partial class AdvancedSettingsCard : UserControl
{
    const bool IsLogEnabled = true;
    const string MonoFontResourceKey = "MonoFont";
    const string MutedStyleResourceKey = "Muted";
    const string SectionHeaderStyleResourceKey = "SectionHeader";
    const string SwitchStyleResourceKey = "Switch";
    const string ResetButtonStyleResourceKey = "SettingResetButton";
    const double KeyBlockOpacity = 0.78;
    const double ResetDisabledOpacity = 0.22;
    const double EnumComboWidth = 128;
    const double EnumComboHeight = 27;
    const double WideTextBoxWidth = 156;
    const double NumericTextBoxWidth = 72;
    const int TooltipLengthThreshold = 18;

    readonly List<SectionBlock> Sections = [];
    readonly List<RowBinding> Rows = [];
    SettingsValues Values = SettingDefinitions.Defaults;
    bool IsEditable = true;
    bool IsExpanded;
    bool IsBuilt;
    bool IsBinding;

    /// <summary>Raised when the user submits a validated value for an advanced setting.</summary>
    public event Action<ShowInUIEntry, object>? ValueSubmitted;

    /// <summary>Raised when the user resets a single advanced setting to its code default.</summary>
    public event Action<ShowInUIEntry>? ValueReset;

    /// <summary>Raised when the user resets every advanced override on the active profile.</summary>
    public event Action? ResetAllRequested;

    /// <summary>Initializes the Advanced Settings card XAML layout.</summary>
    public AdvancedSettingsCard() => InitializeComponent();

    #region Public Operations

    /// <summary>Applies localized headings, placeholders, tooltips, and section labels.</summary>
    public void ApplyStrings()
    {
        TitleText.Text = Strings.AdvancedCardTitle;
        HintText.Text = Strings.AdvancedCardHint;
        ResetAllButton.Content = Strings.AdvancedResetAll;
        SearchPlaceholder.Text = Strings.AdvancedSearchPlaceholder;
        EmptyMatchText.Text = Strings.AdvancedNoMatch;

        UpdateHeaderIndicators();

        if (!IsBuilt)
        {
            return;
        }

        foreach (SectionBlock section in Sections)
        {
            section.Header.Text = SectionTitle(section.Section);
        }

        foreach (RowBinding row in Rows)
        {
            row.TitleBlock.Text = row.Entry.DisplayTitle;
            row.UnitBlock.Text = row.Entry.UnitLabel;
            row.ResetButton.ToolTip = Strings.SettingReset;
            UpdateRowTooltip(row);
        }

        ApplySearchFilter();
    }

    /// <summary>Binds the active profile's advanced overrides and editability state.</summary>
    /// <param name="values">Current resolved profile settings.</param>
    /// <param name="isEditable">Whether the active profile allows editing.</param>
    public void Bind(SettingsValues values, bool isEditable)
    {
        Values = values;
        IsEditable = isEditable;
        UpdateHeaderIndicators();

        if (!IsBuilt)
        {
            return;
        }

        RefreshRowValues();
    }

    /// <summary>Commits any uncommitted text-box edits across all rendered advanced rows.</summary>
    public void FlushPendingEdits()
    {
        if (!IsBuilt || IsBinding || !IsEditable)
        {
            return;
        }

        foreach (RowBinding row in Rows)
        {
            if (row.Editor is TextBox textBox)
            {
                CommitTextBox(row.Entry, textBox);
            }
        }
    }

    #endregion

    #region Layout Construction and Binding

    void UpdateHeaderIndicators()
    {
        ChevronText.Text = IsExpanded ? "\u25BE" : "\u25B8";

        int modifiedCount = Values.Advanced.Count;
        if (modifiedCount > 0)
        {
            ModifiedBadgeText.Text = string.Format(
                CultureInfo.CurrentCulture,
                Strings.AdvancedModifiedCountFormat,
                modifiedCount);
            ModifiedBadge.Visibility = Visibility.Visible;
            ResetAllButton.Visibility = IsEditable ? Visibility.Visible : Visibility.Collapsed;
            ResetAllButton.IsEnabled = IsEditable;
        }
        else
        {
            ModifiedBadge.Visibility = Visibility.Collapsed;
            ResetAllButton.Visibility = Visibility.Collapsed;
        }
    }

    void BuildReflectedControls()
    {
        if (IsBuilt)
        {
            return;
        }

        IsBuilt = true;
        SectionsPanel.Children.Clear();
        Sections.Clear();
        Rows.Clear();

        var monoFont = (FontFamily)FindResource(MonoFontResourceKey);
        var mutedStyle = (Style)FindResource(MutedStyleResourceKey);
        var sectionHeaderStyle = (Style)FindResource(SectionHeaderStyleResourceKey);
        var switchStyle = (Style)FindResource(SwitchStyleResourceKey);
        var resetButtonStyle = (Style)FindResource(ResetButtonStyleResourceKey);

        IEnumerable<IGrouping<AdvancedSection, ShowInUIEntry>> entriesBySection = ShowInUIRegistry.Entries
            .GroupBy(static entry => entry.Section)
            .OrderBy(static group => group.Key);

        bool firstSection = true;
        foreach (IGrouping<AdvancedSection, ShowInUIEntry> group in entriesBySection)
        {
            var header = new TextBlock
            {
                Style = sectionHeaderStyle,
                Text = SectionTitle(group.Key),
                Margin = firstSection ? new Thickness(0, 4, 0, 8) : new Thickness(0, 14, 0, 8)
            };
            firstSection = false;

            var container = new StackPanel();
            SectionsPanel.Children.Add(header);
            SectionsPanel.Children.Add(container);

            var sectionBlock = new SectionBlock(group.Key, header, container);
            Sections.Add(sectionBlock);

            foreach (ShowInUIEntry entry in group)
            {
                RowBinding row = BuildRow(entry, monoFont, mutedStyle, switchStyle, resetButtonStyle);
                container.Children.Add(row.RowBorder);
                sectionBlock.Rows.Add(row);
                Rows.Add(row);
            }
        }
    }

    RowBinding BuildRow(
        ShowInUIEntry entry,
        FontFamily monoFont,
        Style mutedStyle,
        Style switchStyle,
        Style resetButtonStyle)
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var labelStack = new StackPanel
        {
            Margin = new Thickness(0, 0, 10, 0),
            VerticalAlignment = VerticalAlignment.Center
        };
        var titleBlock = new TextBlock
        {
            Text = entry.DisplayTitle,
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap
        };
        var keyBlock = new TextBlock
        {
            Text = entry.Key,
            FontFamily = monoFont,
            FontSize = 10,
            Style = mutedStyle,
            Opacity = KeyBlockOpacity,
            Margin = new Thickness(0, 1, 0, 0),
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        labelStack.Children.Add(titleBlock);
        labelStack.Children.Add(keyBlock);
        Grid.SetColumn(labelStack, 0);
        grid.Children.Add(labelStack);

        FrameworkElement editor = CreateEditorControl(entry, monoFont, switchStyle);
        Grid.SetColumn(editor, 1);
        grid.Children.Add(editor);

        var unitBlock = new TextBlock
        {
            Text = entry.UnitLabel,
            Style = mutedStyle,
            FontSize = 11,
            MinWidth = 28,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(5, 0, 0, 0)
        };
        Grid.SetColumn(unitBlock, 2);
        grid.Children.Add(unitBlock);

        var resetButton = new Button
        {
            Style = resetButtonStyle,
            Padding = new Thickness(6, 2, 6, 2),
            FontSize = 14,
            Margin = new Thickness(4, 0, 0, 0),
            ToolTip = Strings.SettingReset
        };
        resetButton.Click += (_, _) =>
        {
            if (IsBinding || !IsEditable)
            {
                return;
            }

            Log(
                $"UI action: Advanced setting reset {entry.Key} -> default ({entry.FormatValue(entry.CodeDefault)})",
                isRun: IsLogEnabled);
            ValueReset?.Invoke(entry);
        };
        Grid.SetColumn(resetButton, 3);
        grid.Children.Add(resetButton);

        var rowBorder = new Border
        {
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(8, 5, 6, 5),
            Margin = new Thickness(0, 0, 0, 4),
            BorderThickness = new Thickness(1),
            BorderBrush = Brushes.Transparent,
            Background = Brushes.Transparent,
            Child = grid
        };

        var binding = new RowBinding(entry, rowBorder, titleBlock, keyBlock, unitBlock, editor, resetButton);
        UpdateRowTooltip(binding);
        return binding;
    }

    FrameworkElement CreateEditorControl(ShowInUIEntry entry, FontFamily monoFont, Style switchStyle)
    {
        if (entry.ValueType == typeof(bool))
        {
            var toggle = new CheckBox
            {
                Style = switchStyle,
                VerticalAlignment = VerticalAlignment.Center
            };
            toggle.Click += (_, _) =>
            {
                if (IsBinding || !IsEditable)
                {
                    return;
                }

                bool nextValue = toggle.IsChecked == true;
                Log($"UI action: Advanced setting toggled {entry.Key} = {nextValue}", isRun: IsLogEnabled);
                ValueSubmitted?.Invoke(entry, nextValue);
            };
            return toggle;
        }

        if (entry.ValueType.IsEnum)
        {
            List<SelectionOption<object>> options = Enum.GetValues(entry.ValueType)
                .Cast<object>()
                .Select(static enumValue => new SelectionOption<object>(enumValue, enumValue.ToString() ?? string.Empty))
                .ToList();
            var combo = new ComboBox
            {
                ItemsSource = options,
                DisplayMemberPath = nameof(SelectionOption<object>.Label),
                Width = EnumComboWidth,
                Height = EnumComboHeight,
                VerticalAlignment = VerticalAlignment.Center
            };
            combo.SelectionChanged += (_, _) =>
            {
                if (IsBinding || !IsEditable || combo.SelectedItem is not SelectionOption<object> picked)
                {
                    return;
                }

                object current = Values.Advanced.GetEffectiveValue(entry);
                if (entry.ValuesEqual(picked.Value, current))
                {
                    return;
                }

                Log($"UI action: Advanced setting selected {entry.Key} = {picked.Label}", isRun: IsLogEnabled);
                ValueSubmitted?.Invoke(entry, picked.Value);
            };
            return combo;
        }

        bool isWideText = entry.ValueType == typeof(string) || entry.IsArray;
        var textBox = new TextBox
        {
            Width = isWideText ? WideTextBoxWidth : NumericTextBoxWidth,
            Padding = new Thickness(6, 3, 6, 3),
            FontFamily = monoFont,
            FontSize = isWideText ? 11 : 11.5,
            HorizontalContentAlignment = isWideText ? HorizontalAlignment.Left : HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center
        };

        textBox.LostFocus += (_, _) => CommitTextBox(entry, textBox);
        textBox.KeyDown += (_, arguments) =>
        {
            if (arguments.Key == Key.Enter)
            {
                CommitTextBox(entry, textBox);
                arguments.Handled = true;
            }
            else if (arguments.Key == Key.Escape)
            {
                IsBinding = true;
                try
                {
                    object current = Values.Advanced.GetEffectiveValue(entry);
                    textBox.Text = entry.FormatValue(current);
                }
                finally
                {
                    IsBinding = false;
                }

                arguments.Handled = true;
            }
        };

        return textBox;
    }

    void CommitTextBox(ShowInUIEntry entry, TextBox textBox)
    {
        if (IsBinding || !IsEditable)
        {
            return;
        }

        object current = Values.Advanced.GetEffectiveValue(entry);
        if (!entry.TryParseInput(textBox.Text, out object parsed))
        {
            IsBinding = true;
            try
            {
                textBox.Text = entry.FormatValue(current);
            }
            finally
            {
                IsBinding = false;
            }

            return;
        }

        IsBinding = true;
        try
        {
            textBox.Text = entry.FormatValue(parsed);
            textBox.ToolTip = textBox.Text;
        }
        finally
        {
            IsBinding = false;
        }

        if (entry.ValuesEqual(parsed, current))
        {
            return;
        }

        Log(
            $"UI action: Advanced setting edited {entry.Key}: {entry.FormatValue(current)} -> {entry.FormatValue(parsed)}",
            isRun: IsLogEnabled);
        ValueSubmitted?.Invoke(entry, parsed);
    }

    void RefreshRowValues()
    {
        IsBinding = true;
        try
        {
            foreach (RowBinding row in Rows)
            {
                ShowInUIEntry entry = row.Entry;
                object effective = Values.Advanced.GetEffectiveValue(entry);
                bool isOverridden = Values.Advanced.HasOverride(entry.Key);

                if (row.Editor is CheckBox toggle)
                {
                    toggle.IsChecked = effective is true;
                    toggle.IsEnabled = IsEditable;
                }
                else if (row.Editor is ComboBox combo && combo.ItemsSource is IEnumerable<SelectionOption<object>> options)
                {
                    combo.SelectedItem = options.FirstOrDefault(option => entry.ValuesEqual(option.Value, effective));
                    combo.IsEnabled = IsEditable;
                }
                else if (row.Editor is TextBox textBox)
                {
                    string formatted = entry.FormatValue(effective);
                    textBox.Text = formatted;
                    textBox.ToolTip = formatted.Length > TooltipLengthThreshold ? formatted : null;
                    textBox.IsEnabled = IsEditable;
                }

                row.RowBorder.Background = isOverridden ? UiTheme.ModifiedRowTintBrush : Brushes.Transparent;
                row.RowBorder.BorderBrush = isOverridden ? UiTheme.ModifiedRowBorderBrush : Brushes.Transparent;
                row.TitleBlock.FontWeight = isOverridden ? FontWeights.SemiBold : FontWeights.Normal;
                row.KeyBlock.Foreground = isOverridden ? UiTheme.AccentBrush : UiTheme.MutedBrush;

                bool canReset = IsEditable && isOverridden;
                row.ResetButton.IsEnabled = canReset;
                row.ResetButton.Opacity = canReset ? 1.0 : ResetDisabledOpacity;
            }
        }
        finally
        {
            IsBinding = false;
        }
    }

    static void UpdateRowTooltip(RowBinding row)
    {
        ShowInUIEntry entry = row.Entry;
        string unit = string.IsNullOrEmpty(entry.UnitLabel) ? string.Empty : " " + entry.UnitLabel;
        string defaultText = string.Format(
            CultureInfo.CurrentCulture,
            Strings.AdvancedDefaultTooltipFormat,
            entry.FormatValue(entry.CodeDefault) + unit);

        List<string> lines = [entry.Key, defaultText];
        if (!double.IsNaN(entry.Attribute.Min) && !double.IsNaN(entry.Attribute.Max))
        {
            lines.Add(string.Format(
                CultureInfo.CurrentCulture,
                Strings.AdvancedRangeTooltipFormat,
                entry.Attribute.Min.ToString("0.###", CultureInfo.InvariantCulture) + unit,
                entry.Attribute.Max.ToString("0.###", CultureInfo.InvariantCulture) + unit));
        }

        row.RowBorder.ToolTip = string.Join(Environment.NewLine, lines);
    }

    #endregion

    #region Event Handlers and Search

    void OnHeaderMouseUp(object sender, MouseButtonEventArgs arguments)
    {
        if (arguments.OriginalSource is DependencyObject source && IsInsideButton(source))
        {
            return;
        }

        if (IsExpanded)
        {
            FlushPendingEdits();
        }

        IsExpanded = !IsExpanded;
        if (IsExpanded && !IsBuilt)
        {
            BuildReflectedControls();
        }

        BodyPanel.Visibility = IsExpanded ? Visibility.Visible : Visibility.Collapsed;
        UpdateHeaderIndicators();

        if (IsExpanded)
        {
            RefreshRowValues();
        }

        Log(
            $"UI action: AdvancedSettingsCard {(IsExpanded ? "expanded" : "collapsed")} (entries={Rows.Count}, overrides={Values.Advanced.Count})",
            isRun: IsLogEnabled);
    }

    static bool IsInsideButton(DependencyObject? node)
    {
        while (node is not null)
        {
            if (node is ButtonBase)
            {
                return true;
            }

            node = VisualTreeHelper.GetParent(node);
        }

        return false;
    }

    void OnResetAllClick(object sender, RoutedEventArgs arguments)
    {
        arguments.Handled = true;
        if (!IsEditable || Values.Advanced.IsEmpty)
        {
            return;
        }

        Log($"UI action: AdvancedSettingsCard ResetAll clicked (clearing {Values.Advanced.Count} override(s))", isRun: IsLogEnabled);
        ResetAllRequested?.Invoke();
    }

    void OnSearchTextChanged(object sender, TextChangedEventArgs arguments)
    {
        bool hasText = SearchBox.Text.Length > 0;
        SearchPlaceholder.Visibility = hasText ? Visibility.Collapsed : Visibility.Visible;
        ClearSearchButton.Visibility = hasText ? Visibility.Visible : Visibility.Collapsed;
        ApplySearchFilter();
    }

    void OnSearchKeyDown(object sender, KeyEventArgs arguments)
    {
        if (arguments.Key == Key.Escape && SearchBox.Text.Length > 0)
        {
            SearchBox.Clear();
            arguments.Handled = true;
        }
    }

    void OnClearSearchClick(object sender, RoutedEventArgs arguments)
    {
        SearchBox.Clear();
        SearchBox.Focus();
    }

    void ApplySearchFilter()
    {
        if (!IsBuilt)
        {
            return;
        }

        string query = SearchBox.Text.Trim();
        bool anyVisible = false;

        foreach (SectionBlock section in Sections)
        {
            string sectionTitle = SectionTitle(section.Section);
            bool sectionMatches = query.Length > 0 &&
                sectionTitle.Contains(query, StringComparison.CurrentCultureIgnoreCase);
            int visibleInSection = 0;

            foreach (RowBinding row in section.Rows)
            {
                bool visible = query.Length == 0 ||
                    sectionMatches ||
                    row.Entry.DisplayTitle.Contains(query, StringComparison.CurrentCultureIgnoreCase) ||
                    row.Entry.Key.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    row.Entry.FallbackTitle.Contains(query, StringComparison.OrdinalIgnoreCase);

                row.RowBorder.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
                if (visible)
                {
                    visibleInSection++;
                }
            }

            bool showSection = visibleInSection > 0;
            section.Header.Visibility = showSection ? Visibility.Visible : Visibility.Collapsed;
            section.Container.Visibility = showSection ? Visibility.Visible : Visibility.Collapsed;
            if (showSection)
            {
                anyVisible = true;
            }
        }

        EmptyMatchText.Visibility = anyVisible ? Visibility.Collapsed : Visibility.Visible;
    }

    static string SectionTitle(AdvancedSection section) => section switch
    {
        AdvancedSection.ConnectionAndResilience => Strings.AdvancedSectionConnection,
        AdvancedSection.TorAndBridges => Strings.AdvancedSectionTor,
        AdvancedSection.TunnelAndDns => Strings.AdvancedSectionTunnel,
        _ => Strings.AdvancedSectionProcesses
    };

    #endregion

    sealed class SectionBlock(AdvancedSection section, TextBlock header, StackPanel container)
    {
        public readonly AdvancedSection Section = section;
        public readonly TextBlock Header = header;
        public readonly StackPanel Container = container;
        public readonly List<RowBinding> Rows = [];
    }

    sealed class RowBinding(
        ShowInUIEntry entry,
        Border rowBorder,
        TextBlock titleBlock,
        TextBlock keyBlock,
        TextBlock unitBlock,
        FrameworkElement editor,
        Button resetButton)
    {
        public readonly ShowInUIEntry Entry = entry;
        public readonly Border RowBorder = rowBorder;
        public readonly TextBlock TitleBlock = titleBlock;
        public readonly TextBlock KeyBlock = keyBlock;
        public readonly TextBlock UnitBlock = unitBlock;
        public readonly FrameworkElement Editor = editor;
        public readonly Button ResetButton = resetButton;
    }
}
