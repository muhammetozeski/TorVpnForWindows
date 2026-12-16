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
    private const bool IsLogEnabled = true;

    private sealed record EnumOption(object Value, string Label)
    {
        public override string ToString() => Label;
    }

    private sealed class SectionBlock(AdvancedSection section, TextBlock header, StackPanel container)
    {
        public AdvancedSection Section { get; } = section;
        public TextBlock Header { get; } = header;
        public StackPanel Container { get; } = container;
        public List<RowBinding> Rows { get; } = [];
    }

    private sealed class RowBinding
    {
        public required ShowInUIEntry Entry { get; init; }
        public required Border RowBorder { get; init; }
        public required TextBlock TitleBlock { get; init; }
        public required TextBlock KeyBlock { get; init; }
        public required TextBlock UnitBlock { get; init; }
        public required FrameworkElement Editor { get; init; }
        public required Button ResetButton { get; init; }
    }

    private readonly List<SectionBlock> _sections = [];
    private readonly List<RowBinding> _rows = [];
    private SettingsValues _values = SettingDefinitions.Defaults;
    private bool _isEditable = true;
    private bool _expanded;
    private bool _built;
    private bool _binding;

    public event Action<ShowInUIEntry, object>? ValueSubmitted;
    public event Action<ShowInUIEntry>? ValueReset;
    public event Action? ResetAllRequested;

    public AdvancedSettingsCard()
    {
        InitializeComponent();
    }

    public void ApplyStrings()
    {
        TitleText.Text = Strings.AdvancedCardTitle;
        HintText.Text = Strings.AdvancedCardHint;
        ResetAllButton.Content = Strings.AdvancedResetAll;
        SearchPlaceholder.Text = Strings.AdvancedSearchPlaceholder;
        EmptyMatchText.Text = Strings.AdvancedNoMatch;

        UpdateHeaderIndicators();

        if (!_built)
        {
            return;
        }

        foreach (var section in _sections)
        {
            section.Header.Text = SectionTitle(section.Section);
        }

        foreach (var row in _rows)
        {
            row.TitleBlock.Text = row.Entry.DisplayTitle;
            row.UnitBlock.Text = row.Entry.UnitLabel;
            row.ResetButton.ToolTip = Strings.SettingReset;
            UpdateRowTooltip(row);
        }

        ApplySearchFilter();
    }

    public void Bind(SettingsValues values, bool isEditable)
    {
        _values = values;
        _isEditable = isEditable;
        UpdateHeaderIndicators();

        if (!_built)
        {
            return;
        }

        RefreshRowValues();
    }

    public void FlushPendingEdits()
    {
        if (!_built || _binding || !_isEditable)
        {
            return;
        }

        foreach (var row in _rows)
        {
            if (row.Editor is TextBox box)
            {
                CommitTextBox(row.Entry, box);
            }
        }
    }

    private void UpdateHeaderIndicators()
    {
        ChevronText.Text = _expanded ? "\u25BE" : "\u25B8";

        var modifiedCount = _values.Advanced.Count;
        if (modifiedCount > 0)
        {
            ModifiedBadgeText.Text = string.Format(CultureInfo.CurrentCulture, Strings.AdvancedModifiedCountFormat, modifiedCount);
            ModifiedBadge.Visibility = Visibility.Visible;
            ResetAllButton.Visibility = _isEditable ? Visibility.Visible : Visibility.Collapsed;
            ResetAllButton.IsEnabled = _isEditable;
        }
        else
        {
            ModifiedBadge.Visibility = Visibility.Collapsed;
            ResetAllButton.Visibility = Visibility.Collapsed;
        }
    }

    private void OnHeaderMouseUp(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject source && IsInsideButton(source))
        {
            return;
        }

        if (_expanded)
        {
            FlushPendingEdits();
        }

        _expanded = !_expanded;
        if (_expanded && !_built)
        {
            BuildReflectedControls();
        }

        BodyPanel.Visibility = _expanded ? Visibility.Visible : Visibility.Collapsed;
        UpdateHeaderIndicators();

        if (_expanded)
        {
            RefreshRowValues();
        }

        Log($"UI action: AdvancedSettingsCard {(_expanded ? "expanded" : "collapsed")} (entries={_rows.Count}, overrides={_values.Advanced.Count})", isRun: IsLogEnabled);
    }

    private static bool IsInsideButton(DependencyObject? node)
    {
        while (node is not null)
        {
            if (node is ButtonBase) return true;
            node = VisualTreeHelper.GetParent(node);
        }

        return false;
    }

    private void BuildReflectedControls()
    {
        if (_built)
        {
            return;
        }

        _built = true;
        SectionsPanel.Children.Clear();
        _sections.Clear();
        _rows.Clear();

        var monoFont = (FontFamily)FindResource("MonoFont");
        var mutedStyle = (Style)FindResource("Muted");
        var sectionHeaderStyle = (Style)FindResource("SectionHeader");
        var switchStyle = (Style)FindResource("Switch");
        var resetButtonStyle = (Style)FindResource("SettingResetButton");

        var entriesBySection = ShowInUIRegistry.Entries
            .GroupBy(e => e.Section)
            .OrderBy(g => g.Key);

        var firstSection = true;
        foreach (var group in entriesBySection)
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
            _sections.Add(sectionBlock);

            foreach (var entry in group)
            {
                var row = BuildRow(entry, monoFont, mutedStyle, switchStyle, resetButtonStyle);
                container.Children.Add(row.RowBorder);
                sectionBlock.Rows.Add(row);
                _rows.Add(row);
            }
        }
    }

    private RowBinding BuildRow(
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

        var labelStack = new StackPanel { Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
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
            Opacity = 0.78,
            Margin = new Thickness(0, 1, 0, 0),
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        labelStack.Children.Add(titleBlock);
        labelStack.Children.Add(keyBlock);
        Grid.SetColumn(labelStack, 0);
        grid.Children.Add(labelStack);

        var editor = CreateEditorControl(entry, monoFont, switchStyle);
        Grid.SetColumn(editor, 1);
        grid.Children.Add(editor);

        var unitText = entry.UnitLabel;
        var unitBlock = new TextBlock
        {
            Text = unitText,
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
            if (_binding || !_isEditable) return;
            Log($"UI action: Advanced setting reset {entry.Key} -> default ({entry.FormatValue(entry.CodeDefault)})", isRun: IsLogEnabled);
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

        var binding = new RowBinding
        {
            Entry = entry,
            RowBorder = rowBorder,
            TitleBlock = titleBlock,
            KeyBlock = keyBlock,
            UnitBlock = unitBlock,
            Editor = editor,
            ResetButton = resetButton
        };

        UpdateRowTooltip(binding);
        return binding;
    }

    private FrameworkElement CreateEditorControl(ShowInUIEntry entry, FontFamily monoFont, Style switchStyle)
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
                if (_binding || !_isEditable) return;
                var next = toggle.IsChecked == true;
                Log($"UI action: Advanced setting toggled {entry.Key} = {next}", isRun: IsLogEnabled);
                ValueSubmitted?.Invoke(entry, next);
            };
            return toggle;
        }

        if (entry.ValueType.IsEnum)
        {
            var options = Enum.GetValues(entry.ValueType)
                .Cast<object>()
                .Select(v => new EnumOption(v, v.ToString() ?? string.Empty))
                .ToList();
            var combo = new ComboBox
            {
                ItemsSource = options,
                DisplayMemberPath = nameof(EnumOption.Label),
                Width = 128,
                Height = 27,
                VerticalAlignment = VerticalAlignment.Center
            };
            combo.SelectionChanged += (_, _) =>
            {
                if (_binding || !_isEditable || combo.SelectedItem is not EnumOption picked) return;
                var current = _values.Advanced.GetEffectiveValue(entry);
                if (entry.ValuesEqual(picked.Value, current)) return;
                Log($"UI action: Advanced setting selected {entry.Key} = {picked.Label}", isRun: IsLogEnabled);
                ValueSubmitted?.Invoke(entry, picked.Value);
            };
            return combo;
        }

        var isWideText = entry.ValueType == typeof(string) || entry.IsArray;
        var box = new TextBox
        {
            Width = isWideText ? 156 : 72,
            Padding = new Thickness(6, 3, 6, 3),
            FontFamily = monoFont,
            FontSize = isWideText ? 11 : 11.5,
            HorizontalContentAlignment = isWideText ? HorizontalAlignment.Left : HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center
        };

        box.LostFocus += (_, _) => CommitTextBox(entry, box);
        box.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter)
            {
                CommitTextBox(entry, box);
                e.Handled = true;
            }
            else if (e.Key == Key.Escape)
            {
                _binding = true;
                try
                {
                    var current = _values.Advanced.GetEffectiveValue(entry);
                    box.Text = entry.FormatValue(current);
                }
                finally
                {
                    _binding = false;
                }

                e.Handled = true;
            }
        };

        return box;
    }

    private void CommitTextBox(ShowInUIEntry entry, TextBox box)
    {
        if (_binding || !_isEditable)
        {
            return;
        }

        var current = _values.Advanced.GetEffectiveValue(entry);
        if (!entry.TryParseInput(box.Text, out var parsed))
        {
            _binding = true;
            try
            {
                box.Text = entry.FormatValue(current);
            }
            finally
            {
                _binding = false;
            }

            return;
        }

        _binding = true;
        try
        {
            box.Text = entry.FormatValue(parsed);
            box.ToolTip = box.Text;
        }
        finally
        {
            _binding = false;
        }

        if (entry.ValuesEqual(parsed, current))
        {
            return;
        }

        Log($"UI action: Advanced setting edited {entry.Key}: {entry.FormatValue(current)} -> {entry.FormatValue(parsed)}", isRun: IsLogEnabled);
        ValueSubmitted?.Invoke(entry, parsed);
    }

    private void RefreshRowValues()
    {
        _binding = true;
        try
        {
            var accentBrush = (Brush)FindResource("AccentBrush");
            var modifiedBackground = new SolidColorBrush(Color.FromArgb(0x16, 0x8B, 0x5C, 0xF6));
            modifiedBackground.Freeze();
            var modifiedBorder = new SolidColorBrush(Color.FromArgb(0x70, 0x8B, 0x5C, 0xF6));
            modifiedBorder.Freeze();

            foreach (var row in _rows)
            {
                var entry = row.Entry;
                var effective = _values.Advanced.GetEffectiveValue(entry);
                var isOverridden = _values.Advanced.HasOverride(entry.Key);

                if (row.Editor is CheckBox toggle)
                {
                    toggle.IsChecked = effective is true;
                    toggle.IsEnabled = _isEditable;
                }
                else if (row.Editor is ComboBox combo && combo.ItemsSource is IEnumerable<EnumOption> options)
                {
                    combo.SelectedItem = options.FirstOrDefault(o => entry.ValuesEqual(o.Value, effective));
                    combo.IsEnabled = _isEditable;
                }
                else if (row.Editor is TextBox box)
                {
                    var formatted = entry.FormatValue(effective);
                    box.Text = formatted;
                    box.ToolTip = formatted.Length > 18 ? formatted : null;
                    box.IsEnabled = _isEditable;
                }

                row.RowBorder.Background = isOverridden ? modifiedBackground : Brushes.Transparent;
                row.RowBorder.BorderBrush = isOverridden ? modifiedBorder : Brushes.Transparent;
                row.TitleBlock.FontWeight = isOverridden ? FontWeights.SemiBold : FontWeights.Normal;
                row.KeyBlock.Foreground = isOverridden ? accentBrush : (Brush)FindResource("MutedBrush");

                var canReset = _isEditable && isOverridden;
                row.ResetButton.IsEnabled = canReset;
                row.ResetButton.Opacity = canReset ? 1.0 : 0.22;
            }
        }
        finally
        {
            _binding = false;
        }
    }

    private static void UpdateRowTooltip(RowBinding row)
    {
        var entry = row.Entry;
        var unit = string.IsNullOrEmpty(entry.UnitLabel) ? string.Empty : " " + entry.UnitLabel;
        var defaultText = string.Format(
            CultureInfo.CurrentCulture,
            Strings.AdvancedDefaultTooltipFormat,
            entry.FormatValue(entry.CodeDefault) + unit);

        var lines = new List<string> { entry.Key, defaultText };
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

    private void OnResetAllClick(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (!_isEditable || _values.Advanced.IsEmpty)
        {
            return;
        }

        Log($"UI action: AdvancedSettingsCard ResetAll clicked (clearing {_values.Advanced.Count} override(s))", isRun: IsLogEnabled);
        ResetAllRequested?.Invoke();
    }

    private void OnSearchTextChanged(object sender, TextChangedEventArgs e)
    {
        var hasText = SearchBox.Text.Length > 0;
        SearchPlaceholder.Visibility = hasText ? Visibility.Collapsed : Visibility.Visible;
        ClearSearchButton.Visibility = hasText ? Visibility.Visible : Visibility.Collapsed;
        ApplySearchFilter();
    }

    private void OnSearchKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape && SearchBox.Text.Length > 0)
        {
            SearchBox.Clear();
            e.Handled = true;
        }
    }

    private void OnClearSearchClick(object sender, RoutedEventArgs e)
    {
        SearchBox.Clear();
        SearchBox.Focus();
    }

    private void ApplySearchFilter()
    {
        if (!_built)
        {
            return;
        }

        var query = SearchBox.Text.Trim();
        var anyVisible = false;

        foreach (var section in _sections)
        {
            var sectionTitle = SectionTitle(section.Section);
            var sectionMatches = query.Length > 0 &&
                sectionTitle.Contains(query, StringComparison.CurrentCultureIgnoreCase);
            var visibleInSection = 0;

            foreach (var row in section.Rows)
            {
                var visible = query.Length == 0 ||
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

            var showSection = visibleInSection > 0;
            section.Header.Visibility = showSection ? Visibility.Visible : Visibility.Collapsed;
            section.Container.Visibility = showSection ? Visibility.Visible : Visibility.Collapsed;
            if (showSection)
            {
                anyVisible = true;
            }
        }

        EmptyMatchText.Visibility = anyVisible ? Visibility.Collapsed : Visibility.Visible;
    }

    private static string SectionTitle(AdvancedSection section) => section switch
    {
        AdvancedSection.ConnectionAndResilience => Strings.AdvancedSectionConnection,
        AdvancedSection.TorAndBridges => Strings.AdvancedSectionTor,
        AdvancedSection.TunnelAndDns => Strings.AdvancedSectionTunnel,
        _ => Strings.AdvancedSectionProcesses
    };
}
