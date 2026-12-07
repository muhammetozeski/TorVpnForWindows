using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Drag-and-drop card ordering which fallback bridge transports are tried — and which are skipped —
/// when the profile's selected primary bridge mode cannot connect.
/// </summary>
public partial class BridgeFallbacksCard : UserControl
{
    private BridgeMode _primaryMode;
    private bool _hasCustomBridges;
    private List<BridgeFallbackItem> _items = [.. BridgeFallbacks.Default.Items];

    private Border? _draggedRow;
    private BridgeMode _draggedMode;
    private Point _dragOriginInPanel;
    private bool _isDragging;
    private List<BridgeFallbackItem>? _beforeDrag;

    public BridgeFallbacksCard() => InitializeComponent();

    public event Action<BridgeFallbacks>? FallbacksChanged;

    public event Action? ResetRequested;

    public void Bind(SettingsValues values)
    {
        _primaryMode = values.BridgeMode;
        _hasCustomBridges = !values.CustomBridges.IsDefault &&
            values.CustomBridges.Any(line => !string.IsNullOrWhiteSpace(line) && !line.TrimStart().StartsWith('#'));
        _items = [.. (values.BridgeFallbacks ?? BridgeFallbacks.Default).Normalized().Items];
        Render();
    }

    public void ApplyStrings()
    {
        TitleText.Text = Strings.BridgeFallbackTitle;
        HintText.Text = Strings.BridgeFallbackHint;
        ResetButton.ToolTip = Strings.SettingReset;
        Render();
    }

    private void Render()
    {
        RowsPanel.Children.Clear();

        var visible = _items.Where(item => item.Mode != _primaryMode).ToList();
        var activeRank = 0;

        for (var i = 0; i < visible.Count; i++)
        {
            var item = visible[i];
            var usable = item.Enabled && (item.Mode != BridgeMode.Custom || _hasCustomBridges);
            if (usable)
            {
                activeRank++;
            }

            RowsPanel.Children.Add(BuildRow(item, usable ? activeRank : 0, isLast: i == visible.Count - 1));
        }
    }

    private Border BuildRow(BridgeFallbackItem item, int rank, bool isLast)
    {
        var surfaceBrush = (Brush)FindResource("SurfaceRaisedBrush");
        var borderBrush = (Brush)FindResource("BorderBrush");
        var textBrush = (Brush)FindResource("TextBrush");
        var mutedBrush = (Brush)FindResource("MutedBrush");
        var accentBrush = (Brush)FindResource("AccentBrush");

        var row = new Border
        {
            Tag = item.Mode,
            Background = surfaceBrush,
            BorderBrush = borderBrush,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(7),
            Padding = new Thickness(10, 7, 10, 7),
            Margin = new Thickness(0, 0, 0, isLast ? 0 : 6),
            Cursor = Cursors.SizeAll,
            RenderTransform = new TranslateTransform()
        };

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var grip = new TextBlock
        {
            Text = "⋮⋮",
            Foreground = mutedBrush,
            FontWeight = FontWeights.Bold,
            FontSize = 13,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        };
        Grid.SetColumn(grip, 0);

        var badge = new TextBlock
        {
            Text = rank > 0 ? string.Create(CultureInfo.InvariantCulture, $"{rank}.") : "—",
            Foreground = rank > 0 ? accentBrush : mutedBrush,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center
        };
        Grid.SetColumn(badge, 1);

        var labelPanel = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center
        };

        labelPanel.Children.Add(new TextBlock
        {
            Text = LabelFor(item.Mode),
            Foreground = item.Enabled ? textBrush : mutedBrush,
            VerticalAlignment = VerticalAlignment.Center
        });

        if (item.Mode == BridgeMode.Custom && !_hasCustomBridges)
        {
            labelPanel.Children.Add(new TextBlock
            {
                Text = Strings.BridgeFallbackCustomEmpty,
                Foreground = mutedBrush,
                FontSize = 11,
                Margin = new Thickness(6, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center
            });
        }

        Grid.SetColumn(labelPanel, 2);

        var toggle = new CheckBox
        {
            Style = (Style)FindResource("Switch"),
            IsChecked = item.Enabled,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(10, 0, 0, 0)
        };
        toggle.Click += (_, e) =>
        {
            e.Handled = true;
            ToggleItem(item.Mode, toggle.IsChecked == true);
        };
        Grid.SetColumn(toggle, 3);

        grid.Children.Add(grip);
        grid.Children.Add(badge);
        grid.Children.Add(labelPanel);
        grid.Children.Add(toggle);
        row.Child = grid;

        row.MouseLeftButtonDown += OnRowMouseLeftButtonDown;
        row.MouseMove += OnRowMouseMove;
        row.MouseLeftButtonUp += OnRowMouseLeftButtonUp;
        row.LostMouseCapture += OnRowLostMouseCapture;

        return row;
    }

    private static string LabelFor(BridgeMode mode) => mode switch
    {
        BridgeMode.Obfs4 => Strings.BridgeObfs4,
        BridgeMode.Snowflake => Strings.BridgeSnowflake,
        BridgeMode.Meek => Strings.BridgeMeek,
        BridgeMode.Custom => Strings.BridgeCustom,
        _ => mode.ToString()
    };

    private void ToggleItem(BridgeMode mode, bool enabled)
    {
        if (!IsEnabled)
        {
            return;
        }

        var index = _items.FindIndex(i => i.Mode == mode);
        if (index < 0 || _items[index].Enabled == enabled)
        {
            return;
        }

        _items[index] = _items[index] with { Enabled = enabled };
        Render();
        Publish();
    }

    private void OnRowMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (!IsEnabled || sender is not Border { Tag: BridgeMode mode } row || IsInsideToggle(e.OriginalSource as DependencyObject))
        {
            return;
        }

        _draggedRow = row;
        _draggedMode = mode;
        _dragOriginInPanel = e.GetPosition(RowsPanel);
        _isDragging = false;
        _beforeDrag = [.. _items];
        row.CaptureMouse();
        e.Handled = true;
    }

    private void OnRowMouseMove(object sender, MouseEventArgs e)
    {
        if (_draggedRow is null || !ReferenceEquals(sender, _draggedRow) || e.LeftButton != MouseButtonState.Pressed)
        {
            return;
        }

        var current = e.GetPosition(RowsPanel);
        var deltaY = current.Y - _dragOriginInPanel.Y;

        if (!_isDragging)
        {
            if (Math.Abs(deltaY) < SystemParameters.MinimumVerticalDragDistance)
            {
                return;
            }

            _isDragging = true;
            _draggedRow.BorderBrush = (Brush)FindResource("AccentBrush");
            Panel.SetZIndex(_draggedRow, 10);
        }

        if (_draggedRow.RenderTransform is TranslateTransform transform)
        {
            transform.Y = deltaY;
        }

        var visualIndex = RowsPanel.Children.IndexOf(_draggedRow);
        if (visualIndex < 0)
        {
            return;
        }

        // Swap upward when crossing the upper neighbor's midpoint.
        if (deltaY < 0 && visualIndex > 0 && RowsPanel.Children[visualIndex - 1] is Border above)
        {
            var step = above.ActualHeight + 6;
            if (-deltaY > step * 0.55 && above.Tag is BridgeMode aboveMode)
            {
                SwapModes(_draggedMode, aboveMode);
                _dragOriginInPanel = new Point(_dragOriginInPanel.X, _dragOriginInPanel.Y - step);
                MoveVisualChild(visualIndex, visualIndex - 1);
                if (_draggedRow.RenderTransform is TranslateTransform t)
                {
                    t.Y = current.Y - _dragOriginInPanel.Y;
                }
                RefreshBadgesAndMargins();
                return;
            }
        }

        // Swap downward when crossing the lower neighbor's midpoint.
        if (deltaY > 0 && visualIndex < RowsPanel.Children.Count - 1 && RowsPanel.Children[visualIndex + 1] is Border below)
        {
            var step = below.ActualHeight + 6;
            if (deltaY > step * 0.55 && below.Tag is BridgeMode belowMode)
            {
                SwapModes(_draggedMode, belowMode);
                _dragOriginInPanel = new Point(_dragOriginInPanel.X, _dragOriginInPanel.Y + step);
                MoveVisualChild(visualIndex, visualIndex + 1);
                if (_draggedRow.RenderTransform is TranslateTransform t)
                {
                    t.Y = current.Y - _dragOriginInPanel.Y;
                }
                RefreshBadgesAndMargins();
            }
        }
    }

    private void OnRowMouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (_draggedRow is not null && ReferenceEquals(sender, _draggedRow))
        {
            FinishDrag(commit: true);
            e.Handled = true;
        }
    }

    private void OnRowLostMouseCapture(object sender, MouseEventArgs e)
    {
        if (_draggedRow is not null && ReferenceEquals(sender, _draggedRow))
        {
            FinishDrag(commit: true);
        }
    }

    private void FinishDrag(bool commit)
    {
        var row = _draggedRow;
        var wasDragging = _isDragging;
        var before = _beforeDrag;

        _draggedRow = null;
        _isDragging = false;
        _beforeDrag = null;

        if (row is not null && row.IsMouseCaptured)
        {
            row.ReleaseMouseCapture();
        }

        Render();

        if (commit && wasDragging && before is not null && !before.SequenceEqual(_items))
        {
            Publish();
        }
    }

    private void SwapModes(BridgeMode first, BridgeMode second)
    {
        var i = _items.FindIndex(item => item.Mode == first);
        var j = _items.FindIndex(item => item.Mode == second);
        if (i >= 0 && j >= 0 && i != j)
        {
            (_items[i], _items[j]) = (_items[j], _items[i]);
        }
    }

    private void MoveVisualChild(int fromIndex, int toIndex)
    {
        var element = RowsPanel.Children[fromIndex];
        RowsPanel.Children.RemoveAt(fromIndex);
        RowsPanel.Children.Insert(toIndex, element);
    }

    private void RefreshBadgesAndMargins()
    {
        var accentBrush = (Brush)FindResource("AccentBrush");
        var mutedBrush = (Brush)FindResource("MutedBrush");
        var rank = 0;

        for (var i = 0; i < RowsPanel.Children.Count; i++)
        {
            if (RowsPanel.Children[i] is not Border { Tag: BridgeMode mode, Child: Grid grid } border)
            {
                continue;
            }

            border.Margin = new Thickness(0, 0, 0, i == RowsPanel.Children.Count - 1 ? 0 : 6);
            var entry = _items.First(item => item.Mode == mode);
            var usable = entry.Enabled && (entry.Mode != BridgeMode.Custom || _hasCustomBridges);
            if (usable)
            {
                rank++;
            }

            if (grid.Children.Count > 1 && grid.Children[1] is TextBlock badge)
            {
                badge.Text = usable ? string.Create(CultureInfo.InvariantCulture, $"{rank}.") : "—";
                badge.Foreground = usable ? accentBrush : mutedBrush;
            }
        }
    }

    private static bool IsInsideToggle(DependencyObject? source)
    {
        while (source is not null)
        {
            if (source is CheckBox)
            {
                return true;
            }

            source = source is Visual ? VisualTreeHelper.GetParent(source) : LogicalTreeHelper.GetParent(source);
        }

        return false;
    }

    private void Publish() => FallbacksChanged?.Invoke(new BridgeFallbacks { Items = [.. _items] }.Normalized());

    private void OnResetClick(object sender, RoutedEventArgs e)
    {
        if (!IsEnabled)
        {
            return;
        }

        ResetRequested?.Invoke();
    }
}
