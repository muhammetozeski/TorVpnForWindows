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
/// Per-selection conditional fallback rule editor: configures how long the primary bridge is tried,
/// the drag-and-drop sequence of timed fallback steps, and the terminal action when all steps fail.
/// </summary>
public partial class BridgeFallbacksCard : UserControl
{
    const bool IsLogEnabled = true;

    private BridgeMode _primaryMode = BridgeMode.Obfs4;
    private bool _hasCustomBridges;
    private bool _renderedOnce;
    private BridgeFallbacks _allFallbacks = BridgeFallbacks.Default;
    private int _primaryTimeoutSeconds = BridgeFallbackRule.DefaultTimeoutFor(BridgeMode.Obfs4);
    private List<BridgeFallbackStep> _steps = [];
    private BridgeFallbackEndAction _endAction = BridgeFallbackEndAction.RestartChain;
    private bool _updatingControls;
    private int _publishEpoch;

    private Border? _draggedRow;
    private int _draggedIndex = -1;
    private Point _dragOriginInPanel;
    private bool _isDragging;
    private List<BridgeFallbackStep>? _beforeDrag;
    private readonly List<(TextBox Box, Action Commit)> _stepTimeoutEditors = [];

    public BridgeFallbacksCard() => InitializeComponent();

    public event Action<BridgeFallbacks>? FallbacksChanged;

    public void Bind(SettingsValues values)
    {
        CancelActiveDrag();
        var nextPrimaryMode = values.BridgeMode == BridgeMode.None ? BridgeMode.Obfs4 : values.BridgeMode;
        var nextHasCustom = BridgeProvider.HasCustomLines(values);
        var nextFallbacks = (values.BridgeFallbacks ?? BridgeFallbacks.Default).Normalized();
        var rule = nextFallbacks.RuleFor(nextPrimaryMode);

        var structureUnchanged = _renderedOnce &&
                                 _primaryMode == nextPrimaryMode &&
                                 _hasCustomBridges == nextHasCustom &&
                                 _endAction == rule.EndAction &&
                                 RowsPanel.Children.Count == rule.Steps.Length &&
                                 _steps.SequenceEqual(rule.Steps);

        _primaryMode = nextPrimaryMode;
        _hasCustomBridges = nextHasCustom;
        _allFallbacks = nextFallbacks;
        _primaryTimeoutSeconds = rule.PrimaryTimeoutSeconds;
        _steps = [.. rule.Steps];
        _endAction = rule.EndAction;

        if (structureUnchanged)
        {
            _updatingControls = true;
            try
            {
                PrimaryTimeoutBox.Text = _primaryTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            }
            finally
            {
                _updatingControls = false;
            }

            return;
        }

        Render();
    }

    public void FlushPendingEdits()
    {
        if (_updatingControls || !IsEnabled)
        {
            return;
        }

        CommitPrimaryTimeout();
        FlushAllStepTimeouts();
    }

    private void FlushAllStepTimeouts()
    {
        if (_updatingControls || !IsEnabled)
        {
            return;
        }

        foreach (var (_, commit) in _stepTimeoutEditors.ToArray())
        {
            commit();
        }
    }

    private void CancelActiveDrag()
    {
        var row = _draggedRow;
        _draggedRow = null;
        _draggedIndex = -1;
        _isDragging = false;
        _beforeDrag = null;
        if (row is { IsMouseCaptured: true })
        {
            row.ReleaseMouseCapture();
        }
    }

    public void ApplyStrings()
    {
        HintText.Text = Strings.BridgeFallbackHint;
        AddStepButton.Content = Strings.BridgeFallbackAddStep;
        ResetButton.ToolTip = Strings.SettingReset;
        PrimaryBadgeText.Text = Strings.BridgeFallbackStartLabel;
        PrimarySuffixText.Text = Strings.BridgeFallbackIfFailsSuffix;
        EndActionLabel.Text = Strings.BridgeFallbackEndLabel;
        Render();
    }

    private void Render()
    {
        _renderedOnce = true;
        _updatingControls = true;
        try
        {
            TitleText.Text = string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackTitleFormat, LabelFor(_primaryMode));
            PrimaryModeText.Text = LabelFor(_primaryMode);
            PrimaryTimeoutBox.Text = _primaryTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            AddStepButton.IsEnabled = _steps.Count < BridgeFallbackRule.MaxSteps;

            var endChoices = new List<Choice<BridgeFallbackEndAction>>
            {
                new(BridgeFallbackEndAction.RestartChain, Strings.BridgeFallbackEndRestart),
                new(BridgeFallbackEndAction.StayObfs4, string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeObfs4)),
                new(BridgeFallbackEndAction.StayMeek, string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeMeek)),
                new(BridgeFallbackEndAction.StaySnowflake, string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeSnowflake)),
                new(BridgeFallbackEndAction.StayCustom, string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeCustom))
            };
            EndActionCombo.ItemsSource = endChoices;
            EndActionCombo.SelectedItem = endChoices.FirstOrDefault(c => c.Value == _endAction) ?? endChoices[0];

            RowsPanel.Children.Clear();
            _stepTimeoutEditors.Clear();
            var activeRank = 0;

            for (var i = 0; i < _steps.Count; i++)
            {
                var step = _steps[i];
                var usable = step.Enabled && (step.Mode != BridgeMode.Custom || _hasCustomBridges);
                if (usable)
                {
                    activeRank++;
                }

                RowsPanel.Children.Add(BuildStepRow(i, step, usable ? activeRank : 0));
            }
        }
        finally
        {
            _updatingControls = false;
        }
    }

    private Border BuildStepRow(int index, BridgeFallbackStep step, int rank)
    {
        var surfaceBrush = (Brush)FindResource("SurfaceRaisedBrush");
        var borderBrush = (Brush)FindResource("BorderBrush");
        var mutedBrush = (Brush)FindResource("MutedBrush");
        var accentBrush = (Brush)FindResource("AccentBrush");

        var row = new Border
        {
            Tag = index,
            Background = surfaceBrush,
            BorderBrush = borderBrush,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(7),
            Padding = new Thickness(8, 6, 8, 6),
            Margin = new Thickness(0, 0, 0, 6),
            Cursor = Cursors.SizeAll,
            RenderTransform = new TranslateTransform()
        };

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(22) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var grip = new TextBlock
        {
            Text = "⋮⋮",
            Foreground = mutedBrush,
            FontWeight = FontWeights.Bold,
            FontSize = 13,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0)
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

        var modeChoices = BridgeFallbacks.SupportedModes
            .Select(m => new Choice<BridgeMode>(
                m,
                m == BridgeMode.Custom && !_hasCustomBridges
                    ? $"{LabelFor(m)} {Strings.BridgeFallbackCustomEmpty}"
                    : LabelFor(m)))
            .ToList();

        var modeCombo = new ComboBox
        {
            ItemsSource = modeChoices,
            SelectedItem = modeChoices.FirstOrDefault(c => c.Value == step.Mode) ?? modeChoices[0],
            Height = 27,
            Margin = new Thickness(0, 0, 6, 0),
            Opacity = step.Enabled ? 1.0 : 0.6
        };
        modeCombo.SelectionChanged += (_, _) =>
        {
            if (_updatingControls || row.Tag is not int rowIndex || modeCombo.SelectedItem is not Choice<BridgeMode> picked)
            {
                return;
            }

            if (rowIndex >= 0 && rowIndex < _steps.Count && _steps[rowIndex].Mode != picked.Value)
            {
                _steps[rowIndex] = _steps[rowIndex] with { Mode = picked.Value };
                Log($"UI action: fallback step #{rowIndex + 1} for {_primaryMode} mode set to {picked.Value}", isRun: IsLogEnabled);
                Render();
                Publish();
            }
        };
        Grid.SetColumn(modeCombo, 2);

        var timeoutBox = new TextBox
        {
            Text = step.TimeoutSeconds.ToString(CultureInfo.InvariantCulture),
            Width = 46,
            Padding = new Thickness(5, 3, 5, 3),
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Cursor = Cursors.IBeam
        };
        void CommitStepTimeout()
        {
            if (_updatingControls || row.Tag is not int rowIndex || rowIndex < 0 || rowIndex >= _steps.Count)
            {
                return;
            }

            if (!int.TryParse(timeoutBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
            {
                timeoutBox.Text = _steps[rowIndex].TimeoutSeconds.ToString(CultureInfo.InvariantCulture);
                return;
            }

            var clamped = Math.Clamp(parsed, BridgeFallbackStep.MinTimeoutSeconds, BridgeFallbackStep.MaxTimeoutSeconds);
            timeoutBox.Text = clamped.ToString(CultureInfo.InvariantCulture);
            if (_steps[rowIndex].TimeoutSeconds != clamped)
            {
                _steps[rowIndex] = _steps[rowIndex] with { TimeoutSeconds = clamped };
                Log($"UI action: fallback step #{rowIndex + 1} ({_steps[rowIndex].Mode}) timeout for {_primaryMode} set to {clamped}s", isRun: IsLogEnabled);
                Publish();
            }
        }
        timeoutBox.LostFocus += (_, _) => CommitStepTimeout();
        timeoutBox.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter)
            {
                CommitStepTimeout();
                e.Handled = true;
            }
        };
        _stepTimeoutEditors.Add((timeoutBox, CommitStepTimeout));
        Grid.SetColumn(timeoutBox, 3);

        var unit = new TextBlock
        {
            Text = Strings.BridgeFallbackSecondsUnit,
            Foreground = mutedBrush,
            FontSize = 11.5,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(5, 0, 8, 0)
        };
        Grid.SetColumn(unit, 4);

        var toggle = new CheckBox
        {
            Style = (Style)FindResource("Switch"),
            IsChecked = step.Enabled,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0)
        };
        toggle.Click += (_, e) =>
        {
            e.Handled = true;
            if (_updatingControls || row.Tag is not int rowIndex || rowIndex < 0 || rowIndex >= _steps.Count)
            {
                return;
            }

            var enabled = toggle.IsChecked == true;
            if (_steps[rowIndex].Enabled != enabled)
            {
                _steps[rowIndex] = _steps[rowIndex] with { Enabled = enabled };
                Log($"UI action: fallback step #{rowIndex + 1} ({_steps[rowIndex].Mode}) for {_primaryMode} enabled={enabled}", isRun: IsLogEnabled);
                Render();
                Publish();
            }
        };
        Grid.SetColumn(toggle, 5);

        var removeButton = new Button
        {
            Content = "✕",
            Padding = new Thickness(7, 2, 7, 2),
            FontSize = 11,
            VerticalAlignment = VerticalAlignment.Center
        };
        removeButton.Click += (_, e) =>
        {
            e.Handled = true;
            if (_updatingControls || row.Tag is not int rowIndex || rowIndex < 0 || rowIndex >= _steps.Count)
            {
                return;
            }

            var removed = _steps[rowIndex];
            _steps.RemoveAt(rowIndex);
            Log($"UI action: removed fallback step #{rowIndex + 1} ({removed.Mode}) from {_primaryMode}", isRun: IsLogEnabled);
            Render();
            Publish();
        };
        Grid.SetColumn(removeButton, 6);

        grid.Children.Add(grip);
        grid.Children.Add(badge);
        grid.Children.Add(modeCombo);
        grid.Children.Add(timeoutBox);
        grid.Children.Add(unit);
        grid.Children.Add(toggle);
        grid.Children.Add(removeButton);
        row.Child = grid;

        row.MouseLeftButtonDown += OnRowMouseLeftButtonDown;
        row.MouseMove += OnRowMouseMove;
        row.MouseLeftButtonUp += OnRowMouseLeftButtonUp;
        row.LostMouseCapture += OnRowLostMouseCapture;

        return row;
    }

    public static string LabelFor(BridgeMode mode) => mode switch
    {
        BridgeMode.None => Strings.BridgeDirectLabel,
        BridgeMode.Obfs4 => Strings.BridgeObfs4,
        BridgeMode.Snowflake => Strings.BridgeSnowflake,
        BridgeMode.Meek => Strings.BridgeMeek,
        BridgeMode.Custom => Strings.BridgeCustom,
        _ => mode.ToString()
    };

    private void OnPrimaryTimeoutLostFocus(object sender, RoutedEventArgs e) => CommitPrimaryTimeout();

    private void OnPrimaryTimeoutKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            CommitPrimaryTimeout();
            e.Handled = true;
        }
    }

    private void CommitPrimaryTimeout()
    {
        if (_updatingControls || !IsEnabled)
        {
            return;
        }

        if (!int.TryParse(PrimaryTimeoutBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
        {
            PrimaryTimeoutBox.Text = _primaryTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            return;
        }

        var clamped = Math.Clamp(parsed, BridgeFallbackStep.MinTimeoutSeconds, BridgeFallbackStep.MaxTimeoutSeconds);
        PrimaryTimeoutBox.Text = clamped.ToString(CultureInfo.InvariantCulture);
        if (_primaryTimeoutSeconds != clamped)
        {
            _primaryTimeoutSeconds = clamped;
            Log($"UI action: primary timeout for {_primaryMode} set to {clamped}s", isRun: IsLogEnabled);
            Publish();
        }
    }

    private void OnAddStepClick(object sender, RoutedEventArgs e)
    {
        if (_updatingControls || !IsEnabled || _steps.Count >= BridgeFallbackRule.MaxSteps)
        {
            return;
        }

        var nextMode = BridgeFallbacks.SupportedModes.FirstOrDefault(m => m != _primaryMode && _steps.All(s => s.Mode != m));
        if (nextMode == BridgeMode.None)
        {
            nextMode = BridgeFallbacks.SupportedModes.First(m => m != _primaryMode);
        }

        var added = new BridgeFallbackStep(nextMode, BridgeFallbackRule.DefaultTimeoutFor(nextMode), Enabled: true);
        _steps.Add(added);
        Log($"UI action: added fallback step #{_steps.Count} ({added.Mode}, {added.TimeoutSeconds}s) for {_primaryMode}", isRun: IsLogEnabled);
        Render();
        Publish();
    }

    private void OnEndActionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_updatingControls || !IsEnabled || EndActionCombo.SelectedItem is not Choice<BridgeFallbackEndAction> picked)
        {
            return;
        }

        if (_endAction != picked.Value)
        {
            _endAction = picked.Value;
            Log($"UI action: terminal fallback action for {_primaryMode} set to {_endAction}", isRun: IsLogEnabled);
            Publish();
        }
    }

    private void OnResetClick(object sender, RoutedEventArgs e)
    {
        if (_updatingControls || !IsEnabled)
        {
            return;
        }

        var defaults = BridgeFallbackRule.DefaultFor(_primaryMode);
        _primaryTimeoutSeconds = defaults.PrimaryTimeoutSeconds;
        _steps = [.. defaults.Steps];
        _endAction = defaults.EndAction;
        Log($"UI action: reset conditional fallback rules for {_primaryMode} to defaults", isRun: IsLogEnabled);
        Render();
        Publish();
    }

    private void OnRowMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (!IsEnabled || sender is not Border { Tag: int index } row || IsInteractiveChild(e.OriginalSource as DependencyObject, row))
        {
            return;
        }

        _draggedRow = row;
        _draggedIndex = index;
        _dragOriginInPanel = e.GetPosition(RowsPanel);
        _isDragging = false;
        _beforeDrag = [.. _steps];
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

        if (deltaY < 0 && visualIndex > 0 && RowsPanel.Children[visualIndex - 1] is Border above)
        {
            var step = above.ActualHeight + 6;
            if (-deltaY > step * 0.55)
            {
                SwapStepIndices(visualIndex, visualIndex - 1);
                _dragOriginInPanel = new Point(_dragOriginInPanel.X, _dragOriginInPanel.Y - step);
                MoveVisualChild(visualIndex, visualIndex - 1);
                if (_draggedRow.RenderTransform is TranslateTransform t)
                {
                    t.Y = current.Y - _dragOriginInPanel.Y;
                }
                RefreshRowIndicesAndBadges();
                return;
            }
        }

        if (deltaY > 0 && visualIndex < RowsPanel.Children.Count - 1 && RowsPanel.Children[visualIndex + 1] is Border below)
        {
            var step = below.ActualHeight + 6;
            if (deltaY > step * 0.55)
            {
                SwapStepIndices(visualIndex, visualIndex + 1);
                _dragOriginInPanel = new Point(_dragOriginInPanel.X, _dragOriginInPanel.Y + step);
                MoveVisualChild(visualIndex, visualIndex + 1);
                if (_draggedRow.RenderTransform is TranslateTransform t)
                {
                    t.Y = current.Y - _dragOriginInPanel.Y;
                }
                RefreshRowIndicesAndBadges();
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
        _draggedIndex = -1;
        _isDragging = false;
        _beforeDrag = null;

        if (row is not null && row.IsMouseCaptured)
        {
            row.ReleaseMouseCapture();
        }

        var epochBeforeFlush = _publishEpoch;
        FlushAllStepTimeouts();
        Render();

        if (commit && wasDragging && before is not null && !before.SequenceEqual(_steps) && _publishEpoch == epochBeforeFlush)
        {
            Log($"UI action: reordered fallback steps for {_primaryMode} -> [{string.Join(" -> ", _steps.Select(s => $"{s.Mode}:{s.TimeoutSeconds}s"))}]", isRun: IsLogEnabled);
            Publish();
        }
    }

    private void SwapStepIndices(int first, int second)
    {
        if (first >= 0 && first < _steps.Count && second >= 0 && second < _steps.Count && first != second)
        {
            (_steps[first], _steps[second]) = (_steps[second], _steps[first]);
            _draggedIndex = second;
        }
    }

    private void MoveVisualChild(int fromIndex, int toIndex)
    {
        var element = RowsPanel.Children[fromIndex];
        RowsPanel.Children.RemoveAt(fromIndex);
        RowsPanel.Children.Insert(toIndex, element);
    }

    private void RefreshRowIndicesAndBadges()
    {
        var accentBrush = (Brush)FindResource("AccentBrush");
        var mutedBrush = (Brush)FindResource("MutedBrush");
        var rank = 0;

        for (var i = 0; i < RowsPanel.Children.Count; i++)
        {
            if (RowsPanel.Children[i] is not Border { Child: Grid grid } border)
            {
                continue;
            }

            border.Tag = i;
            var step = _steps[i];
            var usable = step.Enabled && (step.Mode != BridgeMode.Custom || _hasCustomBridges);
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

    private static bool IsInteractiveChild(DependencyObject? source, DependencyObject rowRoot)
    {
        while (source is not null && !ReferenceEquals(source, rowRoot))
        {
            if (source is ButtonBase or TextBoxBase or ComboBox or ComboBoxItem)
            {
                return true;
            }

            source = source is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(source)
                : LogicalTreeHelper.GetParent(source);
        }

        return false;
    }

    private void Publish()
    {
        _publishEpoch++;
        var updatedRule = new BridgeFallbackRule
        {
            PrimaryTimeoutSeconds = _primaryTimeoutSeconds,
            Steps = [.. _steps],
            EndAction = _endAction
        }.Normalized(_primaryMode);

        _allFallbacks = _allFallbacks.WithRule(_primaryMode, updatedRule);
        FallbacksChanged?.Invoke(_allFallbacks);
    }

    private sealed record Choice<T>(T Value, string Label)
    {
        public override string ToString() => Label;
    }
}
