using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Media3D;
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
    const string SwitchStyleResourceKey = "Switch";
    const double RowSpacing = 6;
    const double DragSwapThresholdRatio = 0.55;
    const double DisabledComboOpacity = 0.6;
    const int DraggedZIndex = 10;

    readonly List<(TextBox Box, Action Commit)> StepTimeoutEditors = [];
    BridgeMode PrimaryMode = BridgeMode.Obfs4;
    bool HasCustomBridges;
    bool RenderedOnce;
    BridgeFallbacks AllFallbacks = BridgeFallbacks.Default;
    int PrimaryTimeoutSeconds = BridgeFallbackRule.DefaultTimeoutFor(BridgeMode.Obfs4);
    List<BridgeFallbackStep> Steps = [];
    BridgeFallbackEndAction EndAction = BridgeFallbackEndAction.RestartChain;
    bool UpdatingControls;
    int PublishEpoch;

    Border? DraggedRow;
    int DraggedIndex = -1;
    Point DragOriginInPanel;
    bool IsDragging;
    List<BridgeFallbackStep>? StepsBeforeDrag;

    /// <summary>Initializes the conditional fallback card XAML layout.</summary>
    public BridgeFallbacksCard() => InitializeComponent();

    /// <summary>Raised whenever the primary timeout, fallback steps, ordering, or terminal action changes.</summary>
    public event Action<BridgeFallbacks>? FallbacksChanged;

    #region Public Operations

    /// <summary>Binds the active bridge mode and fallback rules from <paramref name="values"/>.</summary>
    /// <param name="values">Current resolved profile settings.</param>
    public void Bind(SettingsValues values)
    {
        CancelActiveDrag();
        BridgeMode nextPrimaryMode = values.BridgeMode == BridgeMode.None ? BridgeMode.Obfs4 : values.BridgeMode;
        bool nextHasCustom = BridgeProvider.HasCustomLines(values);
        BridgeFallbacks nextFallbacks = (values.BridgeFallbacks ?? BridgeFallbacks.Default).Normalized();
        BridgeFallbackRule rule = nextFallbacks.RuleFor(nextPrimaryMode);

        bool structureUnchanged = RenderedOnce &&
                                  PrimaryMode == nextPrimaryMode &&
                                  HasCustomBridges == nextHasCustom &&
                                  EndAction == rule.EndAction &&
                                  RowsPanel.Children.Count == rule.Steps.Length &&
                                  Steps.SequenceEqual(rule.Steps);

        PrimaryMode = nextPrimaryMode;
        HasCustomBridges = nextHasCustom;
        AllFallbacks = nextFallbacks;
        PrimaryTimeoutSeconds = rule.PrimaryTimeoutSeconds;
        Steps = [.. rule.Steps];
        EndAction = rule.EndAction;

        if (structureUnchanged)
        {
            UpdatingControls = true;
            try
            {
                PrimaryTimeoutBox.Text = PrimaryTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            }
            finally
            {
                UpdatingControls = false;
            }

            return;
        }

        Render();
    }

    /// <summary>Commits any pending edits inside the primary and per-step timeout text boxes.</summary>
    public void FlushPendingEdits()
    {
        if (UpdatingControls || !IsEnabled)
        {
            return;
        }

        CommitPrimaryTimeout();
        FlushAllStepTimeouts();
    }

    /// <summary>Reapplies localized labels, tooltips, and rendered rows after a language switch.</summary>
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

    /// <summary>Returns the localized display label for a <see cref="BridgeMode"/>.</summary>
    /// <param name="mode">Bridge transport mode.</param>
    /// <returns>Localized bridge mode label.</returns>
    public static string LabelFor(BridgeMode mode) => mode switch
    {
        BridgeMode.None => Strings.BridgeDirectLabel,
        BridgeMode.Obfs4 => Strings.BridgeObfs4,
        BridgeMode.Snowflake => Strings.BridgeSnowflake,
        BridgeMode.Meek => Strings.BridgeMeek,
        BridgeMode.Custom => Strings.BridgeCustom,
        _ => mode.ToString()
    };

    #endregion

    #region Rendering and Row Construction

    void Render()
    {
        RenderedOnce = true;
        UpdatingControls = true;
        try
        {
            TitleText.Text = string.Format(
                CultureInfo.CurrentCulture,
                Strings.BridgeFallbackTitleFormat,
                LabelFor(PrimaryMode));
            PrimaryModeText.Text = LabelFor(PrimaryMode);
            PrimaryTimeoutBox.Text = PrimaryTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            AddStepButton.IsEnabled = Steps.Count < BridgeFallbackRule.MaxSteps;

            List<SelectionOption<BridgeFallbackEndAction>> endChoices =
            [
                new(BridgeFallbackEndAction.RestartChain, Strings.BridgeFallbackEndRestart),
                new(BridgeFallbackEndAction.StayObfs4, string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeObfs4)),
                new(BridgeFallbackEndAction.StayMeek, string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeMeek)),
                new(BridgeFallbackEndAction.StaySnowflake, string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeSnowflake)),
                new(BridgeFallbackEndAction.StayCustom, string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeCustom))
            ];
            EndActionCombo.ItemsSource = endChoices;
            EndActionCombo.SelectedItem = endChoices.FirstOrDefault(option => option.Value == EndAction) ?? endChoices[0];

            RowsPanel.Children.Clear();
            StepTimeoutEditors.Clear();
            int activeRank = 0;

            for (int index = 0; index < Steps.Count; index++)
            {
                BridgeFallbackStep step = Steps[index];
                bool usable = step.Enabled && (step.Mode != BridgeMode.Custom || HasCustomBridges);
                if (usable)
                {
                    activeRank++;
                }

                RowsPanel.Children.Add(BuildStepRow(index, step, usable ? activeRank : 0));
            }
        }
        finally
        {
            UpdatingControls = false;
        }
    }

    Border BuildStepRow(int index, BridgeFallbackStep step, int rank)
    {
        var row = new Border
        {
            Tag = index,
            Background = UiTheme.SurfaceRaisedBrush,
            BorderBrush = UiTheme.BorderBrush,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(7),
            Padding = new Thickness(8, 6, 8, 6),
            Margin = new Thickness(0, 0, 0, RowSpacing),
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
            Text = "\u22EE\u22EE",
            Foreground = UiTheme.MutedBrush,
            FontWeight = FontWeights.Bold,
            FontSize = 13,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0)
        };
        Grid.SetColumn(grip, 0);

        var badge = new TextBlock
        {
            Text = rank > 0 ? string.Create(CultureInfo.InvariantCulture, $"{rank}.") : "\u2014",
            Foreground = rank > 0 ? UiTheme.AccentBrush : UiTheme.MutedBrush,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center
        };
        Grid.SetColumn(badge, 1);

        List<SelectionOption<BridgeMode>> modeChoices = BridgeFallbacks.SupportedModes
            .Select(mode => new SelectionOption<BridgeMode>(
                mode,
                mode == BridgeMode.Custom && !HasCustomBridges
                    ? $"{LabelFor(mode)} {Strings.BridgeFallbackCustomEmpty}"
                    : LabelFor(mode)))
            .ToList();

        var modeCombo = new ComboBox
        {
            ItemsSource = modeChoices,
            SelectedItem = modeChoices.FirstOrDefault(option => option.Value == step.Mode) ?? modeChoices[0],
            Height = 27,
            Margin = new Thickness(0, 0, 6, 0),
            Opacity = step.Enabled ? 1.0 : DisabledComboOpacity
        };
        modeCombo.SelectionChanged += (_, _) =>
        {
            if (UpdatingControls || row.Tag is not int rowIndex || modeCombo.SelectedItem is not SelectionOption<BridgeMode> picked)
            {
                return;
            }

            if (rowIndex >= 0 && rowIndex < Steps.Count && Steps[rowIndex].Mode != picked.Value)
            {
                Steps[rowIndex] = Steps[rowIndex] with { Mode = picked.Value };
                Log($"UI action: fallback step #{rowIndex + 1} for {PrimaryMode} mode set to {picked.Value}", isRun: IsLogEnabled);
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
            if (UpdatingControls || row.Tag is not int rowIndex || rowIndex < 0 || rowIndex >= Steps.Count)
            {
                return;
            }

            if (!int.TryParse(timeoutBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                timeoutBox.Text = Steps[rowIndex].TimeoutSeconds.ToString(CultureInfo.InvariantCulture);
                return;
            }

            int clamped = Math.Clamp(parsed, BridgeFallbackStep.MinTimeoutSeconds, BridgeFallbackStep.MaxTimeoutSeconds);
            timeoutBox.Text = clamped.ToString(CultureInfo.InvariantCulture);
            if (Steps[rowIndex].TimeoutSeconds != clamped)
            {
                Steps[rowIndex] = Steps[rowIndex] with { TimeoutSeconds = clamped };
                Log($"UI action: fallback step #{rowIndex + 1} ({Steps[rowIndex].Mode}) timeout for {PrimaryMode} set to {clamped}s", isRun: IsLogEnabled);
                Publish();
            }
        }

        timeoutBox.LostFocus += (_, _) => CommitStepTimeout();
        timeoutBox.KeyDown += (_, arguments) =>
        {
            if (arguments.Key == Key.Enter)
            {
                CommitStepTimeout();
                arguments.Handled = true;
            }
        };
        StepTimeoutEditors.Add((timeoutBox, CommitStepTimeout));
        Grid.SetColumn(timeoutBox, 3);

        var unit = new TextBlock
        {
            Text = Strings.BridgeFallbackSecondsUnit,
            Foreground = UiTheme.MutedBrush,
            FontSize = 11.5,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(5, 0, 8, 0)
        };
        Grid.SetColumn(unit, 4);

        var toggle = new CheckBox
        {
            Style = (Style)FindResource(SwitchStyleResourceKey),
            IsChecked = step.Enabled,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0)
        };
        toggle.Click += (_, arguments) =>
        {
            arguments.Handled = true;
            if (UpdatingControls || row.Tag is not int rowIndex || rowIndex < 0 || rowIndex >= Steps.Count)
            {
                return;
            }

            bool enabled = toggle.IsChecked == true;
            if (Steps[rowIndex].Enabled != enabled)
            {
                Steps[rowIndex] = Steps[rowIndex] with { Enabled = enabled };
                Log($"UI action: fallback step #{rowIndex + 1} ({Steps[rowIndex].Mode}) for {PrimaryMode} enabled={enabled}", isRun: IsLogEnabled);
                Render();
                Publish();
            }
        };
        Grid.SetColumn(toggle, 5);

        var removeButton = new Button
        {
            Content = "\u2715",
            Padding = new Thickness(7, 2, 7, 2),
            FontSize = 11,
            VerticalAlignment = VerticalAlignment.Center
        };
        removeButton.Click += (_, arguments) =>
        {
            arguments.Handled = true;
            if (UpdatingControls || row.Tag is not int rowIndex || rowIndex < 0 || rowIndex >= Steps.Count)
            {
                return;
            }

            BridgeFallbackStep removed = Steps[rowIndex];
            Steps.RemoveAt(rowIndex);
            Log($"UI action: removed fallback step #{rowIndex + 1} ({removed.Mode}) from {PrimaryMode}", isRun: IsLogEnabled);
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

    #endregion

    #region Editing and Drag Reordering

    void FlushAllStepTimeouts()
    {
        if (UpdatingControls || !IsEnabled)
        {
            return;
        }

        foreach ((_, Action commit) in StepTimeoutEditors.ToArray())
        {
            commit();
        }
    }

    void CancelActiveDrag()
    {
        Border? row = DraggedRow;
        DraggedRow = null;
        DraggedIndex = -1;
        IsDragging = false;
        StepsBeforeDrag = null;
        if (row is { IsMouseCaptured: true })
        {
            row.ReleaseMouseCapture();
        }
    }

    void OnPrimaryTimeoutLostFocus(object sender, RoutedEventArgs arguments) => CommitPrimaryTimeout();

    void OnPrimaryTimeoutKeyDown(object sender, KeyEventArgs arguments)
    {
        if (arguments.Key == Key.Enter)
        {
            CommitPrimaryTimeout();
            arguments.Handled = true;
        }
    }

    void CommitPrimaryTimeout()
    {
        if (UpdatingControls || !IsEnabled)
        {
            return;
        }

        if (!int.TryParse(PrimaryTimeoutBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
        {
            PrimaryTimeoutBox.Text = PrimaryTimeoutSeconds.ToString(CultureInfo.InvariantCulture);
            return;
        }

        int clamped = Math.Clamp(parsed, BridgeFallbackStep.MinTimeoutSeconds, BridgeFallbackStep.MaxTimeoutSeconds);
        PrimaryTimeoutBox.Text = clamped.ToString(CultureInfo.InvariantCulture);
        if (PrimaryTimeoutSeconds != clamped)
        {
            PrimaryTimeoutSeconds = clamped;
            Log($"UI action: primary timeout for {PrimaryMode} set to {clamped}s", isRun: IsLogEnabled);
            Publish();
        }
    }

    void OnAddStepClick(object sender, RoutedEventArgs arguments)
    {
        if (UpdatingControls || !IsEnabled || Steps.Count >= BridgeFallbackRule.MaxSteps)
        {
            return;
        }

        BridgeMode nextMode = BridgeFallbacks.SupportedModes.FirstOrDefault(mode =>
            mode != PrimaryMode && Steps.All(step => step.Mode != mode));
        if (nextMode == BridgeMode.None)
        {
            nextMode = BridgeFallbacks.SupportedModes.First(mode => mode != PrimaryMode);
        }

        var added = new BridgeFallbackStep(nextMode, BridgeFallbackRule.DefaultTimeoutFor(nextMode), Enabled: true);
        Steps.Add(added);
        Log($"UI action: added fallback step #{Steps.Count} ({added.Mode}, {added.TimeoutSeconds}s) for {PrimaryMode}", isRun: IsLogEnabled);
        Render();
        Publish();
    }

    void OnEndActionChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (UpdatingControls || !IsEnabled || EndActionCombo.SelectedItem is not SelectionOption<BridgeFallbackEndAction> picked)
        {
            return;
        }

        if (EndAction != picked.Value)
        {
            EndAction = picked.Value;
            Log($"UI action: terminal fallback action for {PrimaryMode} set to {EndAction}", isRun: IsLogEnabled);
            Publish();
        }
    }

    void OnResetClick(object sender, RoutedEventArgs arguments)
    {
        if (UpdatingControls || !IsEnabled)
        {
            return;
        }

        BridgeFallbackRule defaults = BridgeFallbackRule.DefaultFor(PrimaryMode);
        PrimaryTimeoutSeconds = defaults.PrimaryTimeoutSeconds;
        Steps = [.. defaults.Steps];
        EndAction = defaults.EndAction;
        Log($"UI action: reset conditional fallback rules for {PrimaryMode} to defaults", isRun: IsLogEnabled);
        Render();
        Publish();
    }

    void OnRowMouseLeftButtonDown(object sender, MouseButtonEventArgs arguments)
    {
        if (!IsEnabled || sender is not Border { Tag: int index } row || IsInteractiveChild(arguments.OriginalSource as DependencyObject, row))
        {
            return;
        }

        DraggedRow = row;
        DraggedIndex = index;
        DragOriginInPanel = arguments.GetPosition(RowsPanel);
        IsDragging = false;
        StepsBeforeDrag = [.. Steps];
        row.CaptureMouse();
        arguments.Handled = true;
    }

    void OnRowMouseMove(object sender, MouseEventArgs arguments)
    {
        if (DraggedRow is null || !ReferenceEquals(sender, DraggedRow) || arguments.LeftButton != MouseButtonState.Pressed)
        {
            return;
        }

        Point current = arguments.GetPosition(RowsPanel);
        double deltaY = current.Y - DragOriginInPanel.Y;

        if (!IsDragging)
        {
            if (Math.Abs(deltaY) < SystemParameters.MinimumVerticalDragDistance)
            {
                return;
            }

            IsDragging = true;
            DraggedRow.BorderBrush = UiTheme.AccentBrush;
            Panel.SetZIndex(DraggedRow, DraggedZIndex);
        }

        if (DraggedRow.RenderTransform is TranslateTransform transform)
        {
            transform.Y = deltaY;
        }

        int visualIndex = RowsPanel.Children.IndexOf(DraggedRow);
        if (visualIndex < 0)
        {
            return;
        }

        if (deltaY < 0 && visualIndex > 0 && RowsPanel.Children[visualIndex - 1] is Border above)
        {
            double stepHeight = above.ActualHeight + RowSpacing;
            if (-deltaY > stepHeight * DragSwapThresholdRatio)
            {
                SwapStepIndices(visualIndex, visualIndex - 1);
                DragOriginInPanel = new Point(DragOriginInPanel.X, DragOriginInPanel.Y - stepHeight);
                MoveVisualChild(visualIndex, visualIndex - 1);
                if (DraggedRow.RenderTransform is TranslateTransform updatedTransform)
                {
                    updatedTransform.Y = current.Y - DragOriginInPanel.Y;
                }

                RefreshRowIndicesAndBadges();
                return;
            }
        }

        if (deltaY > 0 && visualIndex < RowsPanel.Children.Count - 1 && RowsPanel.Children[visualIndex + 1] is Border below)
        {
            double stepHeight = below.ActualHeight + RowSpacing;
            if (deltaY > stepHeight * DragSwapThresholdRatio)
            {
                SwapStepIndices(visualIndex, visualIndex + 1);
                DragOriginInPanel = new Point(DragOriginInPanel.X, DragOriginInPanel.Y + stepHeight);
                MoveVisualChild(visualIndex, visualIndex + 1);
                if (DraggedRow.RenderTransform is TranslateTransform updatedTransform)
                {
                    updatedTransform.Y = current.Y - DragOriginInPanel.Y;
                }

                RefreshRowIndicesAndBadges();
            }
        }
    }

    void OnRowMouseLeftButtonUp(object sender, MouseButtonEventArgs arguments)
    {
        if (DraggedRow is not null && ReferenceEquals(sender, DraggedRow))
        {
            FinishDrag(commit: true);
            arguments.Handled = true;
        }
    }

    void OnRowLostMouseCapture(object sender, MouseEventArgs arguments)
    {
        if (DraggedRow is not null && ReferenceEquals(sender, DraggedRow))
        {
            FinishDrag(commit: true);
        }
    }

    void FinishDrag(bool commit)
    {
        Border? row = DraggedRow;
        bool wasDragging = IsDragging;
        List<BridgeFallbackStep>? before = StepsBeforeDrag;

        DraggedRow = null;
        DraggedIndex = -1;
        IsDragging = false;
        StepsBeforeDrag = null;

        if (row is { IsMouseCaptured: true })
        {
            row.ReleaseMouseCapture();
        }

        int epochBeforeFlush = PublishEpoch;
        FlushAllStepTimeouts();
        Render();

        if (commit && wasDragging && before is not null && !before.SequenceEqual(Steps) && PublishEpoch == epochBeforeFlush)
        {
            Log(
                $"UI action: reordered fallback steps for {PrimaryMode} -> [{string.Join(" -> ", Steps.Select(static step => $"{step.Mode}:{step.TimeoutSeconds}s"))}]",
                isRun: IsLogEnabled);
            Publish();
        }
    }

    void SwapStepIndices(int first, int second)
    {
        if (first >= 0 && first < Steps.Count && second >= 0 && second < Steps.Count && first != second)
        {
            (Steps[first], Steps[second]) = (Steps[second], Steps[first]);
            DraggedIndex = second;
        }
    }

    void MoveVisualChild(int fromIndex, int toIndex)
    {
        UIElement element = RowsPanel.Children[fromIndex];
        RowsPanel.Children.RemoveAt(fromIndex);
        RowsPanel.Children.Insert(toIndex, element);
    }

    void RefreshRowIndicesAndBadges()
    {
        int rank = 0;

        for (int index = 0; index < RowsPanel.Children.Count; index++)
        {
            if (RowsPanel.Children[index] is not Border { Child: Grid grid } border)
            {
                continue;
            }

            border.Tag = index;
            BridgeFallbackStep step = Steps[index];
            bool usable = step.Enabled && (step.Mode != BridgeMode.Custom || HasCustomBridges);
            if (usable)
            {
                rank++;
            }

            if (grid.Children.Count > 1 && grid.Children[1] is TextBlock badge)
            {
                badge.Text = usable ? string.Create(CultureInfo.InvariantCulture, $"{rank}.") : "\u2014";
                badge.Foreground = usable ? UiTheme.AccentBrush : UiTheme.MutedBrush;
            }
        }
    }

    static bool IsInteractiveChild(DependencyObject? source, DependencyObject rowRoot)
    {
        while (source is not null && !ReferenceEquals(source, rowRoot))
        {
            if (source is ButtonBase or TextBoxBase or ComboBox or ComboBoxItem)
            {
                return true;
            }

            source = source is Visual or Visual3D
                ? VisualTreeHelper.GetParent(source)
                : LogicalTreeHelper.GetParent(source);
        }

        return false;
    }

    void Publish()
    {
        PublishEpoch++;
        BridgeFallbackRule updatedRule = new BridgeFallbackRule
        {
            PrimaryTimeoutSeconds = PrimaryTimeoutSeconds,
            Steps = [.. Steps],
            EndAction = EndAction
        }.Normalized(PrimaryMode);

        AllFallbacks = AllFallbacks.WithRule(PrimaryMode, updatedRule);
        FallbacksChanged?.Invoke(AllFallbacks);
    }

    #endregion
}
