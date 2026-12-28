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
        CancelActiveDrag();
        HintText.Text = Strings.BridgeFallbackHint;
        AddStepButton.Content = Strings.BridgeFallbackAddStep;
        AddStepButton.ToolTip = Strings.TipBridgeFallbackAddStep;
        ResetButton.ToolTip = Strings.TipBridgeFallbackReset;
        PrimaryBadgeText.Text = Strings.BridgeFallbackStartLabel;
        PrimaryTimeoutBox.ToolTip = Strings.TipBridgeFallbackPrimaryTimeout;
        PrimarySuffixText.Text = Strings.BridgeFallbackIfFailsSuffix;
        EndActionLabel.Text = Strings.BridgeFallbackEndLabel;
        EndActionLabel.ToolTip = Strings.TipBridgeFallbackEndCombo;
        ComboTooltip.SetMenuDescription(EndActionCombo, Strings.TipBridgeFallbackEndCombo);
        Render();
    }

    /// <summary>Returns the localized detailed tooltip description for <paramref name="mode"/>.</summary>
    /// <param name="mode">Bridge transport mode.</param>
    /// <param name="hasCustomBridges">Whether custom bridge lines are configured on the active profile.</param>
    /// <returns>Localized option explanation text.</returns>
    public static string DescriptionFor(BridgeMode mode, bool hasCustomBridges = true) => mode switch
    {
        BridgeMode.None => Strings.TipBridgeNoneItem,
        BridgeMode.Obfs4 => Strings.TipBridgeObfs4Item,
        BridgeMode.Snowflake => Strings.TipBridgeSnowflakeItem,
        BridgeMode.Meek => Strings.TipBridgeMeekItem,
        BridgeMode.Custom => hasCustomBridges
            ? Strings.TipBridgeCustomItem
            : $"{Strings.TipBridgeCustomItem} {Strings.TipBridgeCustomEmptyNote}",
        _ => string.Empty
    };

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

    /// <summary>Rebuilds the card header, primary timeout box, terminal-action dropdown, and draggable step rows.</summary>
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
                new(
                    BridgeFallbackEndAction.RestartChain,
                    Strings.BridgeFallbackEndRestart,
                    Strings.TipBridgeFallbackEndRestartItem),
                new(
                    BridgeFallbackEndAction.StayObfs4,
                    string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeObfs4),
                    string.Format(CultureInfo.CurrentCulture, Strings.TipBridgeFallbackEndStayItemFormat, Strings.BridgeObfs4)),
                new(
                    BridgeFallbackEndAction.StayMeek,
                    string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeMeek),
                    string.Format(CultureInfo.CurrentCulture, Strings.TipBridgeFallbackEndStayItemFormat, Strings.BridgeMeek)),
                new(
                    BridgeFallbackEndAction.StaySnowflake,
                    string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeSnowflake),
                    string.Format(CultureInfo.CurrentCulture, Strings.TipBridgeFallbackEndStayItemFormat, Strings.BridgeSnowflake)),
                new(
                    BridgeFallbackEndAction.StayCustom,
                    string.Format(CultureInfo.CurrentCulture, Strings.BridgeFallbackEndStayFormat, Strings.BridgeCustom),
                    string.Format(CultureInfo.CurrentCulture, Strings.TipBridgeFallbackEndStayItemFormat, Strings.BridgeCustom))
            ];
            EndActionCombo.ItemsSource = endChoices;
            EndActionCombo.SelectedItem = endChoices.FirstOrDefault(option => option.Value == EndAction) ?? endChoices[0];
            ComboTooltip.Refresh(EndActionCombo);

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

    /// <summary>Constructs one draggable fallback step row with mode selector, timeout box, enable switch, and remove button.</summary>
    /// <param name="index">Zero-based index of <paramref name="step"/> in <see cref="Steps"/>.</param>
    /// <param name="step">Fallback step model to render.</param>
    /// <param name="rank">One-based active execution rank, or <c>0</c> when disabled or missing custom lines.</param>
    /// <returns>Configured row <see cref="Border"/>.</returns>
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
            Margin = new Thickness(0, 0, 6, 0),
            ToolTip = Strings.TipBridgeFallbackDragGrip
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
                    : LabelFor(mode),
                DescriptionFor(mode, HasCustomBridges)))
            .ToList();

        var modeCombo = new ComboBox
        {
            ItemsSource = modeChoices,
            SelectedItem = modeChoices.FirstOrDefault(option => option.Value == step.Mode) ?? modeChoices[0],
            Height = 27,
            Margin = new Thickness(0, 0, 6, 0),
            Opacity = step.Enabled ? 1.0 : DisabledComboOpacity
        };
        ComboTooltip.SetMenuDescription(modeCombo, Strings.TipBridgeFallbackStepModeCombo);
        ComboTooltip.Refresh(modeCombo);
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
            Cursor = Cursors.IBeam,
            ToolTip = Strings.TipBridgeFallbackStepTimeout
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
            Margin = new Thickness(0, 0, 6, 0),
            ToolTip = Strings.TipBridgeFallbackStepToggle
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
            VerticalAlignment = VerticalAlignment.Center,
            ToolTip = Strings.TipBridgeFallbackStepRemove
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

    /// <summary>Invokes every registered step timeout commit callback to flush uncommitted text edits.</summary>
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

    /// <summary>Aborts any in-progress mouse drag operation and releases mouse capture cleanly.</summary>
    void CancelActiveDrag()
    {
        Border? row = DraggedRow;
        DraggedRow = null;
        IsDragging = false;
        StepsBeforeDrag = null;
        if (row is { IsMouseCaptured: true })
        {
            row.ReleaseMouseCapture();
        }
    }

    /// <summary>Commits the primary bridge timeout when focus leaves <c>PrimaryTimeoutBox</c>.</summary>
    /// <param name="sender">Primary timeout text box.</param>
    /// <param name="arguments">Lost-focus event arguments.</param>
    void OnPrimaryTimeoutLostFocus(object sender, RoutedEventArgs arguments) => CommitPrimaryTimeout();

    /// <summary>Commits the primary bridge timeout when Enter is pressed in <c>PrimaryTimeoutBox</c>.</summary>
    /// <param name="sender">Primary timeout text box.</param>
    /// <param name="arguments">Key-down event arguments.</param>
    void OnPrimaryTimeoutKeyDown(object sender, KeyEventArgs arguments)
    {
        if (arguments.Key == Key.Enter)
        {
            CommitPrimaryTimeout();
            arguments.Handled = true;
        }
    }

    /// <summary>Parses, clamps, and publishes any modified value in <c>PrimaryTimeoutBox</c>.</summary>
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

    /// <summary>Appends a new fallback step choosing the first unused supported bridge mode.</summary>
    /// <param name="sender">Clicked Add Step button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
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

    /// <summary>Publishes a newly selected terminal fallback end-action.</summary>
    /// <param name="sender">End-action dropdown control.</param>
    /// <param name="arguments">Selection-changed event arguments.</param>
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

    /// <summary>Resets the active primary bridge mode's fallback chain to its compiled defaults.</summary>
    /// <param name="sender">Clicked reset button.</param>
    /// <param name="arguments">Click routed event arguments.</param>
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

    /// <summary>Begins tracking a potential vertical drag reorder when the user presses on a row's non-interactive chrome.</summary>
    /// <param name="sender">Pressed step row border.</param>
    /// <param name="arguments">Mouse button down event arguments.</param>
    void OnRowMouseLeftButtonDown(object sender, MouseButtonEventArgs arguments)
    {
        if (!IsEnabled || sender is not Border { Tag: int } row || IsInteractiveChild(arguments.OriginalSource as DependencyObject, row))
        {
            return;
        }

        DraggedRow = row;
        DragOriginInPanel = arguments.GetPosition(RowsPanel);
        IsDragging = false;
        StepsBeforeDrag = [.. Steps];
        row.CaptureMouse();
        arguments.Handled = true;
    }

    /// <summary>Translates the dragged step row vertically and swaps neighboring steps once past <see cref="DragSwapThresholdRatio"/>.</summary>
    /// <param name="sender">Dragged step row border.</param>
    /// <param name="arguments">Mouse move event arguments.</param>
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

    /// <summary>Completes and commits an active drag reorder when the left mouse button is released.</summary>
    /// <param name="sender">Released step row border.</param>
    /// <param name="arguments">Mouse button up event arguments.</param>
    void OnRowMouseLeftButtonUp(object sender, MouseButtonEventArgs arguments)
    {
        if (DraggedRow is not null && ReferenceEquals(sender, DraggedRow))
        {
            FinishDrag(commit: true);
            arguments.Handled = true;
        }
    }

    /// <summary>Completes an active drag reorder if Windows revokes mouse capture mid-gesture.</summary>
    /// <param name="sender">Step row losing mouse capture.</param>
    /// <param name="arguments">Mouse event arguments.</param>
    void OnRowLostMouseCapture(object sender, MouseEventArgs arguments)
    {
        if (DraggedRow is not null && ReferenceEquals(sender, DraggedRow))
        {
            FinishDrag(commit: true);
        }
    }

    /// <summary>Releases drag state, re-renders clean row visuals, and publishes the new step order if changed.</summary>
    /// <param name="commit">Whether to publish reordered steps to <see cref="FallbacksChanged"/>.</param>
    void FinishDrag(bool commit)
    {
        Border? row = DraggedRow;
        bool wasDragging = IsDragging;
        List<BridgeFallbackStep>? before = StepsBeforeDrag;

        DraggedRow = null;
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

    /// <summary>Swaps two entries in <see cref="Steps"/> during drag reordering.</summary>
    /// <param name="first">First step index.</param>
    /// <param name="second">Second step index.</param>
    void SwapStepIndices(int first, int second)
    {
        if (first >= 0 && first < Steps.Count && second >= 0 && second < Steps.Count && first != second)
        {
            (Steps[first], Steps[second]) = (Steps[second], Steps[first]);
        }
    }

    /// <summary>Moves a rendered row element inside <c>RowsPanel.Children</c> from <paramref name="fromIndex"/> to <paramref name="toIndex"/>.</summary>
    /// <param name="fromIndex">Current child index.</param>
    /// <param name="toIndex">Target child index.</param>
    void MoveVisualChild(int fromIndex, int toIndex)
    {
        UIElement element = RowsPanel.Children[fromIndex];
        RowsPanel.Children.RemoveAt(fromIndex);
        RowsPanel.Children.Insert(toIndex, element);
    }

    /// <summary>Updates row <see cref="FrameworkElement.Tag"/> indices and 1-based active step rank badges in place during drag.</summary>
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

    /// <summary>Checks whether <paramref name="source"/> lies inside a button, text box, or combo box within <paramref name="rowRoot"/>.</summary>
    /// <param name="source">Hit-tested visual or logical descendant.</param>
    /// <param name="rowRoot">Containing step row root border.</param>
    /// <returns><c>true</c> when the click targeted an interactive child control rather than the drag surface.</returns>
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

    /// <summary>Normalizes the edited rule for <see cref="PrimaryMode"/> and raises <see cref="FallbacksChanged"/>.</summary>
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
