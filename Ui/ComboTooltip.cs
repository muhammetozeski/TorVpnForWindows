using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Composes two-part tooltips for <see cref="ComboBox"/> controls and their <see cref="ComboBoxItem"/>
/// rows so hovering either the closed picker or any dropdown item displays both the setting's overall
/// explanation and the hovered/selected item's specific explanation.
/// </summary>
public static class ComboTooltip
{
    const double DividerHeight = 1;
    const double MaxCardWidth = 390;

    /// <summary>Attached property storing the localized explanation of the <see cref="ComboBox"/> setting itself.</summary>
    public static readonly DependencyProperty MenuDescriptionProperty = DependencyProperty.RegisterAttached(
        "MenuDescription",
        typeof(string),
        typeof(ComboTooltip),
        new PropertyMetadata(null, OnMenuDescriptionChanged));

    static ComboTooltip()
    {
        EventManager.RegisterClassHandler(
            typeof(ComboBoxItem),
            FrameworkElement.ToolTipOpeningEvent,
            new ToolTipEventHandler(OnComboBoxItemToolTipOpening));
        EventManager.RegisterClassHandler(
            typeof(ComboBoxItem),
            UIElement.MouseEnterEvent,
            new System.Windows.Input.MouseEventHandler(OnComboBoxItemMouseEnter));
    }

    /// <summary>Gets the setting-level tooltip description attached to <paramref name="element"/>.</summary>
    /// <param name="element">Target <see cref="DependencyObject"/>.</param>
    /// <returns>Menu description text, or <c>null</c>.</returns>
    public static string? GetMenuDescription(DependencyObject element) =>
        (string?)element.GetValue(MenuDescriptionProperty);

    /// <summary>Attaches a setting-level tooltip description to a <see cref="ComboBox"/> and keeps its tooltip synchronized.</summary>
    /// <param name="element">Target <see cref="DependencyObject"/> (typically a <see cref="ComboBox"/>).</param>
    /// <param name="value">Localized explanation of the dropdown setting itself.</param>
    public static void SetMenuDescription(DependencyObject element, string? value) =>
        element.SetValue(MenuDescriptionProperty, value);

    /// <summary>Rebuilds the combined tooltip on <paramref name="comboBox"/> for its currently selected item.</summary>
    /// <param name="comboBox">Target <see cref="ComboBox"/>.</param>
    public static void Refresh(ComboBox comboBox)
    {
        ArgumentNullException.ThrowIfNull(comboBox);
        string? menuDescription = GetMenuDescription(comboBox);
        comboBox.ToolTip = BuildTooltipContent(menuDescription, comboBox.SelectedItem);
        ToolTipService.SetInitialShowDelay(comboBox, 250);
        ToolTipService.SetShowDuration(comboBox, 25000);
    }

    static void OnMenuDescriptionChanged(DependencyObject target, DependencyPropertyChangedEventArgs arguments)
    {
        if (target is not ComboBox comboBox)
        {
            return;
        }

        comboBox.SelectionChanged -= OnComboBoxSelectionChanged;
        comboBox.SelectionChanged += OnComboBoxSelectionChanged;
        Refresh(comboBox);
    }

    static void OnComboBoxSelectionChanged(object sender, SelectionChangedEventArgs arguments)
    {
        if (sender is ComboBox comboBox)
        {
            Refresh(comboBox);
        }
    }

    static void OnComboBoxItemMouseEnter(object sender, System.Windows.Input.MouseEventArgs arguments)
    {
        if (sender is ComboBoxItem item)
        {
            SyncComboBoxItemTooltip(item);
        }
    }

    static void OnComboBoxItemToolTipOpening(object sender, ToolTipEventArgs arguments)
    {
        if (sender is ComboBoxItem item)
        {
            SyncComboBoxItemTooltip(item);
        }
    }

    static void SyncComboBoxItemTooltip(ComboBoxItem item)
    {
        ComboBox? parent = ItemsControl.ItemsControlFromItemContainer(item) as ComboBox;
        string? menuDescription = parent is not null ? GetMenuDescription(parent) : null;
        object? data = parent is not null
            ? parent.ItemContainerGenerator.ItemFromContainer(item)
            : item.DataContext;
        object? content = BuildTooltipContent(menuDescription, data);
        item.ToolTip = content;
        ToolTipService.SetInitialShowDelay(item, 220);
        ToolTipService.SetShowDuration(item, 25000);
    }

    /// <summary>Builds a themed two-section WPF tooltip panel combining <paramref name="menuDescription"/> and <paramref name="optionItem"/>.</summary>
    /// <param name="menuDescription">Overall description of the dropdown setting.</param>
    /// <param name="optionItem">Selected or hovered item (implementing <see cref="ITooltipOption"/> when option-level text exists).</param>
    /// <returns>Two-section <see cref="StackPanel"/>, plain string fallback, or <c>null</c>.</returns>
    internal static object? BuildTooltipContent(string? menuDescription, object? optionItem)
    {
        string? cleanMenu = string.IsNullOrWhiteSpace(menuDescription) ? null : menuDescription.Trim();
        string? itemLabel = null;
        string? itemDescription = null;

        if (optionItem is ITooltipOption tooltipOption)
        {
            itemLabel = string.IsNullOrWhiteSpace(tooltipOption.Label) ? null : tooltipOption.Label.Trim();
            itemDescription = string.IsNullOrWhiteSpace(tooltipOption.Description) ? null : tooltipOption.Description.Trim();
        }

        if (cleanMenu is null && itemDescription is null)
        {
            return null;
        }

        if (itemDescription is null)
        {
            return cleanMenu;
        }

        var panel = new StackPanel { MaxWidth = MaxCardWidth };
        if (cleanMenu is not null)
        {
            panel.Children.Add(new TextBlock
            {
                Text = cleanMenu,
                Foreground = UiTheme.TextBrush,
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap
            });
            panel.Children.Add(new Border
            {
                Height = DividerHeight,
                Background = UiTheme.BorderBrush,
                Margin = new Thickness(0, 7, 0, 7)
            });
        }

        var optionHeader = new TextBlock
        {
            Text = itemLabel is not null ? $"\u25B8 {itemLabel}" : string.Empty,
            Foreground = UiTheme.AccentBrush,
            FontWeight = FontWeights.SemiBold,
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap,
            Visibility = itemLabel is not null ? Visibility.Visible : Visibility.Collapsed
        };
        var optionBody = new TextBlock
        {
            Text = itemDescription,
            Foreground = UiTheme.MutedBrush,
            FontSize = 11.5,
            Margin = new Thickness(0, itemLabel is not null ? 2 : 0, 0, 0),
            TextWrapping = TextWrapping.Wrap
        };
        panel.Children.Add(optionHeader);
        panel.Children.Add(optionBody);
        return panel;
    }
}
