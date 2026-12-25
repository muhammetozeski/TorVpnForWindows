namespace TorVpnForWindows.Ui;

/// <summary>
/// Shared typed picker item bound to WPF <c>ComboBox</c> controls across <see cref="MainWindow"/>,
/// <see cref="BridgeFallbacksCard"/>, and <see cref="AdvancedSettingsCard"/>.
/// </summary>
/// <typeparam name="T">Underlying strongly typed option value.</typeparam>
/// <param name="Value">Typed option value stored when selected.</param>
/// <param name="Label">Localized display text shown in the dropdown.</param>
public sealed record SelectionOption<T>(T Value, string Label)
{
    /// <summary>Returns <see cref="Label"/> for default WPF item presentation.</summary>
    /// <returns>Display text of this option.</returns>
    public override string ToString() => Label;
}
