namespace TorVpnForWindows.Ui;

/// <summary>Exposes localized label and detailed option description for rich <c>ComboBox</c> tooltips.</summary>
public interface ITooltipOption
{
    /// <summary>Localized display caption shown inside the picker.</summary>
    string Label { get; }

    /// <summary>Optional detailed explanation of what selecting this option actually does.</summary>
    string? Description { get; }
}

/// <summary>
/// Shared typed picker item bound to WPF <c>ComboBox</c> controls across <see cref="MainWindow"/>,
/// <see cref="BridgeFallbacksCard"/>, <see cref="ProgramListWindow"/>, and <see cref="AdvancedSettingsCard"/>.
/// </summary>
/// <typeparam name="T">Underlying strongly typed option value.</typeparam>
/// <param name="Value">Typed option value stored when selected.</param>
/// <param name="Label">Localized display text shown in the dropdown.</param>
/// <param name="Description">Optional detailed tooltip description specific to this choice.</param>
public sealed record SelectionOption<T>(T Value, string Label, string? Description = null) : ITooltipOption
{
    /// <summary>Returns <see cref="Label"/> so custom <c>ComboBox</c> templates never render raw record debug text.</summary>
    /// <returns>Display text of this option.</returns>
    public override string ToString() => Label;
}
