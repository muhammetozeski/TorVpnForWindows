using System.Globalization;
using System.Windows.Data;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Ui;

/// <summary>Maps each <see cref="LogSource"/> stream to its frozen theme foreground brush.</summary>
public sealed class LogSourceToBrushConverter : IValueConverter
{
    /// <summary>Converts a <see cref="LogSource"/> value into the matching frozen brush from <see cref="UiTheme"/>.</summary>
    /// <param name="value">Source stream identifier bound from <see cref="LogEntry.Source"/>.</param>
    /// <param name="targetType">Target WPF dependency property type.</param>
    /// <param name="parameter">Unused converter parameter.</param>
    /// <param name="culture">Formatting culture supplied by WPF.</param>
    /// <returns>Frozen foreground brush for the log entry.</returns>
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value switch
        {
            LogSource.App => UiTheme.LogAppBrush,
            LogSource.Tor => UiTheme.LogTorBrush,
            LogSource.SingBox => UiTheme.LogSingBoxBrush,
            _ => UiTheme.MutedBrush
        };

    /// <summary>One-way converter; reverse conversion is unsupported.</summary>
    /// <param name="value">Unused target value.</param>
    /// <param name="targetType">Unused source type.</param>
    /// <param name="parameter">Unused converter parameter.</param>
    /// <param name="culture">Unused culture.</param>
    /// <returns>Always throws <see cref="NotSupportedException"/>.</returns>
    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException("Log colouring is display only.");
}
