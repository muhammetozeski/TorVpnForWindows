using System.Windows;
using System.Windows.Media;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Single source of truth for every application color, frozen <see cref="SolidColorBrush"/>,
/// and XAML resource key so visual palette changes require editing one line here.
/// </summary>
public static class UiTheme
{
    /// <summary>Dynamic resource key holding the localized tooltip text for setting reset buttons.</summary>
    public const string SettingResetTextResourceKey = "SettingResetText";

    /// <summary>Tag applied to the main power button while connecting, reconnecting, or disconnecting.</summary>
    public const string PowerButtonWorkingTag = "Working";

    /// <summary>Window background color.</summary>
    public static readonly Color BackgroundColor = Color.FromArgb(0xFF, 0x13, 0x15, 0x1A);

    /// <summary>Primary card surface color.</summary>
    public static readonly Color SurfaceColor = Color.FromArgb(0xFF, 0x1B, 0x1E, 0x26);

    /// <summary>Elevated button, picker, and hover surface color.</summary>
    public static readonly Color SurfaceRaisedColor = Color.FromArgb(0xFF, 0x23, 0x27, 0x33);

    /// <summary>Button mouse-over fill color.</summary>
    public static readonly Color SurfaceHoverColor = Color.FromArgb(0xFF, 0x2C, 0x31, 0x40);

    /// <summary>Button pressed fill color.</summary>
    public static readonly Color SurfacePressedColor = Color.FromArgb(0xFF, 0x37, 0x3D, 0x4E);

    /// <summary>Toggle switch off-state track color.</summary>
    public static readonly Color SwitchTrackOffColor = Color.FromArgb(0xFF, 0x34, 0x3A, 0x49);

    /// <summary>Highlighted dropdown item background color.</summary>
    public static readonly Color ComboHighlightColor = Color.FromArgb(0xFF, 0x34, 0x3B, 0x4C);

    /// <summary>Text input field background color.</summary>
    public static readonly Color InputBackgroundColor = Color.FromArgb(0xFF, 0x14, 0x17, 0x1E);

    /// <summary>Progress bar background track color.</summary>
    public static readonly Color ProgressTrackColor = Color.FromArgb(0xFF, 0x26, 0x2B, 0x37);

    /// <summary>Scrollbar thumb resting color.</summary>
    public static readonly Color ScrollBarThumbColor = Color.FromArgb(0xFF, 0x3A, 0x41, 0x52);

    /// <summary>Scrollbar thumb hover color.</summary>
    public static readonly Color ScrollBarThumbHoverColor = Color.FromArgb(0xFF, 0x55, 0x61, 0x80);

    /// <summary>Subtle divider and card border color.</summary>
    public static readonly Color BorderColor = Color.FromArgb(0xFF, 0x2E, 0x33, 0x42);

    /// <summary>Primary foreground text color.</summary>
    public static readonly Color TextColor = Color.FromArgb(0xFF, 0xE7, 0xEA, 0xF2);

    /// <summary>Secondary muted label and hint text color.</summary>
    public static readonly Color MutedColor = Color.FromArgb(0xFF, 0x8D, 0x96, 0xAC);

    /// <summary>Primary brand accent color.</summary>
    public static readonly Color AccentColor = Color.FromArgb(0xFF, 0x8B, 0x5C, 0xF6);

    /// <summary>Deep accent color.</summary>
    public static readonly Color AccentDeepColor = Color.FromArgb(0xFF, 0x6D, 0x28, 0xD9);

    /// <summary>Translucent accent pill fill color derived from <see cref="AccentColor"/>.</summary>
    public static readonly Color AccentSoftTintColor = Color.FromArgb(0x22, AccentColor.R, AccentColor.G, AccentColor.B);

    /// <summary>Translucent accent highlight fill for modified advanced-setting rows derived from <see cref="AccentColor"/>.</summary>
    public static readonly Color ModifiedRowTintColor = Color.FromArgb(0x1E, AccentColor.R, AccentColor.G, AccentColor.B);

    /// <summary>Translucent accent border for modified advanced-setting rows derived from <see cref="AccentColor"/>.</summary>
    public static readonly Color ModifiedRowBorderColor = Color.FromArgb(0x66, AccentColor.R, AccentColor.G, AccentColor.B);

    /// <summary>Connected / healthy status indicator color.</summary>
    public static readonly Color SuccessColor = Color.FromArgb(0xFF, 0x3F, 0xB9, 0x50);

    /// <summary>Error / blocked / danger status indicator color.</summary>
    public static readonly Color DangerColor = Color.FromArgb(0xFF, 0xF8, 0x51, 0x49);

    /// <summary>Connecting / warning status indicator color.</summary>
    public static readonly Color WarningColor = Color.FromArgb(0xFF, 0xD9, 0xA4, 0x41);

    /// <summary>World map landmass fill color.</summary>
    public static readonly Color MapLandFillColor = Color.FromArgb(0xFF, 0x2B, 0x31, 0x41);

    /// <summary>World map coastline stroke color.</summary>
    public static readonly Color MapLandStrokeColor = Color.FromArgb(0xFF, 0x3A, 0x42, 0x56);

    /// <summary>Dark log viewer container surface color.</summary>
    public static readonly Color LogSurfaceColor = Color.FromArgb(0xFF, 0x10, 0x13, 0x19);

    /// <summary>Translucent floating toast backdrop color.</summary>
    public static readonly Color ToastBackdropColor = Color.FromArgb(0xCC, 0x00, 0x00, 0x00);

    /// <summary>Log line foreground color for application messages.</summary>
    public static readonly Color LogAppColor = Color.FromArgb(0xFF, 0xD7, 0xDC, 0xE8);

    /// <summary>Log line foreground color for Tor process output.</summary>
    public static readonly Color LogTorColor = Color.FromArgb(0xFF, 0xB7, 0x94, 0xF6);

    /// <summary>Log line foreground color for <c>sing-box</c> process output.</summary>
    public static readonly Color LogSingBoxColor = Color.FromArgb(0xFF, 0x6F, 0xBF, 0x8B);

    /// <summary>High-contrast foreground and stroke color rendered over accent surfaces and dark toast backdrops.</summary>
    public static readonly Color ContrastTextColor = Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF);

    /// <summary>Drop-shadow color rendered behind floating dropdown popups.</summary>
    public static readonly Color PopupShadowColor = Color.FromArgb(0xFF, 0x00, 0x00, 0x00);

    /// <summary>Frozen brush for <see cref="BackgroundColor"/>.</summary>
    public static readonly SolidColorBrush BackgroundBrush = Freeze(BackgroundColor);

    /// <summary>Frozen brush for <see cref="SurfaceColor"/>.</summary>
    public static readonly SolidColorBrush SurfaceBrush = Freeze(SurfaceColor);

    /// <summary>Frozen brush for <see cref="SurfaceRaisedColor"/>.</summary>
    public static readonly SolidColorBrush SurfaceRaisedBrush = Freeze(SurfaceRaisedColor);

    /// <summary>Frozen brush for <see cref="SurfaceHoverColor"/>.</summary>
    public static readonly SolidColorBrush SurfaceHoverBrush = Freeze(SurfaceHoverColor);

    /// <summary>Frozen brush for <see cref="SurfacePressedColor"/>.</summary>
    public static readonly SolidColorBrush SurfacePressedBrush = Freeze(SurfacePressedColor);

    /// <summary>Frozen brush for <see cref="SwitchTrackOffColor"/>.</summary>
    public static readonly SolidColorBrush SwitchTrackOffBrush = Freeze(SwitchTrackOffColor);

    /// <summary>Frozen brush for <see cref="ComboHighlightColor"/>.</summary>
    public static readonly SolidColorBrush ComboHighlightBrush = Freeze(ComboHighlightColor);

    /// <summary>Frozen brush for <see cref="InputBackgroundColor"/>.</summary>
    public static readonly SolidColorBrush InputBackgroundBrush = Freeze(InputBackgroundColor);

    /// <summary>Frozen brush for <see cref="ProgressTrackColor"/>.</summary>
    public static readonly SolidColorBrush ProgressTrackBrush = Freeze(ProgressTrackColor);

    /// <summary>Frozen brush for <see cref="ScrollBarThumbColor"/>.</summary>
    public static readonly SolidColorBrush ScrollBarThumbBrush = Freeze(ScrollBarThumbColor);

    /// <summary>Frozen brush for <see cref="ScrollBarThumbHoverColor"/>.</summary>
    public static readonly SolidColorBrush ScrollBarThumbHoverBrush = Freeze(ScrollBarThumbHoverColor);

    /// <summary>Frozen brush for <see cref="BorderColor"/>.</summary>
    public static readonly SolidColorBrush BorderBrush = Freeze(BorderColor);

    /// <summary>Frozen brush for <see cref="TextColor"/>.</summary>
    public static readonly SolidColorBrush TextBrush = Freeze(TextColor);

    /// <summary>Frozen brush for <see cref="MutedColor"/>.</summary>
    public static readonly SolidColorBrush MutedBrush = Freeze(MutedColor);

    /// <summary>Frozen brush for <see cref="AccentColor"/>.</summary>
    public static readonly SolidColorBrush AccentBrush = Freeze(AccentColor);

    /// <summary>Frozen brush for <see cref="AccentDeepColor"/>.</summary>
    public static readonly SolidColorBrush AccentDeepBrush = Freeze(AccentDeepColor);

    /// <summary>Frozen brush for <see cref="AccentSoftTintColor"/>.</summary>
    public static readonly SolidColorBrush AccentSoftTintBrush = Freeze(AccentSoftTintColor);

    /// <summary>Frozen brush for <see cref="ModifiedRowTintColor"/>.</summary>
    public static readonly SolidColorBrush ModifiedRowTintBrush = Freeze(ModifiedRowTintColor);

    /// <summary>Frozen brush for <see cref="ModifiedRowBorderColor"/>.</summary>
    public static readonly SolidColorBrush ModifiedRowBorderBrush = Freeze(ModifiedRowBorderColor);

    /// <summary>Frozen brush for <see cref="SuccessColor"/>.</summary>
    public static readonly SolidColorBrush SuccessBrush = Freeze(SuccessColor);

    /// <summary>Frozen brush for <see cref="DangerColor"/>.</summary>
    public static readonly SolidColorBrush DangerBrush = Freeze(DangerColor);

    /// <summary>Frozen brush for <see cref="WarningColor"/>.</summary>
    public static readonly SolidColorBrush WarningBrush = Freeze(WarningColor);

    /// <summary>Frozen brush for <see cref="MapLandFillColor"/>.</summary>
    public static readonly SolidColorBrush MapLandFillBrush = Freeze(MapLandFillColor);

    /// <summary>Frozen brush for <see cref="MapLandStrokeColor"/>.</summary>
    public static readonly SolidColorBrush MapLandStrokeBrush = Freeze(MapLandStrokeColor);

    /// <summary>Frozen brush for <see cref="LogSurfaceColor"/>.</summary>
    public static readonly SolidColorBrush LogSurfaceBrush = Freeze(LogSurfaceColor);

    /// <summary>Frozen brush for <see cref="ToastBackdropColor"/>.</summary>
    public static readonly SolidColorBrush ToastBackdropBrush = Freeze(ToastBackdropColor);

    /// <summary>Frozen brush for <see cref="LogAppColor"/>.</summary>
    public static readonly SolidColorBrush LogAppBrush = Freeze(LogAppColor);

    /// <summary>Frozen brush for <see cref="LogTorColor"/>.</summary>
    public static readonly SolidColorBrush LogTorBrush = Freeze(LogTorColor);

    /// <summary>Frozen brush for <see cref="LogSingBoxColor"/>.</summary>
    public static readonly SolidColorBrush LogSingBoxBrush = Freeze(LogSingBoxColor);

    /// <summary>Frozen brush for <see cref="ContrastTextColor"/>.</summary>
    public static readonly SolidColorBrush ContrastTextBrush = Freeze(ContrastTextColor);

    /// <summary>Frozen brush for <see cref="PopupShadowColor"/>.</summary>
    public static readonly SolidColorBrush PopupShadowBrush = Freeze(PopupShadowColor);

    /// <summary>Map of all theme color resource keys published to WPF resource dictionaries.</summary>
    public static readonly IReadOnlyDictionary<string, Color> PaletteColors = new Dictionary<string, Color>(StringComparer.Ordinal)
    {
        [nameof(BackgroundColor)] = BackgroundColor,
        [nameof(SurfaceColor)] = SurfaceColor,
        [nameof(SurfaceRaisedColor)] = SurfaceRaisedColor,
        [nameof(SurfaceHoverColor)] = SurfaceHoverColor,
        [nameof(SurfacePressedColor)] = SurfacePressedColor,
        [nameof(SwitchTrackOffColor)] = SwitchTrackOffColor,
        [nameof(ComboHighlightColor)] = ComboHighlightColor,
        [nameof(InputBackgroundColor)] = InputBackgroundColor,
        [nameof(ProgressTrackColor)] = ProgressTrackColor,
        [nameof(ScrollBarThumbColor)] = ScrollBarThumbColor,
        [nameof(ScrollBarThumbHoverColor)] = ScrollBarThumbHoverColor,
        [nameof(BorderColor)] = BorderColor,
        [nameof(TextColor)] = TextColor,
        [nameof(MutedColor)] = MutedColor,
        [nameof(AccentColor)] = AccentColor,
        [nameof(AccentDeepColor)] = AccentDeepColor,
        [nameof(AccentSoftTintColor)] = AccentSoftTintColor,
        [nameof(ModifiedRowTintColor)] = ModifiedRowTintColor,
        [nameof(ModifiedRowBorderColor)] = ModifiedRowBorderColor,
        [nameof(SuccessColor)] = SuccessColor,
        [nameof(DangerColor)] = DangerColor,
        [nameof(WarningColor)] = WarningColor,
        [nameof(MapLandFillColor)] = MapLandFillColor,
        [nameof(MapLandStrokeColor)] = MapLandStrokeColor,
        [nameof(LogSurfaceColor)] = LogSurfaceColor,
        [nameof(ToastBackdropColor)] = ToastBackdropColor,
        [nameof(LogAppColor)] = LogAppColor,
        [nameof(LogTorColor)] = LogTorColor,
        [nameof(LogSingBoxColor)] = LogSingBoxColor,
        [nameof(ContrastTextColor)] = ContrastTextColor,
        [nameof(PopupShadowColor)] = PopupShadowColor
    };

    /// <summary>Map of all frozen theme brush resource keys published to WPF resource dictionaries.</summary>
    public static readonly IReadOnlyDictionary<string, SolidColorBrush> PaletteBrushes = new Dictionary<string, SolidColorBrush>(StringComparer.Ordinal)
    {
        [nameof(BackgroundBrush)] = BackgroundBrush,
        [nameof(SurfaceBrush)] = SurfaceBrush,
        [nameof(SurfaceRaisedBrush)] = SurfaceRaisedBrush,
        [nameof(SurfaceHoverBrush)] = SurfaceHoverBrush,
        [nameof(SurfacePressedBrush)] = SurfacePressedBrush,
        [nameof(SwitchTrackOffBrush)] = SwitchTrackOffBrush,
        [nameof(ComboHighlightBrush)] = ComboHighlightBrush,
        [nameof(InputBackgroundBrush)] = InputBackgroundBrush,
        [nameof(ProgressTrackBrush)] = ProgressTrackBrush,
        [nameof(ScrollBarThumbBrush)] = ScrollBarThumbBrush,
        [nameof(ScrollBarThumbHoverBrush)] = ScrollBarThumbHoverBrush,
        [nameof(BorderBrush)] = BorderBrush,
        [nameof(TextBrush)] = TextBrush,
        [nameof(MutedBrush)] = MutedBrush,
        [nameof(AccentBrush)] = AccentBrush,
        [nameof(AccentDeepBrush)] = AccentDeepBrush,
        [nameof(AccentSoftTintBrush)] = AccentSoftTintBrush,
        [nameof(ModifiedRowTintBrush)] = ModifiedRowTintBrush,
        [nameof(ModifiedRowBorderBrush)] = ModifiedRowBorderBrush,
        [nameof(SuccessBrush)] = SuccessBrush,
        [nameof(DangerBrush)] = DangerBrush,
        [nameof(WarningBrush)] = WarningBrush,
        [nameof(MapLandFillBrush)] = MapLandFillBrush,
        [nameof(MapLandStrokeBrush)] = MapLandStrokeBrush,
        [nameof(LogSurfaceBrush)] = LogSurfaceBrush,
        [nameof(ToastBackdropBrush)] = ToastBackdropBrush,
        [nameof(LogAppBrush)] = LogAppBrush,
        [nameof(LogTorBrush)] = LogTorBrush,
        [nameof(LogSingBoxBrush)] = LogSingBoxBrush,
        [nameof(ContrastTextBrush)] = ContrastTextBrush,
        [nameof(PopupShadowBrush)] = PopupShadowBrush
    };

    /// <summary>Publishes every color and frozen brush from <see cref="UiTheme"/> into <paramref name="resources"/>.</summary>
    /// <param name="resources">Target WPF <see cref="ResourceDictionary"/> (typically <see cref="Application.Resources"/>).</param>
    public static void ApplyTo(ResourceDictionary resources)
    {
        foreach ((string key, Color color) in PaletteColors)
        {
            resources[key] = color;
        }

        foreach ((string key, SolidColorBrush brush) in PaletteBrushes)
        {
            resources[key] = brush;
        }
    }

    /// <summary>Creates an immutable thread-safe <see cref="SolidColorBrush"/> for <paramref name="color"/>.</summary>
    /// <param name="color">Source ARGB color.</param>
    /// <returns>Frozen <see cref="SolidColorBrush"/> instance.</returns>
    static SolidColorBrush Freeze(Color color)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }
}

/// <summary>
/// WPF <see cref="ResourceDictionary"/> merged at the top of <c>App.xaml</c> so every XAML
/// <c>StaticResource</c> style resolves directly from <see cref="UiTheme"/> with zero hex duplication.
/// </summary>
public sealed class ThemeResourceDictionary : ResourceDictionary
{
    /// <summary>Populates this dictionary with every color and frozen brush defined in <see cref="UiTheme"/>.</summary>
    public ThemeResourceDictionary() => UiTheme.ApplyTo(this);
}
