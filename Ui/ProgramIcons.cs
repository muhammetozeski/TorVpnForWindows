using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using DrawingIcon = System.Drawing.Icon;

namespace TorVpnForWindows.Ui;

/// <summary>Extracts and caches frozen WPF executable icons per normalized file path.</summary>
public static class ProgramIcons
{
    const bool IsLogEnabled = true;
    static readonly Dictionary<string, ImageSource?> Cache = new(StringComparer.OrdinalIgnoreCase);
    static readonly Lock Gate = new();

    /// <summary>
    /// Returns the shell icon for <paramref name="executablePath"/>, or <c>null</c> when the file is missing
    /// or carries no icon.
    /// </summary>
    /// <param name="executablePath">Full filesystem path to the executable.</param>
    /// <returns>Frozen <see cref="ImageSource"/> if available; otherwise <c>null</c>.</returns>
    public static ImageSource? For(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        lock (Gate)
        {
            if (Cache.TryGetValue(executablePath, out ImageSource? cached))
            {
                return cached;
            }
        }

        if (!File.Exists(executablePath))
        {
            return null;
        }

        ImageSource? image = null;

        try
        {
            using DrawingIcon? icon = DrawingIcon.ExtractAssociatedIcon(executablePath);

            if (icon is not null)
            {
                BitmapSource source = Imaging.CreateBitmapSourceFromHIcon(
                    icon.Handle,
                    Int32Rect.Empty,
                    BitmapSizeOptions.FromEmptyOptions());
                source.Freeze();
                image = source;
            }
        }
        catch (Exception exception)
        {
            Log($"Could not read the icon of {executablePath}: {exception.GetType().Name}", isRun: IsLogEnabled);
        }

        lock (Gate)
        {
            Cache[executablePath] = image;
        }

        return image;
    }
}
