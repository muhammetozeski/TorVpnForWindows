using System.Drawing;
using System.Reflection;
using System.Windows.Media.Imaging;
using TorVpnForWindows.Core;
using FormsSystemInformation = System.Windows.Forms.SystemInformation;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Loads and caches the multi-size state icons displayed in the window title bar, taskbar, and
/// notification area so connection status is visible at a glance.
/// </summary>
public static class StateIcons
{
    const bool IsLogEnabled = true;
    static readonly Dictionary<string, Icon> IconCache = new(StringComparer.Ordinal);
    static readonly Dictionary<string, BitmapImage> ImageCache = new(StringComparer.Ordinal);
    static readonly Lock Gate = new();

    /// <summary>Returns the notification-area <see cref="Icon"/> matching <paramref name="state"/>.</summary>
    /// <param name="state">Current VPN lifecycle state.</param>
    /// <returns>Cached tray icon, or <see cref="SystemIcons.Shield"/> if the embedded resource fails to load.</returns>
    public static Icon ForTray(VpnState state)
    {
        string resourceName = ResourceFor(state);
        lock (Gate)
        {
            if (IconCache.TryGetValue(resourceName, out Icon? cached))
            {
                return cached;
            }

            try
            {
                using Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName)
                    ?? throw new InvalidOperationException($"The embedded icon {resourceName} is missing.");

                // Let Icon pick the matching frame from the multi-size ICO instead of scaling a large image down.
                var icon = new Icon(stream, FormsSystemInformation.SmallIconSize);
                IconCache[resourceName] = icon;
                return icon;
            }
            catch (Exception exception)
            {
                Log($"Could not load the icon for {state}", exception, isRun: IsLogEnabled);
                return SystemIcons.Shield;
            }
        }
    }

    /// <summary>Returns the frozen WPF window/taskbar <see cref="BitmapImage"/> matching <paramref name="state"/>.</summary>
    /// <param name="state">Current VPN lifecycle state.</param>
    /// <returns>Frozen <see cref="BitmapImage"/>, or <c>null</c> if the embedded resource fails to load.</returns>
    public static BitmapImage? ForWindow(VpnState state)
    {
        string resourceName = ResourceFor(state);
        lock (Gate)
        {
            if (ImageCache.TryGetValue(resourceName, out BitmapImage? cached))
            {
                return cached;
            }

            try
            {
                using Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName)
                    ?? throw new InvalidOperationException($"The embedded icon {resourceName} is missing.");

                var image = new BitmapImage();
                image.BeginInit();
                image.StreamSource = stream;
                image.CacheOption = BitmapCacheOption.OnLoad;
                image.EndInit();
                image.Freeze();

                ImageCache[resourceName] = image;
                return image;
            }
            catch (Exception exception)
            {
                Log($"Could not load the window icon for {state}", exception, isRun: IsLogEnabled);
                return null;
            }
        }
    }

    /// <summary>Maps a <see cref="VpnState"/> to one of the three embedded state icon manifest resource names.</summary>
    /// <param name="state">VPN lifecycle state to classify.</param>
    /// <returns>Manifest resource name for the connected, connecting, or disconnected multi-size <c>.ico</c>.</returns>
    static string ResourceFor(VpnState state) => state switch
    {
        VpnState.Connected => AppConstants.ConnectedIconResourceName,
        VpnState.Preparing or VpnState.Bootstrapping or VpnState.EstablishingTunnel or VpnState.Disconnecting
            or VpnState.Interrupted or VpnState.WaitingForNetwork
            => AppConstants.ConnectingIconResourceName,
        _ => AppConstants.DisconnectedIconResourceName
    };
}
