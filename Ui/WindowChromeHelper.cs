using System.Windows;
using System.Windows.Interop;
using TorVpnForWindows.Core;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Graphics.Dwm;
using Windows.Win32.System.Com;
using Windows.Win32.UI.Shell;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Applies dark Windows title-bar chrome via DWM and creates Windows <c>.lnk</c> profile shortcuts
/// through generated <c>CsWin32</c> Shell COM interfaces.
/// </summary>
public static class WindowChromeHelper
{
    const bool IsLogEnabled = true;
    const DWMWINDOWATTRIBUTE DarkModeBefore20H1 = (DWMWINDOWATTRIBUTE)19;
    const string PendingShortcutSuffix = ".pending";

    /// <summary>Creates or atomically replaces a Windows <c>.lnk</c> shell shortcut targeting <paramref name="executable"/>.</summary>
    /// <param name="destination">Target <c>.lnk</c> file path.</param>
    /// <param name="executable">Full path to the target executable.</param>
    /// <param name="arguments">Command-line arguments passed when launching the shortcut.</param>
    public static void CreateShortcut(string destination, string executable, string arguments)
    {
        var shellLink = (IShellLinkW)new ShellLink();
        try
        {
            shellLink.SetPath(executable);
            shellLink.SetArguments(arguments);
            string? workingDirectory = Path.GetDirectoryName(executable);
            if (!string.IsNullOrEmpty(workingDirectory))
            {
                shellLink.SetWorkingDirectory(workingDirectory);
            }

            shellLink.SetIconLocation(executable, 0);

            string? destinationDirectory = Path.GetDirectoryName(destination);
            if (!string.IsNullOrEmpty(destinationDirectory))
            {
                Directory.CreateDirectory(destinationDirectory);
            }
            string temporaryPath = destination + PendingShortcutSuffix;
            try
            {
                ExecuteResiliently(() =>
                {
                    AtomicFile.ClearReadOnlyIfPresent(temporaryPath);
                    ((IPersistFile)shellLink).Save(temporaryPath, true);
                    AtomicFile.ClearReadOnlyIfPresent(destination);
                    File.Move(temporaryPath, destination, overwrite: true);
                    return true;
                }, AtomicFile.IsSharingOrAccessCollision);
            }
            finally
            {
                AtomicFile.TryDeleteTempFile(temporaryPath);
            }
        }
        finally
        {
            Marshal.FinalReleaseComObject(shellLink);
        }
    }

    /// <summary>Requests Windows DWM dark title-bar chrome on <paramref name="window"/>.</summary>
    /// <param name="window">Loaded WPF window whose native handle has been initialized.</param>
    public static unsafe void UseDarkTitleBar(Window window)
    {
        try
        {
            nint handle = new WindowInteropHelper(window).Handle;
            if (handle == nint.Zero)
            {
                return;
            }

            int enabled = 1;
            var windowHandle = new HWND(handle);
            HRESULT result = PInvoke.DwmSetWindowAttribute(
                windowHandle,
                DWMWINDOWATTRIBUTE.DWMWA_USE_IMMERSIVE_DARK_MODE,
                &enabled,
                sizeof(int));

            if (result.Failed)
            {
                _ = PInvoke.DwmSetWindowAttribute(
                    windowHandle,
                    DarkModeBefore20H1,
                    &enabled,
                    sizeof(int));
            }
        }
        catch (Exception exception)
        {
            Log("Could not switch the title bar to dark", exception, isRun: IsLogEnabled);
        }
    }
}
