using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Ui;

/// <summary>
/// Paints the title bar to match the dark window content. Without this the window has a light title
/// bar sitting on top of a dark body whenever Windows is in light mode.
/// </summary>
public static partial class WindowChromeHelper
{
    const bool IsLogEnabled = true;
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaUseImmersiveDarkModeBefore20H1 = 19;

    /// <summary>Creates a shortcut through Windows' typed shell interface without scripting or dynamic properties.</summary>
    public static void CreateShortcut(string destination, string executable, string arguments)
    {
        var link = (IShellLinkW)(object)new ShellLinkObject();
        try
        {
            link.SetPath(executable);
            link.SetArguments(arguments);
            link.SetWorkingDirectory(Path.GetDirectoryName(executable)!);
            link.SetIconLocation(executable, 0);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            string temporary = destination + ".pending";
            try
            {
                Resilience.ExecuteResiliently(() =>
                {
                    AtomicFile.ClearReadOnlyIfPresent(temporary);
                    ((System.Runtime.InteropServices.ComTypes.IPersistFile)link).Save(temporary, true);
                    AtomicFile.ClearReadOnlyIfPresent(destination);
                    File.Move(temporary, destination, overwrite: true);
                    return true;
                }, AtomicFile.IsSharingOrAccessCollision);
            }
            finally
            {
                AtomicFile.TryDeleteTempFile(temporary);
            }
        }
        finally { Marshal.FinalReleaseComObject(link); }
    }

    [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
    sealed class ShellLinkObject { }

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellLinkW
    {
        void GetPath([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder path, int length, nint findData, uint flags);
        void GetIdList(out nint list);
        void SetIdList(nint list);
        void GetDescription([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder description, int length);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string description);
        void GetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder directory, int length);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string directory);
        void GetArguments([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder arguments, int length);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string arguments);
        void GetHotKey(out short hotKey);
        void SetHotKey(short hotKey);
        void GetShowCommand(out int command);
        void SetShowCommand(int command);
        void GetIconLocation([MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder icon, int length, out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string icon, int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path, uint reserved);
        void Resolve(nint window, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string path);
    }

    public static void UseDarkTitleBar(Window window)
    {
        try
        {
            var handle = new WindowInteropHelper(window).Handle;
            if (handle == nint.Zero)
            {
                return;
            }

            var enabled = 1;

            // The attribute number changed during Windows 10; try the current one and fall back.
            if (DwmSetWindowAttribute(handle, DwmwaUseImmersiveDarkMode, ref enabled, sizeof(int)) != 0)
            {
                DwmSetWindowAttribute(handle, DwmwaUseImmersiveDarkModeBefore20H1, ref enabled, sizeof(int));
            }
        }
        catch (Exception ex)
        {
            // Purely cosmetic; a light title bar is not worth failing startup over.
            Log("Could not switch the title bar to dark", ex, isRun: IsLogEnabled);
        }
    }

    [LibraryImport("dwmapi.dll")]
    private static partial int DwmSetWindowAttribute(nint hwnd, int attribute, ref int value, int size);
}
