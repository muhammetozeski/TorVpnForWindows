using System.Collections.Specialized;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows;

public partial class MainWindow
{
    private DispatcherTimer? _shortcutToastTimer;

    string DisplayProfileName()
    {
        var name = ProfileNameBox.Text;
        return string.IsNullOrEmpty(name) ? name :
            StringInfo.GetNextTextElement(name).ToUpper(CultureInfo.CurrentCulture) +
            name[StringInfo.GetNextTextElement(name).Length..];
    }

    void OnProfileShortcutClick(object sender, RoutedEventArgs e)
    {
        try
        {
            SaveProfileName();
            var name = DisplayProfileName();
            var safeName = string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
            var path = Path.Combine(Path.GetTempPath(), safeName + ".lnk");
            var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Executable path unavailable.");
            object? shell = null;
            object? shortcut = null;
            try
            {
                shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!);
                dynamic link = ((dynamic)shell!).CreateShortcut(path);
                shortcut = link;
                link.TargetPath = executable;
                link.Arguments = "--profile " + QuoteProfileArgument(ProfileNameBox.Text);
                link.WorkingDirectory = AppContext.BaseDirectory;
                link.IconLocation = executable + ",0";
                link.Save();
            }
            finally
            {
                if (shortcut is not null) Marshal.FinalReleaseComObject(shortcut);
                if (shell is not null) Marshal.FinalReleaseComObject(shell);
            }
            Clipboard.SetFileDropList(new StringCollection { path });
            ShortcutToastText.Text = string.Format(Strings.ProfileShortcutCopied, Path.GetFileName(path));
            ShortcutToast.Visibility = Visibility.Visible;
            _shortcutToastTimer ??= new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
            _shortcutToastTimer.Stop();
            _shortcutToastTimer.Tick -= HideShortcutToast;
            _shortcutToastTimer.Tick += HideShortcutToast;
            _shortcutToastTimer.Start();
        }
        catch (Exception ex)
        {
            Log.Error("Could not create or copy the profile shortcut", ex);
            MessageBox.Show(ex.Message, Strings.ErrorTitle, MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    void HideShortcutToast(object? sender, EventArgs e)
    {
        _shortcutToastTimer?.Stop();
        ShortcutToast.Visibility = Visibility.Collapsed;
    }

    void OnShortcutToastClick(object sender, MouseButtonEventArgs e) => HideShortcutToast(sender, e);

    /// <summary>Quotes the actual profile name using Windows command-line escaping rules.</summary>
    static string QuoteProfileArgument(string name) => "\"" +
        Regex.Replace(name, @"(\\*)(""|$)", match =>
            new string('\\', match.Groups[1].Length * 2 + (match.Groups[2].Value == "\"" ? 1 : 0)) +
            match.Groups[2].Value) + "\"";
}
