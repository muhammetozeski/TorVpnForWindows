namespace TorVpnForWindows.Core;

/// <summary>Owns portable data and tool locations independently of the working directory.</summary>
public static class AppPaths
{
    public static string Root { get; } = InstallationRoot(AppContext.BaseDirectory);
    public static string ApplicationData => Path.Combine(Root, "AppData");
    public static string Runtime => Path.Combine(ApplicationData, "Tools");
    public static string UserData => Path.Combine(Root, "UserData");
    public static string AppCache => Path.Combine(Root, "AppCache");
    public static string UserCache => Path.Combine(Root, "UserCache");
    public static string LegacyRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), AppConstants.Id);
    public static string BundledTorExe => Path.Combine(Runtime, "tor", "tor.exe");
    public static string BundledLyrebirdExe => Path.Combine(Runtime, "tor", "pluggable_transports", "lyrebird.exe");
    public static string BundledSingBoxExe => Path.Combine(Runtime, "sing-box", "sing-box.exe");
    public static string GeoIpFile => Path.Combine(Runtime, "tor", "data", "geoip");
    public static string GeoIpV6File => Path.Combine(Runtime, "tor", "data", "geoip6");
    public static string ChildProcessFile => Path.Combine(SessionDir, "children.json");
    public static string TorData => Path.Combine(UserData, "tor-data");
    public static string TorCache => Path.Combine(UserCache, "tor");
    public static string TorRcFile => Path.Combine(SessionDir, "torrc");
    public static string SingBoxConfigFile => Path.Combine(SessionDir, "sing-box.json");
    public static string SessionDir => Path.Combine(AppCache, "session");
    public static string RecoveryDirectory => Path.Combine(UserData, "Recovery");
    public static string SettingsFile => Path.Combine(UserData, "settings.json");
    public static string SettingsBackupFile => Path.Combine(RecoveryDirectory, "settings.previous.json");
    public static string LogDir => Path.Combine(AppCache, "logs");
    public static string AppLogFile => Path.Combine(LogDir, "app.log");
    public static string PayloadVersion => typeof(AppPaths).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    /// <summary>Recognizes the distributed AppData host while keeping development output self-contained.</summary>
    public static string InstallationRoot(string applicationDirectory)
    {
        string directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(applicationDirectory));
        return Path.GetFileName(directory).Equals("AppData", StringComparison.OrdinalIgnoreCase)
            ? Path.GetDirectoryName(directory)! : directory;
    }

    /// <summary>Creates only data/cache directories; distributed tools are never unpacked at runtime.</summary>
    public static void EnsureDirectories()
    {
        Directory.CreateDirectory(UserData);
    }
}
