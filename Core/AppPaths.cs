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
    public static string BundledWintunDll => Path.Combine(Runtime, "sing-box", "wintun.dll");
    public static string ToolsStampFile => Path.Combine(AppCache, "tools.sha256");
    public static string GeoIpFile => Path.Combine(Runtime, "tor", "data", "geoip");
    public static string GeoIpV6File => Path.Combine(Runtime, "tor", "data", "geoip6");
    public static string ChildProcessFile => Path.Combine(SessionDir, "children.json");
    public static string ConnectivityGuardFile => Path.Combine(SessionDir, "connectivity-guard.json");
    public static string RecoverySettingsFile => Path.Combine(SessionDir, "recovery-settings.json");
    public static string BridgesCacheFile => Path.Combine(UserCache, "bridges-cache.json");
    public static string PtStagingDir => Path.Combine(AppCache, "pt");
    public static string ShortcutsDir => Path.Combine(AppCache, "shortcuts");
    public static string TorData => Path.Combine(UserData, "tor-data");
    public static string TorCache => Path.Combine(UserCache, "tor");
    public static string TorRcFile => Path.Combine(SessionDir, "torrc");
    public static string SingBoxConfigFile => Path.Combine(SessionDir, "sing-box.json");
    public static string SessionDir => Path.Combine(AppCache, "session");
    public static string SettingsFile => Path.Combine(UserData, "settings.json");
    public static string LogDir => Path.Combine(AppCache, "logs");
    public static string AppLogFile => Path.Combine(LogDir, "app.log");
    public static string EmergencyLogFile => Path.Combine(LogDir, "emergency.log");
    public static string PayloadVersion => typeof(AppPaths).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    /// <summary>
    /// Candidate roots where space-free pluggable-transport aliases may be staged when the portable
    /// path contains spaces and 8.3 short names are disabled. Swept on teardown and startup recovery.
    /// </summary>
    public static IReadOnlyList<string> StagedPtRoots { get; } =
    [
        PtStagingDir,
        Path.Combine(Path.GetTempPath(), "NetTransportCache"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp", "NetTransportCache")
    ];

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
