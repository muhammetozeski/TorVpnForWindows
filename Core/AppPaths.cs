namespace TorVpnForWindows.Core;

/// <summary>
/// Resolves all portable installation, tool, cache, session, and user-data file system paths once
/// from the executing binary location rather than the process working directory.
/// </summary>
public static class AppPaths
{
    const string AppDataFolderName = "AppData";
    const string FallbackVersion = "0.0.0";

    /// <summary>Portable root directory (parent of <c>AppData</c> when launched from a payload layout).</summary>
    public static readonly string Root = InstallationRoot(AppContext.BaseDirectory);

    /// <summary>Directory holding distributed application binaries and extracted runtime tools.</summary>
    public static readonly string ApplicationData = Path.Combine(Root, AppDataFolderName);

    /// <summary>Directory into which embedded <c>tor.exe</c>, <c>lyrebird.exe</c>, and <c>sing-box.exe</c> are unpacked.</summary>
    public static readonly string Runtime = Path.Combine(ApplicationData, "Tools");

    /// <summary>Directory into which the paired companion Chrome MV3 extension is unpacked for <c>chrome://extensions</c>.</summary>
    public static readonly string ChromeExtensionDir = Path.Combine(ApplicationData, "ChromeExtension");

    /// <summary>Portable directory containing user profiles, editable language XML files, and persistent Tor state.</summary>
    public static readonly string UserData = Path.Combine(Root, "UserData");

    /// <summary>Portable directory containing disposable logs, session configs, shortcuts, and tool stamps.</summary>
    public static readonly string AppCache = Path.Combine(Root, "AppCache");

    /// <summary>Portable directory containing replaceable bridge caches and Tor directory consensus caches.</summary>
    public static readonly string UserCache = Path.Combine(Root, "UserCache");

    /// <summary>Former per-user <c>%LOCALAPPDATA%\TorVpnForWindows</c> directory inspected once for migration.</summary>
    public static readonly string LegacyRoot = ResolveLegacyRoot();

    /// <summary>Directory holding transient per-session configuration and crash-recovery files.</summary>
    public static readonly string SessionDir = Path.Combine(AppCache, "session");

    /// <summary>Directory holding rolling application and emergency log files.</summary>
    public static readonly string LogDir = Path.Combine(AppCache, "logs");

    /// <summary>Primary portable directory used to stage space-free pluggable-transport aliases.</summary>
    public static readonly string PtStagingDir = Path.Combine(AppCache, "pt");

    /// <summary>Directory where generated profile <c>.lnk</c> shortcuts are staged before clipboard copy.</summary>
    public static readonly string ShortcutsDir = Path.Combine(AppCache, "shortcuts");

    /// <summary>Persistent Tor data directory storing long-lived entry guard state.</summary>
    public static readonly string TorData = Path.Combine(UserData, "tor-data");

    /// <summary>Disposable Tor cache directory storing replaceable consensus and relay descriptors.</summary>
    public static readonly string TorCache = Path.Combine(UserCache, "tor");

    /// <summary>Bundled <c>tor.exe</c> location under <see cref="Runtime"/>.</summary>
    public static readonly string BundledTorExe = Path.Combine(Runtime, "tor", "tor.exe");

    /// <summary>Bundled <c>lyrebird.exe</c> pluggable-transport binary location under <see cref="Runtime"/>.</summary>
    public static readonly string BundledLyrebirdExe = Path.Combine(Runtime, "tor", "pluggable_transports", "lyrebird.exe");

    /// <summary>Bundled <c>sing-box.exe</c> tunnel engine location under <see cref="Runtime"/>.</summary>
    public static readonly string BundledSingBoxExe = Path.Combine(Runtime, "sing-box", "sing-box.exe");

    /// <summary>Bundled <c>wintun.dll</c> native driver library required alongside <see cref="BundledSingBoxExe"/>.</summary>
    public static readonly string BundledWintunDll = Path.Combine(Runtime, "sing-box", "wintun.dll");

    /// <summary>Bundled IPv4 GeoIP database passed to Tor.</summary>
    public static readonly string GeoIpFile = Path.Combine(Runtime, "tor", "data", "geoip");

    /// <summary>Bundled IPv6 GeoIP database passed to Tor.</summary>
    public static readonly string GeoIpV6File = Path.Combine(Runtime, "tor", "data", "geoip6");

    /// <summary>SHA-256 stamp file recording the currently unpacked embedded tools archive digest.</summary>
    public static readonly string ToolsStampFile = Path.Combine(AppCache, "tools.sha256");

    /// <summary>Session record tracking spawned helper process IDs and start timestamps.</summary>
    public static readonly string ChildProcessFile = Path.Combine(SessionDir, "children.json");

    /// <summary>Baseline registry snapshot written before engaging <see cref="WindowsConnectivityGuard"/>.</summary>
    public static readonly string ConnectivityGuardFile = Path.Combine(SessionDir, "connectivity-guard.json");

    /// <summary>Isolated session-scoped settings file used when <see cref="SettingsFile"/> is unreadable.</summary>
    public static readonly string RecoverySettingsFile = Path.Combine(SessionDir, "recovery-settings.json");

    /// <summary>Generated <c>torrc</c> configuration file for the active Tor process.</summary>
    public static readonly string TorRcFile = Path.Combine(SessionDir, "torrc");

    /// <summary>Generated JSON configuration file for the active <c>sing-box</c> process.</summary>
    public static readonly string SingBoxConfigFile = Path.Combine(SessionDir, "sing-box.json");

    /// <summary>Cached built-in bridge lines refreshed over Tor from the Tor Project Moat endpoint.</summary>
    public static readonly string BridgesCacheFile = Path.Combine(UserCache, "bridges-cache.json");

    /// <summary>Primary user profile and preferences JSON file.</summary>
    public static readonly string SettingsFile = Path.Combine(UserData, "settings.json");

    /// <summary>Persistent 256-bit secret token authenticating the companion Chrome extension loopback bridge.</summary>
    public static readonly string ExtensionTokenFile = Path.Combine(UserData, "extension-token.txt");

    /// <summary>Rolling combined log file for the application, Tor, and sing-box.</summary>
    public static readonly string AppLogFile = Path.Combine(LogDir, "app.log");

    /// <summary>Fallback emergency log file written only when primary logger file output fails.</summary>
    public static readonly string EmergencyLogFile = Path.Combine(LogDir, "emergency.log");

    /// <summary>Three-part semantic version string of the executing application assembly.</summary>
    public static readonly string PayloadVersion =
        typeof(AppPaths).Assembly.GetName().Version?.ToString(3) ?? FallbackVersion;

    /// <summary>
    /// Candidate directories where space-free pluggable-transport aliases may be created when the
    /// installation path contains spaces and NTFS 8.3 short names are disabled on the volume.
    /// </summary>
    public static readonly IReadOnlyList<string> StagedPtRoots = BuildStagedPtRoots();

    /// <summary>
    /// Computes the portable root directory from an application base directory, stepping up one
    /// level when executing inside an <c>AppData</c> payload folder.
    /// </summary>
    /// <param name="applicationDirectory">Base directory of the running executable.</param>
    /// <returns>Normalized full path of the portable installation root.</returns>
    public static string InstallationRoot(string applicationDirectory)
    {
        string directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(applicationDirectory));
        return Path.GetFileName(directory).Equals(AppDataFolderName, StringComparison.OrdinalIgnoreCase)
            ? Path.GetDirectoryName(directory) ?? directory
            : directory;
    }

    /// <summary>Resolves the legacy per-user data directory while guaranteeing a fully qualified path even if <c>LOCALAPPDATA</c> is unset.</summary>
    /// <returns>Fully qualified legacy directory path.</returns>
    static string ResolveLegacyRoot()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return string.IsNullOrWhiteSpace(localAppData)
            ? Path.Combine(Path.GetTempPath(), AppConstants.Id + ".Legacy")
            : Path.Combine(localAppData, AppConstants.Id);
    }

    /// <summary>Builds the ordered list of fully qualified candidate roots for space-free pluggable-transport staging.</summary>
    /// <returns>Distinct fully qualified staging root paths.</returns>
    static IReadOnlyList<string> BuildStagedPtRoots()
    {
        List<string> roots =
        [
            PtStagingDir,
            Path.Combine(Path.GetTempPath(), "NetTransportCache")
        ];

        string windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(windowsDirectory))
        {
            roots.Add(Path.Combine(windowsDirectory, "Temp", "NetTransportCache"));
        }

        return roots;
    }
}
