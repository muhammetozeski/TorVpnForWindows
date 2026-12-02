namespace TorVpnForWindows.Core;

/// <summary>Imports legacy user data once without overwriting an existing portable installation.</summary>
public static class PortableDataMigration
{
    const bool IsLogEnabled = true;
    /// <summary>Transfers languages, Tor state and caches, then moves the legacy settings file without retaining a copy.</summary>
    public static void Run()
    {
        var legacySettings = Path.Combine(AppPaths.LegacyRoot, "settings.json");
        if (File.Exists(AppPaths.SettingsFile) || !File.Exists(legacySettings))
        {
            return;
        }

        Log($"Migrating legacy user data from {AppPaths.LegacyRoot} to {AppPaths.UserData}", isRun: IsLogEnabled);
        // Settings are copied last: an interrupted import remains eligible for a complete retry.
        foreach (var file in Directory.EnumerateFiles(AppPaths.LegacyRoot, "lang.*.xml"))
        {
            CopyFile(file, Path.Combine(AppPaths.UserData, Path.GetFileName(file)));
        }
        CopyTree(Path.Combine(AppPaths.LegacyRoot, "tor-data"), AppPaths.TorData);
        CopyFile(Path.Combine(AppPaths.LegacyRoot, "bridges-cache.json"),
            Path.Combine(AppPaths.UserCache, "bridges-cache.json"));
        CopyFile(Path.Combine(AppPaths.LegacyRoot, "session", "children.json"), AppPaths.ChildProcessFile);

        Directory.CreateDirectory(AppPaths.UserData);
        File.Move(legacySettings, AppPaths.SettingsFile);
        Log("Portable settings migration finished without retaining another settings document", isRun: IsLogEnabled);
    }

    /// <summary>Copies a present legacy file only when the destination does not already exist.</summary>
    static void CopyFile(string source, string destination)
    {
        if (!File.Exists(source) || File.Exists(destination))
        {
            return;
        }
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        var temp = destination + ".migration.tmp";
        File.Copy(source, temp, overwrite: true);
        File.Move(temp, destination);
    }

    /// <summary>Copies persistent Tor state while preserving any already imported files.</summary>
    static void CopyTree(string source, string destination)
    {
        if (!Directory.Exists(source))
        {
            return;
        }
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            CopyFile(file, Path.Combine(destination, Path.GetRelativePath(source, file)));
        }
    }
}
