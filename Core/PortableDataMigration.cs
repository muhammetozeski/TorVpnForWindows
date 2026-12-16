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

        try
        {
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
            var tempSettings = AppPaths.SettingsFile + ".migration.tmp";
            try
            {
                ExecuteResiliently(() =>
                {
                    if (!File.Exists(AppPaths.SettingsFile))
                    {
                        File.Copy(legacySettings, tempSettings, overwrite: true);
                        File.Move(tempSettings, AppPaths.SettingsFile, overwrite: false);
                    }

                    if (File.Exists(legacySettings))
                    {
                        File.Delete(legacySettings);
                    }

                    return true;
                }, static error => error is IOException or UnauthorizedAccessException);
            }
            finally
            {
                try { if (File.Exists(tempSettings)) File.Delete(tempSettings); } catch { }
            }
            Log("Portable settings migration finished without retaining another settings document", isRun: IsLogEnabled);
        }
        catch (Exception ex)
        {
            Log("Legacy portable data migration encountered an error; continuing startup safely", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>Copies a present legacy file only when the destination does not already exist.</summary>
    static void CopyFile(string source, string destination)
    {
        if (!File.Exists(source) || File.Exists(destination))
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            var temp = destination + ".migration.tmp";
            try
            {
                ExecuteResiliently(() =>
                {
                    File.Copy(source, temp, overwrite: true);
                    File.Move(temp, destination);
                    return true;
                }, static error => error is IOException or UnauthorizedAccessException);
            }
            finally
            {
                try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            }
        }
        catch (Exception ex)
        {
            Log($"Skipping legacy file '{source}' during migration ({ex.GetType().Name})", isRun: IsLogEnabled);
        }
    }

    /// <summary>Copies persistent Tor state while skipping transient lock/cookie files and preserving already imported files.</summary>
    static void CopyTree(string source, string destination)
    {
        if (!Directory.Exists(source))
        {
            return;
        }
        foreach (var file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            var name = Path.GetFileName(file);
            if (name.Equals("lock", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("control_auth_cookie", StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            CopyFile(file, Path.Combine(destination, Path.GetRelativePath(source, file)));
        }
    }
}
