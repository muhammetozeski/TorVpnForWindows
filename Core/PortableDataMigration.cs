namespace TorVpnForWindows.Core;

/// <summary>
/// Migrates legacy <c>%LOCALAPPDATA%\TorVpnForWindows</c> user data into the portable <c>UserData</c>
/// and <c>UserCache</c> directories once on upgrade without overwriting existing portable files.
/// </summary>
public static class PortableDataMigration
{
    const bool IsLogEnabled = true;
    const string SettingsFileName = "settings.json";
    const string LanguagePattern = "lang.*.xml";
    const string TorDataFolderName = "tor-data";
    const string BridgesCacheFileName = "bridges-cache.json";
    const string LegacySessionFolderName = "session";
    const string ChildrenFileName = "children.json";
    const string TorLockFileName = "lock";
    const string TorCookieFileName = "control_auth_cookie";
    const string TempExtension = ".tmp";
    const string MigrationTempSuffix = ".migration.tmp";

    /// <summary>
    /// Copies legacy language files, persistent Tor state, bridge cache, and child-process records,
    /// then atomically moves the legacy <c>settings.json</c> last so interrupted runs remain retryable.
    /// </summary>
    public static void Run()
    {
        string legacySettingsPath = Path.Combine(AppPaths.LegacyRoot, SettingsFileName);
        if (File.Exists(AppPaths.SettingsFile) || !File.Exists(legacySettingsPath))
        {
            return;
        }

        try
        {
            Log($"Migrating legacy user data from {AppPaths.LegacyRoot} to {AppPaths.UserData}", isRun: IsLogEnabled);

            foreach (string languageFile in Directory.EnumerateFiles(AppPaths.LegacyRoot, LanguagePattern))
            {
                TransferFileIfDestinationMissing(
                    languageFile,
                    Path.Combine(AppPaths.UserData, Path.GetFileName(languageFile)),
                    deleteSourceAfterMove: false);
            }

            CopyPersistentTorTree(Path.Combine(AppPaths.LegacyRoot, TorDataFolderName), AppPaths.TorData);
            TransferFileIfDestinationMissing(
                Path.Combine(AppPaths.LegacyRoot, BridgesCacheFileName),
                AppPaths.BridgesCacheFile,
                deleteSourceAfterMove: false);
            TransferFileIfDestinationMissing(
                Path.Combine(AppPaths.LegacyRoot, LegacySessionFolderName, ChildrenFileName),
                AppPaths.ChildProcessFile,
                deleteSourceAfterMove: false);

            TransferFileIfDestinationMissing(legacySettingsPath, AppPaths.SettingsFile, deleteSourceAfterMove: true, throwOnFailure: true);
            Log("Portable settings migration finished without retaining another settings document", isRun: IsLogEnabled);
        }
        catch (Exception exception)
        {
            Log("Legacy portable data migration encountered an error; continuing startup safely", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Copies a legacy file via a sibling temporary file only when <paramref name="destination"/> does not yet exist.</summary>
    /// <param name="source">Legacy file path to copy or retire.</param>
    /// <param name="destination">Target portable file path.</param>
    /// <param name="deleteSourceAfterMove">Whether to delete <paramref name="source"/> once <paramref name="destination"/> is in place.</param>
    /// <param name="throwOnFailure">Whether to propagate exceptions to the caller instead of logging and continuing.</param>
    static void TransferFileIfDestinationMissing(
        string source,
        string destination,
        bool deleteSourceAfterMove,
        bool throwOnFailure = false)
    {
        if (!File.Exists(source) || (File.Exists(destination) && !deleteSourceAfterMove))
        {
            return;
        }

        string tempDestination = destination + MigrationTempSuffix;
        try
        {
            string? destinationDirectory = Path.GetDirectoryName(destination);
            if (!string.IsNullOrEmpty(destinationDirectory))
            {
                Directory.CreateDirectory(destinationDirectory);
            }
            ExecuteResiliently(() =>
            {
                if (!File.Exists(destination))
                {
                    File.Copy(source, tempDestination, overwrite: true);
                    File.Move(tempDestination, destination, overwrite: false);
                }

                if (deleteSourceAfterMove && File.Exists(source))
                {
                    File.Delete(source);
                }

                return true;
            }, AtomicFile.IsSharingOrAccessCollision);
        }
        catch (Exception exception)
        {
            if (throwOnFailure)
            {
                throw;
            }

            Log($"Skipping legacy file '{source}' during migration ({exception.GetType().Name})", isRun: IsLogEnabled);
        }
        finally
        {
            AtomicFile.TryDeleteTempFile(tempDestination);
        }
    }

    /// <summary>Copies persistent Tor guard state while skipping transient lock, cookie, and temporary files.</summary>
    /// <param name="sourceDirectory">Legacy <c>tor-data</c> directory path.</param>
    /// <param name="destinationDirectory">Portable <c>UserData\tor-data</c> directory path.</param>
    static void CopyPersistentTorTree(string sourceDirectory, string destinationDirectory)
    {
        if (!Directory.Exists(sourceDirectory))
        {
            return;
        }

        var directories = new Queue<string>();
        directories.Enqueue(sourceDirectory);

        while (directories.Count > 0)
        {
            string currentDirectory = directories.Dequeue();
            string[] files;
            try
            {
                files = Directory.GetFiles(currentDirectory);
            }
            catch (Exception exception)
            {
                Log($"Skipping unreadable legacy Tor directory '{currentDirectory}' ({exception.GetType().Name})", isRun: IsLogEnabled);
                continue;
            }

            foreach (string file in files)
            {
                string fileName = Path.GetFileName(file);
                if (fileName.Equals(TorLockFileName, StringComparison.OrdinalIgnoreCase) ||
                    fileName.Equals(TorCookieFileName, StringComparison.OrdinalIgnoreCase) ||
                    fileName.EndsWith(TempExtension, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string destinationPath = Path.Combine(destinationDirectory, Path.GetRelativePath(sourceDirectory, file));
                TransferFileIfDestinationMissing(file, destinationPath, deleteSourceAfterMove: false);
            }

            try
            {
                foreach (string subdirectory in Directory.GetDirectories(currentDirectory))
                {
                    directories.Enqueue(subdirectory);
                }
            }
            catch (Exception exception)
            {
                Log($"Skipping subdirectories of '{currentDirectory}' ({exception.GetType().Name})", isRun: IsLogEnabled);
            }
        }
    }
}
