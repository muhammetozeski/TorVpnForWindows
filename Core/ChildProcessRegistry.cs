using System.Diagnostics;
using System.Text.Json;

namespace TorVpnForWindows.Core;

/// <summary>
/// Records the child processes a session started, so a run that ended without cleaning up can be
/// tidied by the next one.
///
/// Matching on the executable path alone is not good enough now that the binaries can come from
/// PATH: a system-wide tor.exe could just as easily belong to Tor Browser, and killing that would
/// be a rude surprise. Each entry therefore carries the process identifier together with its exact
/// start time, and both have to match before anything is terminated.
/// </summary>
public static class ChildProcessRegistry
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 0.5, Max = 30, Order = 1)]
    public static TimeSpan LeftoverKillTimeout = TimeSpan.FromSeconds(3);
    private sealed record Entry(int Id, string Name, long StartTicks);

    private static readonly Lock Gate = new();
    private static readonly List<Entry> Current = [];

    private static readonly JsonSerializerOptions SerializerOptions = new() { WriteIndented = true };

    public static void Track(Process process)
    {
        try
        {
            var entry = new Entry(process.Id, process.ProcessName, process.StartTime.Ticks);

            lock (Gate)
            {
                Current.RemoveAll(e => e.Id == entry.Id);
                Current.Add(entry);
                Persist();
            }
        }
        catch (Exception ex)
        {
            Log("Could not record a child process", ex, isRun: IsLogEnabled);
        }
    }

    public static void Forget(int processId)
    {
        try
        {
            lock (Gate)
            {
                Current.RemoveAll(e => e.Id == processId);
                Persist();
            }
        }
        catch (Exception ex)
        {
            Log("Could not remove a child process record", ex, isRun: IsLogEnabled);
        }
    }

    public static void Clear()
    {
        try
        {
            lock (Gate)
            {
                Current.Clear();
                Persist();
            }
        }
        catch (Exception ex)
        {
            Log("Could not clear the child process records", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Terminates any process still running from a previous session. Called before connecting, so
    /// an abandoned tunnel cannot fight the new one over the default route.
    /// </summary>
    public static void KillLeftovers()
    {
        if (File.Exists(AppPaths.ChildProcessFile))
        {
            List<Entry>? entries = null;
            var readSucceeded = false;

            try
            {
                var json = ExecuteResiliently(
                    () => File.ReadAllText(AppPaths.ChildProcessFile),
                    static error => error is IOException && (error.HResult & 0xFFFF) is 32 or 33);
                entries = JsonSerializer.Deserialize<List<Entry>>(json, SerializerOptions) ?? [];
                readSucceeded = true;
            }
            catch (JsonException jsonEx)
            {
                Log("Child process records were malformed; clearing corrupt record file", jsonEx, isRun: IsLogEnabled);
                readSucceeded = true;
                entries = [];
            }
            catch (Exception ex)
            {
                Log("Could not read the child process records", ex, isRun: IsLogEnabled);
            }

            if (entries is not null)
            {
                var remainingAlive = new List<Entry>();
                foreach (var entry in entries)
                {
                    if (entry is null) continue;
                    try
                    {
                        using var process = Process.GetProcessById(entry.Id);

                        if (!string.Equals(process.ProcessName, entry.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            continue; // The identifier was reused by something else.
                        }

                        if (process.StartTime.Ticks != entry.StartTicks)
                        {
                            continue; // Same name, different process.
                        }

                        Log($"Stopping {entry.Name} (PID {entry.Id}) left behind by a previous run", isRun: IsLogEnabled);
                        process.Kill(entireProcessTree: true);
                        if (!process.WaitForExit((int)Math.Clamp(LeftoverKillTimeout.TotalMilliseconds, 100, 60000)))
                        {
                            remainingAlive.Add(entry);
                        }
                    }
                    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
                    {
                        // The process is already gone, which is the normal case.
                    }
                    catch (Exception ex)
                    {
                        Log($"Could not stop the leftover process {entry.Id}", ex, isRun: IsLogEnabled);
                        remainingAlive.Add(entry);
                    }
                }

                if (readSucceeded)
                {
                    lock (Gate)
                    {
                        Current.Clear();
                        Current.AddRange(remainingAlive);
                        Persist();
                    }
                }
            }
        }

        // Also sweep any orphaned process executing from THIS installation's own AppData\Tools
        // directory (never touching external Scoop or Tor Browser binaries), in case a hard power
        // loss or crash stranded a bundled helper holding tor-data\lock or the Wintun adapter.
        foreach (var path in AppPaths.StagedPtRoots)
        {
            SweepStagedTransportArtifacts(path);
        }
    }

    private static void KillOrphanedBundledHelpers()
    {
        (string ProcessName, string BundledPath)[] targets =
        [
            ("sing-box", AppPaths.BundledSingBoxExe),
            ("tor", AppPaths.BundledTorExe),
            ("lyrebird", AppPaths.BundledLyrebirdExe)
        ];

        var stagedPtPrefixes = AppPaths.StagedPtRoots
            .Where(static root => !string.IsNullOrWhiteSpace(root) && Directory.Exists(root))
            .SelectMany(static root =>
            {
                var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
                var shortForm = ExecutablePaths.ShortFormOf(root);
                return !string.IsNullOrWhiteSpace(shortForm)
                    ? new[] { full, Path.TrimEndingDirectorySeparator(Path.GetFullPath(shortForm)) + Path.DirectorySeparatorChar }
                    : [full];
            })
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        foreach (var (processName, bundledPath) in targets)
        {
            var bundledExists = File.Exists(bundledPath);
            var checkStagedPt = processName.Equals("lyrebird", StringComparison.OrdinalIgnoreCase) && stagedPtPrefixes.Length > 0;
            if (!bundledExists && !checkStagedPt)
            {
                continue;
            }

            Process[] running;
            try
            {
                running = Process.GetProcessesByName(processName);
            }
            catch
            {
                continue;
            }

            foreach (var process in running)
            {
                try
                {
                    string? imagePath = ExecutablePaths.ImagePathOfProcess(process.Id);
                    if (string.IsNullOrEmpty(imagePath))
                    {
                        try
                        {
                            imagePath = process.MainModule?.FileName;
                        }
                        catch
                        {
                            // System or protected process we do not own.
                        }
                    }

                    if (string.IsNullOrEmpty(imagePath))
                    {
                        continue;
                    }

                    var fullImagePath = Path.GetFullPath(imagePath);
                    var matchesBundled = bundledExists && ExecutablePaths.SameFile(imagePath, bundledPath);
                    var matchesStagedPt = checkStagedPt &&
                        stagedPtPrefixes.Any(prefix => fullImagePath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
                    if (!matchesBundled && !matchesStagedPt)
                    {
                        continue;
                    }

                    Log($"Stopping orphaned bundled helper {processName} (PID {process.Id}) at {imagePath}", isRun: IsLogEnabled);
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit((int)Math.Clamp(LeftoverKillTimeout.TotalMilliseconds, 500, 30000));
                }
                catch (Exception ex)
                {
                    Log($"Could not stop orphaned bundled helper {processName}", ex, isRun: IsLogEnabled);
                }
                finally
                {
                    process.Dispose();
                }
            }
        }
    }

    private static void SweepStagedTransportArtifacts(string? root)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(root) ||
                string.Equals(Path.GetFullPath(root), Path.GetFullPath(AppPaths.PtStagingDir), StringComparison.OrdinalIgnoreCase) ||
                !Directory.Exists(root))
            {
                return;
            }

            foreach (var entry in Directory.GetDirectories(root))
            {
                var name = Path.GetFileName(entry);
                if (!name.StartsWith("dir_", StringComparison.OrdinalIgnoreCase) &&
                    !name.StartsWith("bin_", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    if ((File.GetAttributes(entry) & FileAttributes.ReparsePoint) != 0)
                    {
                        Directory.Delete(entry);
                    }
                    else
                    {
                        Directory.Delete(entry, recursive: true);
                    }
                }
                catch
                {
                    // Active or locked file; next startup sweep cleans it.
                }
            }
        }
        catch
        {
            // Non-critical temporary staging sweep.
        }
    }

    private static void Persist()
    {
        try
        {
            AtomicFile.WriteAllText(AppPaths.ChildProcessFile, JsonSerializer.Serialize(Current, SerializerOptions));
        }
        catch (Exception ex)
        {
            Log("Could not persist the child process records", ex, isRun: IsLogEnabled);
        }
    }
}
