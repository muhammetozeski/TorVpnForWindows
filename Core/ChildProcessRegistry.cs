namespace TorVpnForWindows.Core;

/// <summary>
/// Persists the PID, process name, and exact start timestamp of every spawned helper process so a
/// subsequent launch can terminate leftovers without ever touching external Tor Browser or Scoop processes.
/// </summary>
[ShowInUISection(AdvancedSection.ProcessesAndLogging, Order = 31)]
public static class ChildProcessRegistry
{
    const bool IsLogEnabled = true;
    const string LyrebirdProcessName = "lyrebird";
    const string StagedLinkPrefix = "dir_";
    const string StagedBinaryPrefix = "bin_";
    const int MinKillWaitMilliseconds = 100;
    const int MaxKillWaitMilliseconds = 60000;

    /// <summary>Maximum time waited per leftover helper process after issuing a tree kill.</summary>
    [ShowInUI(Min = 0.5, Max = 30, Order = 1)]
    public static TimeSpan LeftoverKillTimeout = TimeSpan.FromSeconds(3);

    static readonly Lock Gate = new();
    static readonly List<ProcessRecord> CurrentRecords = [];
    static readonly JsonSerializerOptions SerializerOptions = new() { WriteIndented = true };

    /// <summary>Records a newly launched child process in memory and atomically persists <c>children.json</c>.</summary>
    /// <param name="process">Started child process to track.</param>
    public static void Track(Process process)
    {
        try
        {
            var record = new ProcessRecord(process.Id, process.ProcessName, process.StartTime.Ticks);
            lock (Gate)
            {
                CurrentRecords.RemoveAll(existing => existing.Id == record.Id);
                CurrentRecords.Add(record);
                Persist();
            }
        }
        catch (Exception exception)
        {
            Log("Could not record a child process", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Removes a stopped child process from the active registry and updates <c>children.json</c>.</summary>
    /// <param name="processId">OS process identifier to forget.</param>
    public static void Forget(int processId)
    {
        try
        {
            lock (Gate)
            {
                if (CurrentRecords.RemoveAll(existing => existing.Id == processId) > 0)
                {
                    Persist();
                }
            }
        }
        catch (Exception exception)
        {
            Log("Could not remove a child process record", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Clears all tracked child process records after clean session teardown.</summary>
    public static void Clear()
    {
        try
        {
            lock (Gate)
            {
                if (CurrentRecords.Count > 0 || File.Exists(AppPaths.ChildProcessFile))
                {
                    CurrentRecords.Clear();
                    Persist();
                }
            }
        }
        catch (Exception exception)
        {
            Log("Could not clear the child process records", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>
    /// Terminates any helper processes left running from an earlier uncleaned session, sweeps orphaned
    /// binaries executing out of this installation's own <c>AppData\Tools</c> or staged PT roots, and
    /// removes stale staged pluggable-transport directories.
    /// </summary>
    public static void KillLeftovers()
    {
        int killTimeoutMs = (int)Math.Clamp(LeftoverKillTimeout.TotalMilliseconds, MinKillWaitMilliseconds, MaxKillWaitMilliseconds);

        if (File.Exists(AppPaths.ChildProcessFile))
        {
            List<ProcessRecord>? records = null;
            bool readSucceeded = false;

            try
            {
                string json = ExecuteResiliently(
                    static () => File.ReadAllText(AppPaths.ChildProcessFile),
                    AtomicFile.IsSharingOrAccessCollision);
                records = JsonSerializer.Deserialize<List<ProcessRecord>>(json, SerializerOptions) ?? [];
                readSucceeded = true;
            }
            catch (JsonException jsonException)
            {
                Log("Child process records were malformed; clearing corrupt record file", jsonException, isRun: IsLogEnabled);
                readSucceeded = true;
                records = [];
            }
            catch (Exception exception)
            {
                Log("Could not read the child process records", exception, isRun: IsLogEnabled);
            }

            if (records is not null)
            {
                List<ProcessRecord> remainingAlive = [];
                foreach (ProcessRecord? record in records)
                {
                    if (record is null)
                    {
                        continue;
                    }

                    try
                    {
                        using Process process = Process.GetProcessById(record.Id);
                        if (!string.Equals(process.ProcessName, record.Name, StringComparison.OrdinalIgnoreCase) ||
                            process.StartTime.Ticks != record.StartTicks)
                        {
                            continue;
                        }

                        Log($"Stopping {record.Name} (PID {record.Id}) left behind by a previous run", isRun: IsLogEnabled);
                        process.Kill(entireProcessTree: true);
                        if (!process.WaitForExit(killTimeoutMs))
                        {
                            remainingAlive.Add(record);
                        }
                    }
                    catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
                    {
                        // Process already exited.
                    }
                    catch (Exception exception)
                    {
                        Log($"Could not stop the leftover process {record.Id}", exception, isRun: IsLogEnabled);
                        remainingAlive.Add(record);
                    }
                }

                if (readSucceeded)
                {
                    HashSet<int> inspectedIds = records
                        .OfType<ProcessRecord>()
                        .Select(static record => record.Id)
                        .ToHashSet();
                    lock (Gate)
                    {
                        CurrentRecords.RemoveAll(existing => inspectedIds.Contains(existing.Id));
                        CurrentRecords.AddRange(remainingAlive);
                        Persist();
                    }
                }
            }
        }

        KillOrphanedBundledHelpers(killTimeoutMs);

        foreach (string stagingRoot in AppPaths.StagedPtRoots)
        {
            SweepStagedTransportArtifacts(stagingRoot);
        }
    }

    /// <summary>
    /// Terminates orphaned helper processes whose image path resolves inside this portable installation's
    /// own <c>AppData\Tools</c> or space-free PT staging folders, never touching external installations.
    /// </summary>
    /// <param name="killTimeoutMs">Maximum wait in milliseconds after issuing each process-tree kill.</param>
    static void KillOrphanedBundledHelpers(int killTimeoutMs)
    {
        (string ProcessName, string BundledPath)[] targets =
        [
            ("sing-box", AppPaths.BundledSingBoxExe),
            ("tor", AppPaths.BundledTorExe),
            (LyrebirdProcessName, AppPaths.BundledLyrebirdExe)
        ];

        string[] stagedPrefixes = AppPaths.StagedPtRoots
            .Where(static root => !string.IsNullOrWhiteSpace(root) && Directory.Exists(root))
            .SelectMany<string, string>(static root =>
            {
                string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
                string? shortRoot = ExecutablePaths.ShortFormOf(root);
                return !string.IsNullOrWhiteSpace(shortRoot)
                    ? [fullRoot, Path.TrimEndingDirectorySeparator(Path.GetFullPath(shortRoot)) + Path.DirectorySeparatorChar]
                    : [fullRoot];
            })
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        int currentProcessId = Environment.ProcessId;
        HashSet<int> trackedProcessIds;
        lock (Gate)
        {
            trackedProcessIds = CurrentRecords.Select(static record => record.Id).ToHashSet();
        }

        foreach ((string processName, string bundledPath) in targets)
        {
            bool bundledExists = File.Exists(bundledPath);
            bool checkStagedTransport = processName.Equals(LyrebirdProcessName, StringComparison.OrdinalIgnoreCase) &&
                                        stagedPrefixes.Length > 0;
            if (!bundledExists && !checkStagedTransport)
            {
                continue;
            }

            Process[] runningProcesses;
            try
            {
                runningProcesses = Process.GetProcessesByName(processName);
            }
            catch
            {
                continue;
            }

            foreach (Process process in runningProcesses)
            {
                try
                {
                    if (process.Id == currentProcessId || trackedProcessIds.Contains(process.Id))
                    {
                        continue;
                    }

                    string? imagePath = ExecutablePaths.ImagePathOfProcess(process.Id);
                    if (string.IsNullOrEmpty(imagePath))
                    {
                        try
                        {
                            imagePath = process.MainModule?.FileName;
                        }
                        catch
                        {
                            // Protected or cross-session process not owned by this installation.
                        }
                    }

                    if (string.IsNullOrEmpty(imagePath))
                    {
                        continue;
                    }

                    string fullImagePath = Path.GetFullPath(imagePath);
                    bool matchesBundled = bundledExists && ExecutablePaths.SameFile(imagePath, bundledPath);
                    bool matchesStaged = checkStagedTransport &&
                        stagedPrefixes.Any(prefix => fullImagePath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
                    if (!matchesBundled && !matchesStaged)
                    {
                        continue;
                    }

                    Log($"Stopping orphaned bundled helper {processName} (PID {process.Id}) at {imagePath}", isRun: IsLogEnabled);
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(killTimeoutMs);
                }
                catch (Exception exception) when (exception is ArgumentException or InvalidOperationException)
                {
                    // Exited concurrently during inspection.
                }
                catch (Exception exception)
                {
                    Log($"Could not stop orphaned bundled helper {processName}", exception, isRun: IsLogEnabled);
                }
                finally
                {
                    process.Dispose();
                }
            }
        }
    }

    /// <summary>Removes stale <c>dir_*</c> symlink and <c>bin_*</c> copy directories under a PT staging root.</summary>
    /// <param name="stagingRoot">Candidate staging directory to inspect and clean.</param>
    static void SweepStagedTransportArtifacts(string? stagingRoot)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(stagingRoot) || !Directory.Exists(stagingRoot))
            {
                return;
            }

            foreach (string entry in Directory.GetDirectories(stagingRoot))
            {
                string directoryName = Path.GetFileName(entry);
                if (!directoryName.StartsWith(StagedLinkPrefix, StringComparison.OrdinalIgnoreCase) &&
                    !directoryName.StartsWith(StagedBinaryPrefix, StringComparison.OrdinalIgnoreCase))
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
                    // Locked by an active handle; the next pre-connect sweep cleans it.
                }
            }
        }
        catch
        {
            // Non-critical temporary staging cleanup.
        }
    }

    /// <summary>Atomically writes <see cref="CurrentRecords"/> to <see cref="AppPaths.ChildProcessFile"/>.</summary>
    static void Persist()
    {
        try
        {
            AtomicFile.WriteAllText(AppPaths.ChildProcessFile, JsonSerializer.Serialize(CurrentRecords, SerializerOptions));
        }
        catch (Exception exception)
        {
            Log("Could not persist the child process records", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Serializable identity snapshot of one spawned helper process.</summary>
    /// <param name="Id">OS process identifier.</param>
    /// <param name="Name">Executable process name without extension.</param>
    /// <param name="StartTicks">Exact process creation timestamp ticks preventing PID-reuse false matches.</param>
    sealed record ProcessRecord(int Id, string Name, long StartTicks);
}
