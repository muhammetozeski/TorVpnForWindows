using System.Buffers;
using System.IO.Compression;
using IoPath = System.IO.Path;

namespace TorVpnForWindows.Core;

/// <summary>Indicates whether a helper binary was resolved from <c>PATH</c> or the application's bundled tools directory.</summary>
public enum BinarySource
{
    /// <summary>Resolved from an absolute directory listed in the <c>PATH</c> environment variable.</summary>
    SystemPath,

    /// <summary>Resolved from the signed application's <c>AppData\Tools</c> directory.</summary>
    Bundled
}

/// <summary>Identifies one resolved helper executable, where it came from, and its probed version banner.</summary>
/// <param name="Path">Full path to the resolved executable file.</param>
/// <param name="Source">Origin of the binary (<see cref="BinarySource.SystemPath"/> or <see cref="BinarySource.Bundled"/>).</param>
/// <param name="Version">Version line reported during probing, or <c>null</c> for bundled fallbacks.</param>
public sealed record ResolvedBinary(string Path, BinarySource Source, string? Version)
{
    /// <summary>Formats a single-line human-readable description of the binary origin and version for logs.</summary>
    /// <returns>Formatted diagnostic string.</returns>
    public string Describe() =>
        $"{IoPath.GetFileName(Path)} <- {(Source == BinarySource.SystemPath ? "PATH" : "bundled")}" +
        $" ({Path}){(Version is null ? string.Empty : $", {Version}")}";
}

/// <summary>
/// Unpacks the embedded helper tools archive into <see cref="AppPaths.Runtime"/>, resolves verified
/// <c>PATH</c> or bundled copies of <c>tor.exe</c>, <c>lyrebird.exe</c>, and <c>sing-box.exe</c>,
/// tracks runtime fallback exclusions, and maintains exact infrastructure executable paths for WFP and routing.
/// </summary>
/// <param name="Tor">Resolved <c>tor.exe</c> executable.</param>
/// <param name="Lyrebird">Resolved <c>lyrebird.exe</c> pluggable-transport executable.</param>
/// <param name="SingBox">Resolved <c>sing-box.exe</c> Wintun tunnel executable.</param>
[ShowInUISection(AdvancedSection.ProcessesAndLogging, Order = 32)]
public sealed record Binaries(ResolvedBinary Tor, ResolvedBinary Lyrebird, ResolvedBinary SingBox)
{
    const bool IsLogEnabled = true;
    const string TorFileName = "tor.exe";
    const string LyrebirdFileName = "lyrebird.exe";
    const string SingBoxFileName = "sing-box.exe";
    const string WintunDllFileName = "wintun.dll";
    const string PathEnvironmentVariable = "PATH";
    const string ShimExtension = ".shim";
    const string ExtractingTempSuffix = ".extracting";
    const int MaxVersionLineLength = 120;
    const int MinProbeTimeoutMs = 1000;
    const int MaxProbeTimeoutMs = 60000;
    const int StreamDrainTimeoutMs = 2000;
    const int ArchiveCompareBufferBytes = 65536;

    /// <summary>Maximum time waited for a <c>PATH</c> candidate to answer a version probe.</summary>
    [ShowInUI(Min = 1, Max = 60, Order = 1)]
    public static TimeSpan VersionProbeTimeout = TimeSpan.FromSeconds(8);

    static readonly Lock ExtractionGate = new();
    static readonly Lock FaultyGate = new();
    static readonly HashSet<string> FaultyPathBinaries = new(StringComparer.OrdinalIgnoreCase);
    static bool Extracted;

    readonly Lock RuntimeGate = new();
    readonly HashSet<string> RuntimePaths = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Optional callback notified synchronously whenever a new runtime or fallback helper path is registered.</summary>
    public Action<string>? InfrastructurePathRegistered { get; set; }

    /// <summary>
    /// All canonical and alias spellings of the helper binaries active in this session, used by WFP
    /// and <see cref="NetworkPolicy"/> so permissions never rely on spoofable file names.
    /// </summary>
    public IReadOnlyList<string> InfrastructurePaths
    {
        get
        {
            lock (RuntimeGate)
            {
                return ProgramListRules.SpellingsOf([Tor.Path, Lyrebird.Path, SingBox.Path, .. RuntimePaths]);
            }
        }
    }

    /// <summary>Marks a <c>PATH</c> binary as faulty for the remainder of this process so retries switch to the bundled copy.</summary>
    /// <param name="binary">Resolved binary that crashed or failed startup.</param>
    public static void MarkFaulty(ResolvedBinary binary)
    {
        if (binary.Source != BinarySource.SystemPath)
        {
            return;
        }

        lock (FaultyGate)
        {
            if (FaultyPathBinaries.Add(binary.Path))
            {
                if (ExecutablePaths.Canonicalize(binary.Path) is string canonical)
                {
                    FaultyPathBinaries.Add(canonical);
                }

                Log($"Marked PATH binary as faulty for this process; falling back to bundled copy: {binary.Path}", isRun: IsLogEnabled);
            }
        }
    }

    /// <summary>Checks whether <paramref name="path"/> (or its canonical target) has been marked faulty during this process run.</summary>
    /// <param name="path">Candidate executable path to check.</param>
    /// <returns><c>true</c> when <paramref name="path"/> was previously recorded via <see cref="MarkFaulty"/>; otherwise <c>false</c>.</returns>
    public static bool IsFaulty(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string? canonical = null;
        lock (FaultyGate)
        {
            if (FaultyPathBinaries.Count == 0)
            {
                return false;
            }

            if (FaultyPathBinaries.Contains(path))
            {
                return true;
            }
        }

        canonical = ExecutablePaths.Canonicalize(path);
        if (canonical is null)
        {
            return false;
        }

        lock (FaultyGate)
        {
            return FaultyPathBinaries.Contains(canonical);
        }
    }

    /// <summary>Clears all recorded faulty <c>PATH</c> binary exclusions.</summary>
    public static void ClearFaulty()
    {
        lock (FaultyGate)
        {
            FaultyPathBinaries.Clear();
        }
    }

    /// <summary>Ensures embedded tools are unpacked and resolves <c>tor.exe</c>, <c>lyrebird.exe</c>, and <c>sing-box.exe</c>.</summary>
    /// <returns>Verified helper binaries registered for infrastructure permissions.</returns>
    public static Binaries Resolve()
    {
        EnsureExtracted();

        ResolvedBinary tor = Resolve(
            TorFileName,
            AppPaths.BundledTorExe,
            static candidatePath => ProbeVersion(candidatePath, "--version", "Tor version"));

        ResolvedBinary lyrebird = Resolve(
            LyrebirdFileName,
            AppPaths.BundledLyrebirdExe,
            static candidatePath => ProbeVersion(candidatePath, "--version", "lyrebird"));

        ResolvedBinary singBox = Resolve(
            SingBoxFileName,
            AppPaths.BundledSingBoxExe,
            static candidatePath =>
            {
                string? directory = Path.GetDirectoryName(candidatePath);
                if (string.IsNullOrEmpty(directory) || !File.Exists(Path.Combine(directory, WintunDllFileName)))
                {
                    Log($"Ignoring {candidatePath}: {WintunDllFileName} is not present alongside {SingBoxFileName}", isRun: IsLogEnabled);
                    return null;
                }

                return ProbeVersion(candidatePath, "version", "sing-box");
            });

        var resolved = new Binaries(tor, lyrebird, singBox);
        resolved.RegisterInfrastructurePath(tor.Path);
        resolved.RegisterInfrastructurePath(lyrebird.Path);
        resolved.RegisterInfrastructurePath(singBox.Path);
        return resolved;
    }

    /// <summary>
    /// Verifies every file under <see cref="AppPaths.Runtime"/> byte-for-byte against the signed
    /// executable's embedded <c>payload.zip</c> resource, extracting or repairing any missing or modified file.
    /// </summary>
    public static void EnsureExtracted()
    {
        lock (ExtractionGate)
        {
            if (Extracted && RequiredFilesPresent())
            {
                return;
            }

            Stopwatch stopwatch = Stopwatch.StartNew();
            try
            {
                using Stream payload = typeof(Binaries).Assembly.GetManifestResourceStream(AppConstants.PayloadResourceName)
                    ?? throw new InvalidDataException("The application does not contain its distributed tools.");

                ExtractEmbeddedArchive(payload, AppPaths.Runtime);

                if (!RequiredFilesPresent())
                {
                    throw new InvalidDataException("Embedded tools are incomplete.");
                }

                Extracted = true;
                Log($"Embedded tools verified at {AppPaths.Runtime} (elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1})", isRun: IsLogEnabled);
            }
            finally
            {
                stopwatch.Stop();
            }
        }
    }

    /// <summary>
    /// Safely extracts all file entries from <paramref name="archiveStream"/> into <paramref name="targetDirectory"/>,
    /// rejecting path traversal, skipping unchanged files and entries matched by <paramref name="shouldSkipEntry"/>,
    /// and replacing modified files atomically with retry on sharing collisions.
    /// </summary>
    /// <param name="archiveStream">Readable ZIP archive stream.</param>
    /// <param name="targetDirectory">Destination directory root.</param>
    /// <param name="shouldSkipEntry">Optional predicate receiving <see cref="ZipArchiveEntry.FullName"/> to skip specific files.</param>
    public static void ExtractEmbeddedArchive(
        Stream archiveStream,
        string targetDirectory,
        Func<string, bool>? shouldSkipEntry = null)
    {
        string targetRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetDirectory)) + Path.DirectorySeparatorChar;
        using var archive = new ZipArchive(archiveStream, ZipArchiveMode.Read, leaveOpen: true);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.Name) || (shouldSkipEntry is not null && shouldSkipEntry(entry.FullName)))
            {
                continue;
            }

            string destination = Path.GetFullPath(Path.Combine(targetRoot, entry.FullName));
            if (!destination.StartsWith(targetRoot, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Embedded archive path escapes target directory: {entry.FullName}");
            }

            string? destinationDirectory = Path.GetDirectoryName(destination);
            if (!string.IsNullOrEmpty(destinationDirectory))
            {
                Directory.CreateDirectory(destinationDirectory);
            }

            if (ExistingFileMatchesEntry(destination, entry))
            {
                continue;
            }

            ExecuteResiliently(() =>
            {
                string temporaryPath = destination + ExtractingTempSuffix;
                try
                {
                    AtomicFile.ClearReadOnlyIfPresent(temporaryPath);
                    entry.ExtractToFile(temporaryPath, overwrite: true);
                    AtomicFile.ClearReadOnlyIfPresent(destination);
                    File.Move(temporaryPath, destination, overwrite: true);
                    return true;
                }
                finally
                {
                    AtomicFile.TryDeleteTempFile(temporaryPath);
                }
            }, AtomicFile.IsSharingOrAccessCollision);
        }
    }

    /// <summary>
    /// Resolves <paramref name="fileName"/> from qualified <c>PATH</c> entries first, validating hits
    /// with <paramref name="versionProbe"/> and falling back to <paramref name="bundledPath"/>.
    /// </summary>
    /// <param name="fileName">Executable file name to locate.</param>
    /// <param name="bundledPath">Fallback path under <see cref="AppPaths.Runtime"/>.</param>
    /// <param name="versionProbe">Optional validator returning a version banner when the candidate is genuine.</param>
    /// <returns>Resolved binary metadata.</returns>
    public static ResolvedBinary Resolve(
        string fileName,
        string bundledPath,
        Func<string, string?>? versionProbe = null)
    {
        foreach (string candidate in EnumeratePathCandidates(fileName))
        {
            if (string.Equals(candidate, bundledPath, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool isFaulty;
            lock (FaultyGate)
            {
                isFaulty = FaultyPathBinaries.Contains(candidate);
            }

            if (isFaulty)
            {
                Log($"Skipping {candidate}: it failed earlier in this process", isRun: IsLogEnabled);
                continue;
            }

            if (versionProbe is null)
            {
                Log($"Using {fileName} from PATH: {candidate}", isRun: IsLogEnabled);
                return new ResolvedBinary(candidate, BinarySource.SystemPath, null);
            }

            string? version;
            try
            {
                version = versionProbe(candidate);
            }
            catch (Exception exception)
            {
                Log($"Ignoring {candidate}: the version probe threw {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
                continue;
            }

            if (version is null)
            {
                Log($"Ignoring {candidate}: it did not identify itself as {fileName}", isRun: IsLogEnabled);
                continue;
            }

            Log($"Using {fileName} from PATH: {candidate} ({version})", isRun: IsLogEnabled);
            return new ResolvedBinary(candidate, BinarySource.SystemPath, version);
        }

        if (!File.Exists(bundledPath))
        {
            throw new FileNotFoundException($"{fileName} was not found in PATH or AppData/Tools.", bundledPath);
        }

        Log($"Using the bundled {fileName}: {bundledPath}", isRun: IsLogEnabled);
        return new ResolvedBinary(bundledPath, BinarySource.Bundled, null);
    }

    /// <summary>
    /// Enumerates existing files matching <paramref name="fileName"/> across fully qualified <c>PATH</c>
    /// directories while rejecting relative paths and package-manager <c>.shim</c> wrappers.
    /// </summary>
    /// <param name="fileName">Executable file name to search for.</param>
    /// <returns>Candidate full paths in <c>PATH</c> precedence order.</returns>
    public static IEnumerable<string> EnumeratePathCandidates(string fileName)
    {
        string? rawPath = Environment.GetEnvironmentVariable(PathEnvironmentVariable);
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            yield break;
        }

        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string entry in rawPath.Split(Path.PathSeparator))
        {
            string directory = entry.Trim().Trim('"');
            if (directory.Length == 0)
            {
                continue;
            }

            if (!Path.IsPathFullyQualified(directory))
            {
                Log($"Skipping the non-qualified PATH entry '{directory}'; it would resolve against the working directory", isRun: IsLogEnabled);
                continue;
            }

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(Path.Combine(directory, fileName));
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
                continue;
            }

            if (!seenPaths.Add(fullPath))
            {
                continue;
            }

            bool exists;
            try
            {
                exists = File.Exists(fullPath);
            }
            catch (Exception exception)
            {
                Log($"Could not inspect '{fullPath}': {exception.GetType().Name}", isRun: IsLogEnabled);
                continue;
            }

            if (!exists)
            {
                continue;
            }

            bool hasShimSidecar = false;
            try
            {
                hasShimSidecar = File.Exists(Path.ChangeExtension(fullPath, ShimExtension));
            }
            catch
            {
                // Inspect the executable normally if sidecar check is inaccessible.
            }

            if (hasShimSidecar)
            {
                Log($"Skipping the PATH shim '{fullPath}'; package-manager shims inject arguments and spawn wrapper processes", isRun: IsLogEnabled);
                continue;
            }

            yield return fullPath;
        }
    }

    /// <summary>
    /// Runs <paramref name="executablePath"/> with <paramref name="arguments"/> and returns the first
    /// output line containing <paramref name="expectedToken"/>, or <c>null</c> on timeout/mismatch.
    /// </summary>
    /// <param name="executablePath">Candidate binary path.</param>
    /// <param name="arguments">Space-separated version arguments.</param>
    /// <param name="expectedToken">Expected banner substring.</param>
    /// <returns>Trimmed version banner up to 120 characters, or <c>null</c>.</returns>
    public static string? ProbeVersion(string executablePath, string arguments, string expectedToken)
    {
        try
        {
            string[] splitArguments = arguments.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            ProcessStartInfo startInfo = ChildProcess.CreateHeadlessStartInfo(executablePath, splitArguments);

            using Process? process = Process.Start(startInfo);
            if (process is null)
            {
                return null;
            }

            int probeTimeoutMs = (int)Math.Clamp(VersionProbeTimeout.TotalMilliseconds, MinProbeTimeoutMs, MaxProbeTimeoutMs);
            using var timeoutSource = new CancellationTokenSource(probeTimeoutMs + StreamDrainTimeoutMs);
            Task<string> standardOutputTask = process.StandardOutput.ReadToEndAsync(timeoutSource.Token);
            Task<string> standardErrorTask = process.StandardError.ReadToEndAsync(timeoutSource.Token);

            if (!process.WaitForExit(probeTimeoutMs))
            {
                try
                {
                    timeoutSource.Cancel();
                }
                catch
                {
                    // Disposal cleans up the token source below.
                }

                ChildProcess.KillImmediately(process, executablePath);
                ObserveFaultedTask(standardOutputTask);
                ObserveFaultedTask(standardErrorTask);
                return null;
            }

            if (process.ExitCode != 0)
            {
                try
                {
                    timeoutSource.Cancel();
                }
                catch
                {
                    // Disposal cleans up the token source below.
                }

                ObserveFaultedTask(standardOutputTask);
                ObserveFaultedTask(standardErrorTask);
                return null;
            }

            string combinedOutput = standardOutputTask.GetAwaiter().GetResult() +
                                    Environment.NewLine +
                                    standardErrorTask.GetAwaiter().GetResult();
            foreach (string line in combinedOutput.Split('\n'))
            {
                string trimmed = line.Trim();
                if (trimmed.Contains(expectedToken, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed.Length > MaxVersionLineLength ? trimmed[..MaxVersionLineLength] : trimmed;
                }
            }

            return null;
        }
        catch (Exception exception)
        {
            Log($"Version probe for {executablePath} failed: {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
            return null;
        }
    }

    /// <summary>Registers an additional runtime helper path (such as a space-free PT alias) and notifies active WFP guards.</summary>
    /// <param name="path">Executable path to admit as session infrastructure.</param>
    public void RegisterInfrastructurePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        string? canonical = ExecutablePaths.Canonicalize(path);
        lock (RuntimeGate)
        {
            RuntimePaths.Add(path);
            if (canonical is not null)
            {
                RuntimePaths.Add(canonical);
            }
        }

        Action<string>? callback = InfrastructurePathRegistered;
        if (callback is not null)
        {
            callback(path);
            if (canonical is not null && !string.Equals(canonical, path, StringComparison.OrdinalIgnoreCase))
            {
                callback(canonical);
            }
        }
    }

    /// <summary>
    /// Produces a replacement <see cref="Binaries"/> set using <paramref name="bundledSingBoxPath"/>
    /// while removing all spellings of the failed <c>PATH</c> <c>sing-box.exe</c> from <see cref="InfrastructurePaths"/>.
    /// </summary>
    /// <param name="bundledSingBoxPath">Bundled <c>sing-box.exe</c> fallback path.</param>
    /// <returns>Updated <see cref="Binaries"/> instance sharing the existing <see cref="InfrastructurePathRegistered"/> callback.</returns>
    public Binaries WithBundledSingBoxFallback(string bundledSingBoxPath)
    {
        HashSet<string> faultySpellings = ProgramListRules.SpellingsOf([SingBox.Path])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var updated = new Binaries(Tor, Lyrebird, new ResolvedBinary(bundledSingBoxPath, BinarySource.Bundled, null))
        {
            InfrastructurePathRegistered = InfrastructurePathRegistered
        };
        updated.RegisterInfrastructurePath(Tor.Path);
        updated.RegisterInfrastructurePath(Lyrebird.Path);
        updated.RegisterInfrastructurePath(bundledSingBoxPath);

        string[] retainedRuntimePaths;
        lock (RuntimeGate)
        {
            retainedRuntimePaths = RuntimePaths.Where(existing => !faultySpellings.Contains(existing)).ToArray();
        }

        foreach (string retainedPath in retainedRuntimePaths)
        {
            updated.RegisterInfrastructurePath(retainedPath);
        }

        return updated;
    }

    /// <summary>Returns the human-readable descriptions of all three resolved helper binaries.</summary>
    /// <returns>Three diagnostic summary lines.</returns>
    public IEnumerable<string> Describe()
    {
        yield return Tor.Describe();
        yield return Lyrebird.Describe();
        yield return SingBox.Describe();
    }

    /// <summary>
    /// Walks the live process tree rooted at <paramref name="rootProcessId"/> inside <paramref name="job"/>
    /// and registers any newly discovered descendant executable paths.
    /// </summary>
    /// <param name="rootProcessId">Root helper process ID.</param>
    /// <param name="job">Owning Windows Job object verifying process membership.</param>
    /// <returns>Newly discovered canonical executable paths added during this scan.</returns>
    public IReadOnlyList<string> DiscoverProcessImages(int rootProcessId, JobObject job) =>
        DiscoverProcessImages(ProcessTree.GetImagePaths(rootProcessId, job.Contains));

    /// <summary>
    /// Registers any newly discovered descendant executable paths from a previously captured process-tree snapshot.
    /// </summary>
    /// <param name="reportedPaths">Executable image paths returned by a single <see cref="ProcessTree.GetImagePaths"/> scan.</param>
    /// <returns>Newly discovered canonical executable paths added from <paramref name="reportedPaths"/>.</returns>
    public IReadOnlyList<string> DiscoverProcessImages(IEnumerable<string> reportedPaths)
    {
        List<string> added = [];
        foreach (string reported in reportedPaths)
        {
            string? canonical = ExecutablePaths.Canonicalize(reported);
            if (canonical is null)
            {
                continue;
            }

            bool isNew;
            lock (RuntimeGate)
            {
                isNew = RuntimePaths.Add(canonical);
            }

            if (isNew)
            {
                try
                {
                    InfrastructurePathRegistered?.Invoke(canonical);
                    added.Add(canonical);
                }
                catch
                {
                    lock (RuntimeGate)
                    {
                        RuntimePaths.Remove(canonical);
                    }

                    throw;
                }
            }
        }

        return added;
    }

    /// <summary>Attaches a fault-only continuation to <paramref name="task"/> so abandoned stream reads never raise unobserved exceptions.</summary>
    /// <param name="task">Stream reader task to observe on fault.</param>
    static void ObserveFaultedTask(Task task) =>
        _ = task.ContinueWith(static faulted => _ = faulted.Exception, TaskContinuationOptions.OnlyOnFaulted);

    /// <summary>
    /// Checks whether <paramref name="destination"/> already exists with identical byte length and
    /// exact byte-for-byte content as <paramref name="entry"/>, short-circuiting on the first mismatch.
    /// </summary>
    /// <param name="destination">On-disk target file path.</param>
    /// <param name="entry">Embedded archive entry to compare against.</param>
    /// <returns><c>true</c> when the existing file matches <paramref name="entry"/> byte-for-byte; otherwise <c>false</c>.</returns>
    static bool ExistingFileMatchesEntry(string destination, ZipArchiveEntry entry)
    {
        try
        {
            if (!File.Exists(destination))
            {
                return false;
            }

            long expectedLength = entry.Length;
            var fileInfo = new FileInfo(destination);
            if (fileInfo.Length != expectedLength)
            {
                return false;
            }

            using var existingStream = new FileStream(
                destination,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 1,
                FileOptions.SequentialScan);
            using Stream entryStream = entry.Open();

            byte[] diskBuffer = ArrayPool<byte>.Shared.Rent(ArchiveCompareBufferBytes);
            byte[] entryBuffer = ArrayPool<byte>.Shared.Rent(ArchiveCompareBufferBytes);
            try
            {
                long remaining = expectedLength;
                while (remaining > 0)
                {
                    int chunkLength = (int)Math.Min(ArchiveCompareBufferBytes, remaining);
                    if (!ReadExactBytes(existingStream, diskBuffer.AsSpan(0, chunkLength)) ||
                        !ReadExactBytes(entryStream, entryBuffer.AsSpan(0, chunkLength)) ||
                        !diskBuffer.AsSpan(0, chunkLength).SequenceEqual(entryBuffer.AsSpan(0, chunkLength)))
                    {
                        return false;
                    }

                    remaining -= chunkLength;
                }

                return existingStream.ReadByte() == -1 && entryStream.ReadByte() == -1;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(diskBuffer);
                ArrayPool<byte>.Shared.Return(entryBuffer);
            }
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Reads exactly <paramref name="destination"/>.Length bytes from <paramref name="stream"/> unless EOF is reached early.</summary>
    /// <param name="stream">Source stream.</param>
    /// <param name="destination">Destination byte span to fill completely.</param>
    /// <returns><c>true</c> if <paramref name="destination"/> was filled completely; <c>false</c> on premature EOF.</returns>
    static bool ReadExactBytes(Stream stream, Span<byte> destination)
    {
        int offset = 0;
        while (offset < destination.Length)
        {
            int read = stream.Read(destination[offset..]);
            if (read <= 0)
            {
                return false;
            }

            offset += read;
        }

        return true;
    }

    /// <summary>Verifies that every required bundled helper binary and GeoIP database exists on disk and is non-empty.</summary>
    /// <returns><c>true</c> when all six required runtime tool files are present and non-empty; otherwise <c>false</c>.</returns>
    static bool RequiredFilesPresent()
    {
        string[] requiredPaths =
        [
            AppPaths.BundledTorExe,
            AppPaths.BundledLyrebirdExe,
            AppPaths.BundledSingBoxExe,
            AppPaths.BundledWintunDll,
            AppPaths.GeoIpFile,
            AppPaths.GeoIpV6File
        ];

        return requiredPaths.All(static requiredPath =>
        {
            try
            {
                return File.Exists(requiredPath) && new FileInfo(requiredPath).Length > 0;
            }
            catch
            {
                return false;
            }
        });
    }
}
