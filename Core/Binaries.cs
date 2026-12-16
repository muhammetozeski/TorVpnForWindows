using System.Text;
using System.IO.Compression;
using System.Security.Cryptography;

namespace TorVpnForWindows.Core;

/// <summary>
/// The executables the session actually runs. Resolved once per connect so that a tool the machine
/// keeps updated is preferred over the copy shipped inside this application, and a change to PATH
/// is picked up without restarting.
/// </summary>
public enum BinarySource
{
    /// <summary>Found in a directory listed in the PATH environment variable.</summary>
    SystemPath,

    /// <summary>The copy distributed in the application's AppData/Tools directory.</summary>
    Bundled
}

public sealed record ResolvedBinary(string Path, BinarySource Source, string? Version)
{
    public string Describe() =>
        $"{System.IO.Path.GetFileName(Path)} <- {(Source == BinarySource.SystemPath ? "PATH" : "bundled")}" +
        $" ({Path}){(Version is null ? string.Empty : $", {Version}")}";
}

public sealed record Binaries(ResolvedBinary Tor, ResolvedBinary Lyrebird, ResolvedBinary SingBox)
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 1, Max = 60, Order = 1)]
    public static TimeSpan VersionProbeTimeout = TimeSpan.FromSeconds(8);
    readonly Lock RuntimeGate = new();
    readonly HashSet<string> RuntimePaths = new(StringComparer.OrdinalIgnoreCase);
    static readonly Lock ExtractionGate = new();
    static readonly Lock FaultyGate = new();
    static readonly HashSet<string> FaultyPathBinaries = new(StringComparer.OrdinalIgnoreCase);
    static bool Extracted;

    /// <summary>Notifies WFP guards immediately whenever an additional runtime or fallback binary path is registered.</summary>
    public Action<string>? InfrastructurePathRegistered { get; set; }

    /// <summary>Excludes a PATH executable that crashed at runtime so retries fall back to the bundled binary.</summary>
    public static void MarkFaulty(ResolvedBinary binary)
    {
        if (binary.Source != BinarySource.SystemPath) return;
        lock (FaultyGate)
        {
            if (FaultyPathBinaries.Add(binary.Path))
                Log($"Marked PATH binary as faulty for this process; falling back to bundled copy: {binary.Path}", isRun: IsLogEnabled);
        }
    }

    /// <summary>Clears runtime PATH exclusions.</summary>
    public static void ClearFaulty()
    {
        lock (FaultyGate) FaultyPathBinaries.Clear();
    }

    public static Binaries Resolve()
    {
        EnsureExtracted();
        var tor = Resolve(
            "tor.exe",
            AppPaths.BundledTorExe,
            path => ProbeVersion(path, "--version", "Tor version"));

        var lyrebird = Resolve(
            "lyrebird.exe",
            AppPaths.BundledLyrebirdExe,
            path => IsValidWindowsExecutable(path) ? "PE" : null);

        var singBox = Resolve(
            "sing-box.exe",
            AppPaths.BundledSingBoxExe,
            path =>
            {
                var dir = System.IO.Path.GetDirectoryName(path);
                if (string.IsNullOrEmpty(dir) || !File.Exists(System.IO.Path.Combine(dir, "wintun.dll")))
                {
                    Log($"Ignoring {path}: wintun.dll is not present alongside sing-box.exe", isRun: IsLogEnabled);
                    return null;
                }

                return ProbeVersion(path, "version", "sing-box");
            });

        var resolved = new Binaries(tor, lyrebird, singBox);
        resolved.RegisterInfrastructurePath(tor.Path);
        resolved.RegisterInfrastructurePath(lyrebird.Path);
        resolved.RegisterInfrastructurePath(singBox.Path);
        return resolved;
    }

    private static bool IsValidWindowsExecutable(string executablePath)
    {
        try
        {
            using var stream = new FileStream(executablePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length < 1024)
            {
                return false;
            }

            Span<byte> mz = stackalloc byte[2];
            return stream.Read(mz) == 2 && mz[0] == (byte)'M' && mz[1] == (byte)'Z';
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Opens the signed host's embedded tools only into its own portable AppData/Tools directory.</summary>
    public static void EnsureExtracted()
    {
        lock (ExtractionGate)
        {
            if (Extracted && RequiredFilesPresent()) return;
            using var payload = typeof(Binaries).Assembly.GetManifestResourceStream("TorVpnForWindows.payload.zip")
                ?? throw new InvalidDataException("The application does not contain its distributed tools.");
            string digest = Convert.ToHexString(SHA256.HashData(payload));
            payload.Position = 0;
            string stamp = Path.Combine(AppPaths.AppCache, "tools.sha256");
            if (RequiredFilesPresent() && File.Exists(stamp))
            {
                var existingStamp = ExecuteResiliently(
                    () => File.ReadAllText(stamp).Trim(),
                    static error => error is IOException or UnauthorizedAccessException);
                if (existingStamp == digest)
                {
                    Extracted = true;
                    return;
                }
            }
            string root = Path.GetFullPath(AppPaths.Runtime) + Path.DirectorySeparatorChar;
            using var archive = new ZipArchive(payload, ZipArchiveMode.Read);
            foreach (var entry in archive.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name)) continue;
                string destination = System.IO.Path.GetFullPath(System.IO.Path.Combine(root, entry.FullName));
                if (!destination.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException($"Embedded tool path escapes AppData/Tools: {entry.FullName}");
                Directory.CreateDirectory(System.IO.Path.GetDirectoryName(destination)!);
                if (ExistingFileMatchesEntry(destination, entry))
                {
                    continue;
                }

                ExecuteResiliently(() =>
                {
                    string temporary = destination + ".extracting";
                    try
                    {
                        entry.ExtractToFile(temporary, overwrite: true);
                        ClearReadOnlyIfPresent(destination);
                        File.Move(temporary, destination, overwrite: true);
                        return true;
                    }
                    finally
                    {
                        try { if (File.Exists(temporary)) File.Delete(temporary); } catch { }
                    }
                }, error => error is IOException or UnauthorizedAccessException);
            }
            if (!RequiredFilesPresent()) throw new InvalidDataException("Embedded tools are incomplete.");
            ExecuteResiliently(() =>
            {
                Directory.CreateDirectory(AppPaths.AppCache);
                var tempStamp = stamp + ".tmp";
                File.WriteAllText(tempStamp, digest);
                File.Move(tempStamp, stamp, overwrite: true);
                return true;
            }, static error => error is IOException or UnauthorizedAccessException);
            Extracted = true;
            Log($"Embedded tools prepared at {AppPaths.Runtime}", isRun: IsLogEnabled);
        }
    }

    private static bool ExistingFileMatchesEntry(string destination, ZipArchiveEntry entry)
    {
        try
        {
            if (!File.Exists(destination))
            {
                return false;
            }

            var info = new FileInfo(destination);
            if (info.Length != entry.Length)
            {
                return false;
            }

            using var existingStream = new FileStream(destination, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var entryStream = entry.Open();
            var existingHash = SHA256.HashData(existingStream);
            var entryHash = SHA256.HashData(entryStream);
            return existingHash.AsSpan().SequenceEqual(entryHash);
        }
        catch
        {
            return false;
        }
    }

    private static void ClearReadOnlyIfPresent(string path)
    {
        try
        {
            if (!File.Exists(path)) return;
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
            }
        }
        catch { }
    }

    /// <summary>Registers an additional infrastructure executable spelling (such as a space-free PT alias).</summary>
    public void RegisterInfrastructurePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        var canonical = ExecutablePaths.Canonicalize(path);
        lock (RuntimeGate)
        {
            RuntimePaths.Add(path);
            if (canonical is not null)
            {
                RuntimePaths.Add(canonical);
            }
        }

        var callback = InfrastructurePathRegistered;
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
    /// Builds a clean <see cref="Binaries"/> instance after falling back from a faulty <c>PATH</c>
    /// <c>sing-box.exe</c> to the bundled copy without retaining the faulty <c>PATH</c> binary in
    /// <see cref="InfrastructurePaths"/>.
    /// </summary>
    public Binaries WithBundledSingBoxFallback(string bundledSingBoxPath)
    {
        var faultySpellings = ProgramListRules.SpellingsOf([SingBox.Path]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var updated = new Binaries(Tor, Lyrebird, new ResolvedBinary(bundledSingBoxPath, BinarySource.Bundled, null))
        {
            InfrastructurePathRegistered = InfrastructurePathRegistered
        };
        updated.RegisterInfrastructurePath(Tor.Path);
        updated.RegisterInfrastructurePath(Lyrebird.Path);
        updated.RegisterInfrastructurePath(bundledSingBoxPath);

        string[] carryOver;
        lock (RuntimeGate)
        {
            carryOver = RuntimePaths.Where(p => !faultySpellings.Contains(p)).ToArray();
        }

        foreach (var path in carryOver)
        {
            updated.RegisterInfrastructurePath(path);
        }

        return updated;
    }

    /// <summary>Checks the required tools/data exist and are non-empty before trusting an extraction stamp.</summary>
    static bool RequiredFilesPresent() => new[] { AppPaths.BundledTorExe, AppPaths.BundledLyrebirdExe,
        AppPaths.BundledSingBoxExe, System.IO.Path.Combine(System.IO.Path.GetDirectoryName(AppPaths.BundledSingBoxExe)!, "wintun.dll"),
        AppPaths.GeoIpFile, AppPaths.GeoIpV6File }.All(static path =>
        {
            try { return File.Exists(path) && new FileInfo(path).Length > 0; }
            catch { return false; }
        });

    public IEnumerable<string> Describe()
    {
        yield return Tor.Describe();
        yield return Lyrebird.Describe();
        yield return SingBox.Describe();
    }

    /// <summary>
    /// Exact image locations used by every permission consumer, including real images launched by
    /// a PATH shim. The same file name in another directory never receives these permissions.
    /// </summary>
    public IReadOnlyList<string> InfrastructurePaths
    {
        get
        {
            lock (RuntimeGate)
                return ProgramListRules.SpellingsOf(new[] { Tor.Path, Lyrebird.Path, SingBox.Path }.Concat(RuntimePaths));
        }
    }

    /// <summary>Registers actual executable locations only from a process tree started by this session.</summary>
    /// <param name="rootProcessId">The tracked launcher or tool process.</param>
    /// <returns>New image locations that must be admitted to the native filters.</returns>
    public IReadOnlyList<string> DiscoverProcessImages(int rootProcessId, JobObject job)
    {
        var added = new List<string>();
        foreach (var reported in ProcessTree.GetImagePaths(rootProcessId, job.Contains))
        {
            var path = ExecutablePaths.Canonicalize(reported);
            if (path is null) continue;
            lock (RuntimeGate)
                if (RuntimePaths.Add(path)) added.Add(path);
        }
        return added;
    }


    /// <summary>
    /// Resolves <paramref name="fileName"/> from PATH, falling back to <paramref name="bundledPath"/>.
    ///
    /// <paramref name="versionProbe"/> runs the candidate and returns its version string, or null if
    /// the file is not the program it claims to be. A PATH entry that fails the probe is skipped, so
    /// an unrelated or broken executable with a matching name cannot break the session.
    /// </summary>
    public static ResolvedBinary Resolve(
        string fileName,
        string bundledPath,
        Func<string, string?>? versionProbe = null)
    {
        foreach (var candidate in EnumeratePathCandidates(fileName))
        {
            if (string.Equals(candidate, bundledPath, StringComparison.OrdinalIgnoreCase))
            {
                continue; // Already covered by the fallback.
            }

            bool faulty;
            lock (FaultyGate)
            {
                faulty = FaultyPathBinaries.Contains(candidate);
            }

            if (faulty)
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
            catch (Exception ex)
            {
                Log($"Ignoring {candidate}: the version probe threw {ex.GetType().Name}: {ex.Message}", isRun: IsLogEnabled);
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

        if (!File.Exists(bundledPath)) throw new FileNotFoundException($"{fileName} was not found in PATH or AppData/Tools.", bundledPath);
        Log($"Using the bundled {fileName}: {bundledPath}", isRun: IsLogEnabled);
        return new ResolvedBinary(bundledPath, BinarySource.Bundled, null);
    }

    /// <summary>
    /// Every existing file matching <paramref name="fileName"/> in a PATH directory, in PATH order.
    ///
    /// Relative PATH entries such as "." are skipped on purpose: they resolve against the current
    /// working directory, which is the behaviour this lookup exists to avoid.
    /// </summary>
    public static IEnumerable<string> EnumeratePathCandidates(string fileName)
    {
        var raw = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(raw))
        {
            yield break;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in raw.Split(Path.PathSeparator))
        {
            var directory = entry.Trim().Trim('"');

            if (directory.Length == 0)
            {
                continue;
            }

            if (!System.IO.Path.IsPathFullyQualified(directory))
            {
                Log($"Skipping the non-qualified PATH entry '{directory}'; it would resolve against the working directory", isRun: IsLogEnabled);
                continue;
            }

            string full;
            try
            {
                full = Path.GetFullPath(Path.Combine(directory, fileName));
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                continue; // A malformed PATH entry is not worth failing over.
            }

            if (!seen.Add(full))
            {
                continue;
            }

            bool exists;
            try
            {
                exists = File.Exists(full);
            }
            catch (Exception ex)
            {
                Log($"Could not inspect '{full}': {ex.GetType().Name}", isRun: IsLogEnabled);
                continue;
            }

            if (exists)
            {
                bool isShim = false;
                try
                {
                    isShim = File.Exists(Path.ChangeExtension(full, ".shim"));
                }
                catch
                {
                    // Ignore unreadable sidecar checks and inspect the candidate normally.
                }

                if (isShim)
                {
                    Log($"Skipping the PATH shim '{full}'; package-manager shims inject arguments and spawn wrapper processes", isRun: IsLogEnabled);
                    continue;
                }

                yield return full;
            }
        }
    }

    /// <summary>
    /// Runs a candidate with the given arguments and returns the first output line that contains
    /// <paramref name="expectedToken"/>, or null. Used to confirm a PATH hit really is the tool.
    /// </summary>
    public static string? ProbeVersion(string executablePath, string arguments, string expectedToken)
    {
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = executablePath,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            foreach (var argument in arguments.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                startInfo.ArgumentList.Add(argument);
            }

            using var process = Process.Start(startInfo);
            if (process is null)
            {
                return null;
            }

            using var timeout = new CancellationTokenSource(VersionProbeTimeout);
            var stdout = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderr = process.StandardError.ReadToEndAsync(timeout.Token);

            if (!process.WaitForExit((int)Math.Clamp(VersionProbeTimeout.TotalMilliseconds, 500, 120000)))
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception ex)
                {
                    Log($"Could not stop the hung version probe for {executablePath}", ex, isRun: IsLogEnabled);
                }

                return null;
            }

            if (process.ExitCode != 0)
            {
                return null;
            }

            foreach (var line in (stdout.GetAwaiter().GetResult() + Environment.NewLine + stderr.GetAwaiter().GetResult()).Split('\n'))
            {
                var trimmed = line.Trim();
                if (trimmed.Contains(expectedToken, StringComparison.OrdinalIgnoreCase))
                {
                    return trimmed.Length > 120 ? trimmed[..120] : trimmed;
                }
            }

            return null;
        }
        catch (Exception ex)
        {
            Log($"Version probe for {executablePath} failed: {ex.GetType().Name}: {ex.Message}", isRun: IsLogEnabled);
            return null;
        }
    }
}
