using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace TorVpnForWindows.Core;

/// <summary>
/// Resolves an executable's path to the single spelling the file system itself leads to, and lists
/// the other spellings a running process can still report for that same file.
///
/// The program lists match by path, never by name. A name matches every copy of a program anywhere
/// on the disk, including one put somewhere on purpose to borrow another program's permissions. A
/// path only helps if it is compared in the form the matching engine sees, so paths are resolved
/// through the file system rather than compared as typed: letter case, 8.3 short names, junctions
/// and symbolic links all collapse to the file they actually lead to.
/// </summary>
public static partial class ExecutablePaths
{
    const bool IsLogEnabled = true;
    private const uint FileNameNormalized = 0x0;
    private const uint VolumeNameDos = 0x0;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint FileShareAll = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const int ErrorInsufficientBuffer = 122;

    /// <summary>
    /// The final path of an existing file, or null when there is no such file. Junctions and
    /// symbolic links are followed, short names are expanded, and the letter case is the one stored
    /// on disk.
    /// </summary>
    public static string? Canonicalize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string full;

        try
        {
            full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"').Trim()));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        if (!File.Exists(full))
        {
            return null;
        }

        try
        {
            // Open with zero desired data access (metadata only) so ACL-restricted WindowsApps
            // packages and exclusively locked files still resolve symlinks, junctions and casing.
            using var metadataHandle = CreateFileW(EnsureWin32LongPathPrefix(full), 0, FileShareAll, nint.Zero, OpenExisting, FileFlagBackupSemantics, nint.Zero);
            if (!metadataHandle.IsInvalid)
            {
                var finalFromMetadata = FinalPathOf(metadataHandle);
                if (finalFromMetadata is not null)
                {
                    return finalFromMetadata;
                }
            }
            else
            {
                using var handle = File.OpenHandle(full, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var final = FinalPathOf(handle);
                if (final is not null)
                {
                    return final;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Some protected folders refuse even that. The long form below still resolves the case
            // and the short names; only a link inside such a folder would stay unfollowed.
            Log($"Could not open {full} to resolve its final path ({ex.GetType().Name}); using its long form", isRun: IsLogEnabled);
        }

        return LongFormOf(full) ?? full;
    }

    /// <summary>
    /// Every spelling of an executable a process may report: the final path, and its 8.3 short form
    /// when the volume keeps short names and it differs. Case is not a spelling; every match made
    /// with these ignores case.
    /// </summary>
    public static IReadOnlyList<string> SpellingsOf(string canonicalPath)
    {
        var spellings = new List<string> { canonicalPath };

        var shortForm = ShortFormOf(canonicalPath);
        if (shortForm is not null && !shortForm.Equals(canonicalPath, StringComparison.OrdinalIgnoreCase))
        {
            spellings.Add(shortForm);
        }

        return spellings;
    }

    /// <summary>Whether two paths lead to the same file.</summary>
    public static bool SameFile(string first, string second) =>
        string.Equals(Canonicalize(first) ?? first, Canonicalize(second) ?? second, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Resolves the currently installed canonical target(s) of a stored program-list entry.
    ///
    /// Handles direct paths, links, deleted versioned folders that have a sibling <c>current</c>
    /// link, and updated Microsoft Store <c>WindowsApps</c> MSIX package directories sharing the
    /// exact package name, architecture, resource identifier and publisher hash.
    /// </summary>
    public static IReadOnlyList<string> ResolveInstalledTargets(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return [];
        }

        if (Canonicalize(path) is string direct)
        {
            return [direct];
        }

        string full;
        try
        {
            full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"').Trim()));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return [];
        }

        // Avoid walking ancestor directories on offline UNC shares, which stalls callers on SMB timeouts.
        if (full.StartsWith(@"\\", StringComparison.Ordinal) && !full.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return [];
        }

        var targets = new List<string>();

        for (var dir = Path.GetDirectoryName(full); !string.IsNullOrEmpty(dir); dir = Path.GetDirectoryName(dir))
        {
            var parent = Path.GetDirectoryName(dir);
            var segment = Path.GetFileName(dir);
            if (string.IsNullOrEmpty(parent) || string.IsNullOrEmpty(segment))
            {
                continue;
            }

            var relativeTail = Path.GetRelativePath(dir, full);

            // 1. Deleted versioned package directory whose sibling 'current' link points to the new version.
            if (!segment.Equals("current", StringComparison.OrdinalIgnoreCase))
            {
                var currentDir = Path.Combine(parent, "current");
                try
                {
                    if (Directory.Exists(currentDir) &&
                        (File.GetAttributes(currentDir) & FileAttributes.ReparsePoint) != 0 &&
                        Canonicalize(Path.Combine(currentDir, relativeTail)) is string viaCurrent)
                    {
                        AddUnique(targets, viaCurrent);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }

            // 2. Updated MSIX package under WindowsApps (<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>).
            var expandedParent = LongFormOf(parent) ?? parent;
            if (Path.GetFileName(expandedParent).Equals("WindowsApps", StringComparison.OrdinalIgnoreCase))
            {
                var match = MsixPackageDirPattern().Match(segment);
                if (match.Success)
                {
                    var name = match.Groups["name"].Value;
                    var rest = match.Groups["rest"].Value;
                    try
                    {
                        if (Directory.Exists(expandedParent))
                        {
                            foreach (var sibling in Directory.EnumerateDirectories(expandedParent, $"{name}_*_{rest}"))
                            {
                                var siblingName = Path.GetFileName(sibling);
                                var siblingMatch = MsixPackageDirPattern().Match(siblingName);
                                if (!siblingMatch.Success ||
                                    !siblingMatch.Groups["name"].Value.Equals(name, StringComparison.OrdinalIgnoreCase) ||
                                    !siblingMatch.Groups["rest"].Value.Equals(rest, StringComparison.OrdinalIgnoreCase))
                                {
                                    continue;
                                }

                                if (Canonicalize(Path.Combine(sibling, relativeTail)) is string viaMsix)
                                {
                                    AddUnique(targets, viaMsix);
                                }
                            }
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                    }
                }
            }

            if (targets.Count > 0)
            {
                break;
            }
        }

        return targets;
    }

    private static void AddUnique(List<string> list, string item)
    {
        if (!list.Contains(item, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(item);
        }
    }

    [GeneratedRegex(@"^(?<name>[^_]+)_(?<ver>\d+(?:\.\d+){1,3})_(?<rest>[^_]+_[^_]*_[A-Za-z0-9]+)$", RegexOptions.CultureInvariant)]
    private static partial Regex MsixPackageDirPattern();

    /// <summary>
    /// Normalizes a user-chosen or running-process executable path for storage in a program list:
    /// preserves explicit directory links/junctions (instead of collapsing them to a versioned target)
    /// and promotes versioned package folders to a sibling <c>current</c> link when both lead to the
    /// same executable.
    /// </summary>
    public static string? NormalizeForList(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string full;
        try
        {
            full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"').Trim()));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        if (Canonicalize(full) is not string canonical)
        {
            return null;
        }

        var stored = LongFormOf(full) ?? full;
        return PreferCurrentLink(stored, canonical);
    }

    private static string PreferCurrentLink(string path, string canonical)
    {
        for (var dir = Path.GetDirectoryName(path); !string.IsNullOrEmpty(dir); dir = Path.GetDirectoryName(dir))
        {
            var parent = Path.GetDirectoryName(dir);
            var segment = Path.GetFileName(dir);
            if (string.IsNullOrEmpty(parent) ||
                string.IsNullOrEmpty(segment) ||
                segment.Equals("current", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var currentDir = Path.Combine(parent, "current");
            try
            {
                if (!Directory.Exists(currentDir) ||
                    (File.GetAttributes(currentDir) & FileAttributes.ReparsePoint) == 0)
                {
                    continue;
                }

                var relativeTail = Path.GetRelativePath(dir, path);
                var candidate = Path.Combine(currentDir, relativeTail);
                if (File.Exists(candidate) &&
                    string.Equals(Canonicalize(candidate), canonical, StringComparison.OrdinalIgnoreCase))
                {
                    return LongFormOf(candidate) ?? candidate;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // Keep inspecting outer segments or fall back to the existing path.
            }
        }

        return path;
    }

    /// <summary>
    /// The image path of a running process, resolved like any other path, or null when the process
    /// has exited or does not let its image be read.
    ///
    /// Asked through QueryFullProcessImageName rather than the process's main module. Reading the
    /// module list needs far more access and fails for a process of another bitness, while this
    /// needs only the limited query right that Windows grants for almost every process.
    /// </summary>
    public static string? ImagePathOfProcess(int processId)
    {
        using var handle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)processId);

        if (handle.IsInvalid)
        {
            return null;
        }

        var capacity = 1024;
        while (capacity <= 32768)
        {
            var buffer = new char[capacity];
            var size = (uint)buffer.Length;

            if (QueryFullProcessImageNameW(handle, 0, buffer, ref size))
            {
                var reported = new string(buffer, 0, (int)size);
                return Canonicalize(reported) ?? reported;
            }

            if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
            {
                return null;
            }

            capacity *= 2;
        }

        return null;
    }

    /// <summary>
    /// A case-insensitive, whole-string regular expression for one path, in the syntax sing-box
    /// uses. Go's syntax rejects escapes it does not know, so only its own metacharacters are
    /// escaped: an escaped space, as .NET's Regex.Escape writes it, would make the configuration
    /// fail to load.
    /// </summary>
    public static string ToGoRegex(string path)
    {
        var builder = new StringBuilder("(?i)^", path.Length + 16);

        foreach (var c in path)
        {
            if (@"\.+*?()|[]{}^$".Contains(c))
            {
                builder.Append('\\');
            }

            builder.Append(c);
        }

        builder.Append('$');
        return builder.ToString();
    }

    private static string? FinalPathOf(SafeFileHandle handle)
    {
        var buffer = new char[1024];
        var length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, FileNameNormalized | VolumeNameDos);

        if (length >= buffer.Length)
        {
            buffer = new char[length + 1];
            length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, FileNameNormalized | VolumeNameDos);
        }

        if (length == 0 || length >= buffer.Length)
        {
            return null;
        }

        return StripDevicePrefix(new string(buffer, 0, (int)length));
    }

    /// <summary>
    /// GetFinalPathNameByHandle answers in the \\?\ form. The prefix is dropped so the result reads
    /// like the paths processes report and people type.
    /// </summary>
    private static string StripDevicePrefix(string path)
    {
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            var unc = @"\\" + path[8..];
            return unc.Length >= 260 ? path : unc;
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            var dos = path[4..];
            return dos.Length >= 260 ? path : dos;
        }

        return path;
    }

    private static string EnsureWin32LongPathPrefix(string path)
    {
        if (path.Length < 260 || path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return path;
        }

        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return @"\\?\UNC\" + path[2..];
        }

        return @"\\?\" + path;
    }

    private static string? LongFormOf(string path)
    {
        var target = EnsureWin32LongPathPrefix(path);
        var buffer = new char[1024];
        var length = GetLongPathNameW(target, buffer, (uint)buffer.Length);

        if (length >= buffer.Length)
        {
            buffer = new char[length + 1];
            length = GetLongPathNameW(target, buffer, (uint)buffer.Length);
        }

        return length == 0 || length >= buffer.Length ? null : StripDevicePrefix(new string(buffer, 0, (int)length));
    }

    public static string? ShortFormOf(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        var target = EnsureWin32LongPathPrefix(path);
        var buffer = new char[1024];
        var length = GetShortPathNameW(target, buffer, (uint)buffer.Length);

        if (length >= buffer.Length)
        {
            buffer = new char[length + 1];
            length = GetShortPathNameW(target, buffer, (uint)buffer.Length);
        }

        return length == 0 || length >= buffer.Length ? null : StripDevicePrefix(new string(buffer, 0, (int)length));
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetFinalPathNameByHandleW(SafeFileHandle file, [Out] char[] path, uint length, uint flags);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetLongPathNameW(string shortPath, [Out] char[] longPath, uint length);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetShortPathNameW(string longPath, [Out] char[] shortPath, uint length);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, [Out] char[] name, ref uint size);
}
