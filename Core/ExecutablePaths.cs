using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.FileSystem;
using Windows.Win32.System.Threading;

namespace TorVpnForWindows.Core;

/// <summary>
/// Resolves executable paths to their canonical file-system targets, expands equivalent 8.3 short
/// names and updated package locations, queries running process images, and formats anchored Go
/// regular expressions for <c>sing-box</c>.
/// </summary>
public static partial class ExecutablePaths
{
    const bool IsLogEnabled = true;
    const string CurrentFolderName = "current";
    const string WindowsAppsFolderName = "WindowsApps";
    const string ExtendedDosPrefix = @"\\?\";
    const string ExtendedUncPrefix = @"\\?\UNC\";
    const string DeviceNamespacePrefix = @"\\.\";
    const string UncPrefix = @"\\";
    const string GoRegexMetacharacters = @"\.+*?()|[]{}^$";
    const int LegacyMaxPathLength = 260;
    const int InitialPathBufferLength = 1024;
    const int MaxProcessImageBufferLength = 32768;

    const FILE_SHARE_MODE FileShareAll =
        FILE_SHARE_MODE.FILE_SHARE_READ |
        FILE_SHARE_MODE.FILE_SHARE_WRITE |
        FILE_SHARE_MODE.FILE_SHARE_DELETE;

    const GETFINALPATHNAMEBYHANDLE_FLAGS FinalDosPathFlags =
        GETFINALPATHNAMEBYHANDLE_FLAGS.FILE_NAME_NORMALIZED |
        GETFINALPATHNAMEBYHANDLE_FLAGS.VOLUME_NAME_DOS;

    /// <summary>
    /// Resolves <paramref name="path"/> to the canonical on-disk path of an existing file by following
    /// junctions and symbolic links, expanding 8.3 short names, and preserving stored file-system case.
    /// </summary>
    /// <param name="path">Candidate file path, optionally quoted or containing environment variables.</param>
    /// <returns>Canonical file path, or <c>null</c> when <paramref name="path"/> is invalid or does not exist.</returns>
    public static string? Canonicalize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"').Trim()));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        if (!File.Exists(fullPath))
        {
            return null;
        }

        try
        {
            // Open with zero desired data access (metadata only) so ACL-restricted WindowsApps
            // packages and exclusively locked files still resolve symlinks, junctions, and casing.
            using SafeFileHandle metadataHandle = PInvoke.CreateFile(
                EnsureWin32LongPathPrefix(fullPath),
                0,
                FileShareAll,
                null,
                FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES.FILE_FLAG_BACKUP_SEMANTICS,
                null);

            if (!metadataHandle.IsInvalid)
            {
                string? finalFromMetadata = FinalPathOf(metadataHandle);
                if (finalFromMetadata is not null)
                {
                    return finalFromMetadata;
                }
            }
            else
            {
                using SafeFileHandle fileHandle = File.OpenHandle(
                    fullPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                string? finalPath = FinalPathOf(fileHandle);
                if (finalPath is not null)
                {
                    return finalPath;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Log($"Could not open {fullPath} to resolve its final path ({exception.GetType().Name}); using its long form", isRun: IsLogEnabled);
        }

        return LongFormOf(fullPath) ?? fullPath;
    }

    /// <summary>
    /// Returns every path spelling a process can report for <paramref name="canonicalPath"/>: the
    /// canonical path itself plus its 8.3 short-name spelling when distinct.
    /// </summary>
    /// <param name="canonicalPath">Canonical file path.</param>
    /// <returns>Distinct case-insensitive file path spellings.</returns>
    public static IReadOnlyList<string> SpellingsOf(string canonicalPath)
    {
        List<string> spellings = [canonicalPath];

        string? shortForm = ShortFormOf(canonicalPath);
        if (shortForm is not null && !shortForm.Equals(canonicalPath, StringComparison.OrdinalIgnoreCase))
        {
            spellings.Add(shortForm);
        }

        return spellings;
    }

    /// <summary>Determines whether <paramref name="first"/> and <paramref name="second"/> resolve to the same on-disk file.</summary>
    /// <param name="first">First candidate file path.</param>
    /// <param name="second">Second candidate file path.</param>
    /// <returns><c>true</c> when both paths canonicalize to the same path ignoring case.</returns>
    public static bool SameFile(string first, string second) =>
        string.Equals(Canonicalize(first) ?? first, Canonicalize(second) ?? second, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Resolves currently installed canonical target(s) of a stored program-list entry, covering direct
    /// files, deleted versioned folders with a sibling <c>current</c> link, and upgraded MSIX packages.
    /// </summary>
    /// <param name="path">Stored executable path from a user program list.</param>
    /// <returns>Matching installed canonical file paths, or an empty list if none exist.</returns>
    public static IReadOnlyList<string> ResolveInstalledTargets(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return [];
        }

        if (Canonicalize(path) is string directTarget)
        {
            return [directTarget];
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"').Trim()));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return [];
        }

        // Avoid walking ancestor directories on offline UNC shares, which stalls callers on SMB timeouts.
        string unprefixedPath = StripExtendedDevicePrefixUnconditionally(fullPath);
        if (unprefixedPath.StartsWith(UncPrefix, StringComparison.Ordinal) &&
            !unprefixedPath.StartsWith(DeviceNamespacePrefix, StringComparison.Ordinal))
        {
            return [];
        }

        List<string> targets = [];

        for (string? directory = Path.GetDirectoryName(fullPath);
             !string.IsNullOrEmpty(directory);
             directory = Path.GetDirectoryName(directory))
        {
            string? parent = Path.GetDirectoryName(directory);
            string segment = Path.GetFileName(directory);
            if (string.IsNullOrEmpty(parent) || string.IsNullOrEmpty(segment))
            {
                continue;
            }

            string relativeTail = Path.GetRelativePath(directory, fullPath);

            // 1. Deleted versioned package directory whose sibling 'current' link points to the new version.
            if (!segment.Equals(CurrentFolderName, StringComparison.OrdinalIgnoreCase))
            {
                string currentDirectory = Path.Combine(parent, CurrentFolderName);
                try
                {
                    if (Directory.Exists(currentDirectory) &&
                        (File.GetAttributes(currentDirectory) & FileAttributes.ReparsePoint) != 0 &&
                        Canonicalize(Path.Combine(currentDirectory, relativeTail)) is string currentTarget)
                    {
                        AddUnique(targets, currentTarget);
                    }
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    // Skip inaccessible directory junctions.
                }
            }

            // 2. Updated MSIX package under WindowsApps (<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>).
            string expandedParent = LongFormOf(parent) ?? parent;
            if (Path.GetFileName(expandedParent).Equals(WindowsAppsFolderName, StringComparison.OrdinalIgnoreCase))
            {
                Match packageMatch = MsixPackageDirectoryPattern().Match(segment);
                if (packageMatch.Success)
                {
                    string packageName = packageMatch.Groups["name"].Value;
                    string packageSuffix = packageMatch.Groups["rest"].Value;
                    try
                    {
                        if (Directory.Exists(expandedParent))
                        {
                            foreach (string sibling in Directory.EnumerateDirectories(expandedParent, $"{packageName}_*_{packageSuffix}"))
                            {
                                string siblingName = Path.GetFileName(sibling);
                                Match siblingMatch = MsixPackageDirectoryPattern().Match(siblingName);
                                if (!siblingMatch.Success ||
                                    !siblingMatch.Groups["name"].Value.Equals(packageName, StringComparison.OrdinalIgnoreCase) ||
                                    !siblingMatch.Groups["rest"].Value.Equals(packageSuffix, StringComparison.OrdinalIgnoreCase))
                                {
                                    continue;
                                }

                                if (Canonicalize(Path.Combine(sibling, relativeTail)) is string msixTarget)
                                {
                                    AddUnique(targets, msixTarget);
                                }
                            }
                        }
                    }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                    {
                        // Skip restricted WindowsApps folders.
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

    /// <summary>
    /// Normalizes a user-selected or running-process executable path for program-list persistence while
    /// preserving directory junctions and promoting versioned folders to a sibling <c>current</c> link.
    /// </summary>
    /// <param name="path">Raw executable path.</param>
    /// <returns>Normalized stored path, or <c>null</c> when the target executable does not exist.</returns>
    public static string? NormalizeForList(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"').Trim()));
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        if (Canonicalize(fullPath) is not string canonicalPath)
        {
            return null;
        }

        string storedPath = LongFormOf(fullPath) ?? fullPath;
        return PreferCurrentLink(storedPath, canonicalPath);
    }

    /// <summary>
    /// Queries the full Win32 image path of a running process using <c>PROCESS_QUERY_LIMITED_INFORMATION</c>
    /// and canonicalizes the result when the underlying executable is accessible.
    /// </summary>
    /// <param name="processId">OS process identifier.</param>
    /// <returns>Canonical or reported Win32 image path, or <c>null</c> when inaccessible or exited.</returns>
    public static string? ImagePathOfProcess(int processId)
    {
        using SafeFileHandle processHandle = PInvoke.OpenProcess_SafeHandle(
            PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            return null;
        }

        int capacity = InitialPathBufferLength;
        while (capacity <= MaxProcessImageBufferLength)
        {
            char[] buffer = new char[capacity];
            uint size = (uint)buffer.Length;

            if (PInvoke.QueryFullProcessImageName(
                processHandle,
                PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32,
                buffer,
                ref size))
            {
                string reportedPath = new(buffer, 0, (int)size);
                return Canonicalize(reportedPath) ?? reportedPath;
            }

            if ((uint)Marshal.GetLastWin32Error() != (uint)WIN32_ERROR.ERROR_INSUFFICIENT_BUFFER)
            {
                return null;
            }

            capacity *= 2;
        }

        return null;
    }

    /// <summary>
    /// Builds a case-insensitive whole-string Go regular expression matching <paramref name="path"/>
    /// without escaping characters Go's RE2 engine rejects (such as spaces).
    /// </summary>
    /// <param name="path">Literal executable path to match.</param>
    /// <returns>Anchored Go regular expression.</returns>
    public static string ToGoRegex(string path)
    {
        var builder = new StringBuilder("(?i)^", path.Length + 16);

        foreach (char character in path)
        {
            if (GoRegexMetacharacters.Contains(character))
            {
                builder.Append('\\');
            }

            builder.Append(character);
        }

        builder.Append('$');
        return builder.ToString();
    }

    /// <summary>
    /// Queries the Windows 8.3 short-path form of <paramref name="path"/> when short names are enabled on the volume.
    /// </summary>
    /// <param name="path">Existing file or directory path.</param>
    /// <returns>8.3 short path without a redundant device prefix, or <c>null</c> when unavailable.</returns>
    public static string? ShortFormOf(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        string targetPath = EnsureWin32LongPathPrefix(path);
        char[] buffer = new char[InitialPathBufferLength];
        uint length = PInvoke.GetShortPathName(targetPath, buffer);

        if (length >= buffer.Length)
        {
            buffer = new char[length + 1];
            length = PInvoke.GetShortPathName(targetPath, buffer);
        }

        return length == 0 || length >= buffer.Length
            ? null
            : StripDevicePrefix(new string(buffer, 0, (int)length));
    }

    /// <summary>
    /// Unconditionally removes Win32 extended-length prefixes (<c>\\?\UNC\</c> and <c>\\?\</c>) regardless
    /// of path length so <c>sing-box</c> <c>process_path_regex</c> rules match long executable paths.
    /// </summary>
    /// <param name="path">Path that may begin with an extended Win32 device prefix.</param>
    /// <returns>Unprefixed DOS or UNC path.</returns>
    public static string StripExtendedDevicePrefixUnconditionally(string path)
    {
        if (path.StartsWith(ExtendedUncPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return UncPrefix + path[ExtendedUncPrefix.Length..];
        }

        if (path.StartsWith(ExtendedDosPrefix, StringComparison.Ordinal))
        {
            return path[ExtendedDosPrefix.Length..];
        }

        return path;
    }

    /// <summary>Appends <paramref name="item"/> to <paramref name="list"/> when not already present ignoring case.</summary>
    /// <param name="list">Target list of unique file paths.</param>
    /// <param name="item">Path candidate to append.</param>
    static void AddUnique(List<string> list, string item)
    {
        if (!list.Contains(item, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(item);
        }
    }

    /// <summary>Replaces a versioned package directory segment with a sibling <c>current</c> reparse link when both resolve to <paramref name="canonicalPath"/>.</summary>
    /// <param name="path">Expanded user-selected executable path.</param>
    /// <param name="canonicalPath">Resolved canonical target file path.</param>
    /// <returns>Sibling <c>current</c>-based path when equivalent; otherwise <paramref name="path"/>.</returns>
    static string PreferCurrentLink(string path, string canonicalPath)
    {
        for (string? directory = Path.GetDirectoryName(path);
             !string.IsNullOrEmpty(directory);
             directory = Path.GetDirectoryName(directory))
        {
            string? parent = Path.GetDirectoryName(directory);
            string segment = Path.GetFileName(directory);
            if (string.IsNullOrEmpty(parent) ||
                string.IsNullOrEmpty(segment) ||
                segment.Equals(CurrentFolderName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string currentDirectory = Path.Combine(parent, CurrentFolderName);
            try
            {
                if (!Directory.Exists(currentDirectory) ||
                    (File.GetAttributes(currentDirectory) & FileAttributes.ReparsePoint) == 0)
                {
                    continue;
                }

                string relativeTail = Path.GetRelativePath(directory, path);
                string candidatePath = Path.Combine(currentDirectory, relativeTail);
                if (File.Exists(candidatePath) &&
                    string.Equals(Canonicalize(candidatePath), canonicalPath, StringComparison.OrdinalIgnoreCase))
                {
                    return LongFormOf(candidatePath) ?? candidatePath;
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // Keep inspecting outer segments or fall back to the existing path.
            }
        }

        return path;
    }

    /// <summary>Queries the normalized DOS volume path for an open <paramref name="handle"/> via <c>GetFinalPathNameByHandle</c>.</summary>
    /// <param name="handle">Open file or metadata handle.</param>
    /// <returns>Normalized final file path without redundant device prefix, or <c>null</c> on Win32 failure.</returns>
    static string? FinalPathOf(SafeFileHandle handle)
    {
        char[] buffer = new char[InitialPathBufferLength];
        uint length = PInvoke.GetFinalPathNameByHandle(handle, buffer, FinalDosPathFlags);

        if (length >= buffer.Length)
        {
            buffer = new char[length + 1];
            length = PInvoke.GetFinalPathNameByHandle(handle, buffer, FinalDosPathFlags);
        }

        return length == 0 || length >= buffer.Length
            ? null
            : StripDevicePrefix(new string(buffer, 0, (int)length));
    }

    /// <summary>Strips extended Win32 prefixes only when the resulting path fits within legacy <c>MAX_PATH</c>.</summary>
    /// <param name="path">Win32 path returned by native path APIs.</param>
    /// <returns>Standard path when shorter than 260 characters; otherwise the extended path.</returns>
    static string StripDevicePrefix(string path)
    {
        string stripped = StripExtendedDevicePrefixUnconditionally(path);
        return stripped.Length >= LegacyMaxPathLength ? path : stripped;
    }

    /// <summary>Adds the <c>\\?\</c> or <c>\\?\UNC\</c> prefix to paths reaching 260 characters unless already in Win32 device form.</summary>
    /// <param name="path">Full DOS, UNC, or device path.</param>
    /// <returns>Long-path-safe Win32 path string.</returns>
    static string EnsureWin32LongPathPrefix(string path)
    {
        if (path.Length < LegacyMaxPathLength ||
            path.StartsWith(ExtendedDosPrefix, StringComparison.Ordinal) ||
            path.StartsWith(DeviceNamespacePrefix, StringComparison.Ordinal))
        {
            return path;
        }

        return path.StartsWith(UncPrefix, StringComparison.Ordinal)
            ? ExtendedUncPrefix + path[UncPrefix.Length..]
            : ExtendedDosPrefix + path;
    }

    /// <summary>Expands any 8.3 short path segments in <paramref name="path"/> via <c>GetLongPathName</c>.</summary>
    /// <param name="path">Existing file or directory path.</param>
    /// <returns>Long-name path string, or <c>null</c> when the Win32 query fails.</returns>
    static string? LongFormOf(string path)
    {
        string targetPath = EnsureWin32LongPathPrefix(path);
        char[] buffer = new char[InitialPathBufferLength];
        uint length = PInvoke.GetLongPathName(targetPath, buffer);

        if (length >= buffer.Length)
        {
            buffer = new char[length + 1];
            length = PInvoke.GetLongPathName(targetPath, buffer);
        }

        return length == 0 || length >= buffer.Length
            ? null
            : StripDevicePrefix(new string(buffer, 0, (int)length));
    }

    /// <summary>Compiled pattern matching <c>WindowsApps</c> MSIX folder names (<c>&lt;Name&gt;_&lt;Version&gt;_&lt;Arch&gt;_&lt;ResourceId&gt;_&lt;PublisherId&gt;</c>).</summary>
    /// <returns>Culture-invariant regular expression.</returns>
    [GeneratedRegex(@"^(?<name>[^_]+)_(?<ver>\d+(?:\.\d+){1,3})_(?<rest>[^_]+_[^_]*_[A-Za-z0-9]+)$", RegexOptions.CultureInvariant)]
    private static partial Regex MsixPackageDirectoryPattern();
}
