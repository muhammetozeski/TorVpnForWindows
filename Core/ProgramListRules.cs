using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Turns the entries of a program list into what the enforcing parts need: every spelling of each
/// executable, with Tor's own processes and this application taken out, because those are always
/// allowed whatever a list says.
/// </summary>
public static class ProgramListRules
{
    const bool IsLogEnabled = true;
    /// <summary>
    /// Every spelling of the entries: each as stored, as the file system resolves it now, and the
    /// short form of that. The stored path is kept even when the file is gone, so a program that is
    /// reinstalled to the same place is covered again without touching the list.
    /// </summary>
    public static IReadOnlyList<string> SpellingsOf(IEnumerable<string> entries)
    {
        var spellings = new List<string>();

        foreach (var rawEntry in entries)
        {
            if (string.IsNullOrWhiteSpace(rawEntry))
            {
                continue;
            }

            var cleaned = Environment.ExpandEnvironmentVariables(rawEntry.Trim().Trim('"').Trim());
            string normalizedEntry;
            try
            {
                normalizedEntry = Path.GetFullPath(cleaned);
            }
            catch
            {
                normalizedEntry = cleaned;
            }

            Add(spellings, normalizedEntry);
            foreach (var entrySpelling in ExecutablePaths.SpellingsOf(normalizedEntry))
            {
                Add(spellings, entrySpelling);
            }

            foreach (var canonical in ExecutablePaths.ResolveInstalledTargets(normalizedEntry))
            {
                foreach (var spelling in ExecutablePaths.SpellingsOf(canonical))
                {
                    Add(spellings, spelling);
                }
            }
        }

        return spellings;
    }

    /// <summary>
    /// The spellings with Tor, its transports, sing-box and this application removed. Blocking any of
    /// them, or sending them into the tunnel they provide, would take the whole connection down.
    /// </summary>
    public static IReadOnlyList<string> WithoutInfrastructure(IReadOnlyList<string> spellings, Binaries binaries)
    {
        var infrastructure = binaries.InfrastructurePaths
            .Concat([
                binaries.Tor.Path,
                binaries.Lyrebird.Path,
                binaries.SingBox.Path,
                AppPaths.BundledTorExe,
                AppPaths.BundledLyrebirdExe,
                AppPaths.BundledSingBoxExe,
                Environment.ProcessPath
            ])
            .Where(static path => !string.IsNullOrEmpty(path))
            .SelectMany(static path => SpellingsOf([path!]))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var kept = new List<string>();

        foreach (var spelling in spellings)
        {
            if (infrastructure.Contains(spelling))
            {
                Log($"{spelling} is part of the tunnel itself and is always allowed; its list entry is ignored", isRun: IsLogEnabled);
                continue;
            }

            kept.Add(spelling);
        }

        return kept;
    }

    /// <summary>A short description of a list for the log.</summary>
    public static string Describe(string name, ProgramLists lists) => lists.Mode switch
    {
        ProgramListMode.Whitelist => $"{name}: white list, {lists.Whitelist.Length} program(s)",
        ProgramListMode.Blacklist => $"{name}: black list, {lists.Blacklist.Length} program(s)",
        _ => $"{name}: off"
    };

    private static void Add(List<string> spellings, string spelling)
    {
        AddExact(spellings, spelling);

        // Long paths (>= MAX_PATH) may retain the Win32 extended device prefix (\\?\) from canonicalization,
        // whereas QueryFullProcessImageNameW (used by sing-box process_path_regex) emits unprefixed Win32 paths.
        if (spelling.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            AddExact(spellings, @"\\" + spelling[8..]);
        }
        else if (spelling.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase) &&
                 spelling.Length > 6 &&
                 char.IsAsciiLetter(spelling[4]) &&
                 spelling[5] == ':')
        {
            AddExact(spellings, spelling[4..]);
        }
    }

    private static void AddExact(List<string> spellings, string spelling)
    {
        if (!string.IsNullOrWhiteSpace(spelling) &&
            !spellings.Contains(spelling, StringComparer.OrdinalIgnoreCase))
        {
            spellings.Add(spelling);
        }
    }
}
