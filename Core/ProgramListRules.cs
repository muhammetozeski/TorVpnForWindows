using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Expands user program-list entries into all canonical, 8.3 short-name, upgraded package, and
/// unprefixed Win32 spellings while filtering out core tunnel infrastructure binaries.
/// </summary>
public static class ProgramListRules
{
    const bool IsLogEnabled = true;

    /// <summary>
    /// Expands <paramref name="entries"/> into every equivalent file-system spelling a running process
    /// can report, retaining stored missing paths so reinstalled applications remain covered.
    /// </summary>
    /// <param name="entries">Stored executable path entries.</param>
    /// <returns>Case-insensitively deduplicated executable path spellings.</returns>
    public static IReadOnlyList<string> SpellingsOf(IEnumerable<string> entries)
    {
        List<string> spellings = [];

        foreach (string rawEntry in entries)
        {
            if (string.IsNullOrWhiteSpace(rawEntry))
            {
                continue;
            }

            string cleaned = Environment.ExpandEnvironmentVariables(rawEntry.Trim().Trim('"').Trim());
            string normalizedEntry;
            try
            {
                normalizedEntry = Path.GetFullPath(cleaned);
            }
            catch
            {
                normalizedEntry = cleaned;
            }

            AddWithUnprefixedWin32Form(spellings, normalizedEntry);
            foreach (string entrySpelling in ExecutablePaths.SpellingsOf(normalizedEntry))
            {
                AddWithUnprefixedWin32Form(spellings, entrySpelling);
            }

            foreach (string installedTarget in ExecutablePaths.ResolveInstalledTargets(normalizedEntry))
            {
                foreach (string targetSpelling in ExecutablePaths.SpellingsOf(installedTarget))
                {
                    AddWithUnprefixedWin32Form(spellings, targetSpelling);
                }
            }
        }

        return spellings;
    }

    /// <summary>
    /// Filters out Tor, its pluggable transports, <c>sing-box</c>, and this host executable from
    /// <paramref name="spellings"/> so user lists can never block or loop the tunnel's own binaries.
    /// </summary>
    /// <param name="spellings">Expanded program-list spellings.</param>
    /// <param name="binaries">Resolved helper binaries for the session.</param>
    /// <returns>Spellings with all infrastructure binaries removed.</returns>
    public static IReadOnlyList<string> WithoutInfrastructure(IReadOnlyList<string> spellings, Binaries binaries)
    {
        string?[] rawInfrastructure =
        [
            .. binaries.InfrastructurePaths,
            binaries.Tor.Path,
            binaries.Lyrebird.Path,
            binaries.SingBox.Path,
            AppPaths.BundledTorExe,
            AppPaths.BundledLyrebirdExe,
            AppPaths.BundledSingBoxExe,
            Environment.ProcessPath
        ];
        HashSet<string> infrastructure = rawInfrastructure
            .OfType<string>()
            .Where(static path => path.Length > 0)
            .SelectMany(static path => SpellingsOf([path]))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        List<string> kept = [];
        foreach (string spelling in spellings)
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

    /// <summary>Formats a concise diagnostic summary of <paramref name="lists"/> for log output.</summary>
    /// <param name="name">Logical list title (for example, <c>Internet lists</c> or <c>Tunnel lists</c>).</param>
    /// <param name="lists">Program and website list mode and entries.</param>
    /// <returns>Single-line diagnostic description.</returns>
    public static string Describe(string name, ProgramLists lists) => lists.Mode switch
    {
        ProgramListMode.Whitelist => $"{name}: white list, {lists.Whitelist.Length} program(s), {lists.WebsiteWhitelist.Length} website(s)",
        ProgramListMode.Blacklist => $"{name}: black list, {lists.Blacklist.Length} program(s), {lists.WebsiteBlacklist.Length} website(s)",
        ProgramListMode.Both => $"{name}: white+black list, white={lists.Whitelist.Length}p/{lists.WebsiteWhitelist.Length}w, black={lists.Blacklist.Length}p/{lists.WebsiteBlacklist.Length}w",
        _ => $"{name}: off"
    };

    /// <summary>Appends <paramref name="spelling"/> and its unprefixed Win32 form (when distinct) to <paramref name="spellings"/>.</summary>
    /// <param name="spellings">Accumulator receiving distinct executable path spellings.</param>
    /// <param name="spelling">Candidate path spelling to record.</param>
    static void AddWithUnprefixedWin32Form(List<string> spellings, string spelling)
    {
        AddExact(spellings, spelling);

        string unprefixed = ExecutablePaths.StripExtendedDevicePrefixUnconditionally(spelling);
        if (!string.Equals(unprefixed, spelling, StringComparison.Ordinal))
        {
            AddExact(spellings, unprefixed);
        }
    }

    /// <summary>Appends <paramref name="spelling"/> to <paramref name="spellings"/> when non-blank and not already present ignoring case.</summary>
    /// <param name="spellings">Accumulator receiving distinct executable path spellings.</param>
    /// <param name="spelling">Exact path string to append.</param>
    static void AddExact(List<string> spellings, string spelling)
    {
        if (!string.IsNullOrWhiteSpace(spelling) &&
            !spellings.Contains(spelling, StringComparer.OrdinalIgnoreCase))
        {
            spellings.Add(spelling);
        }
    }
}
