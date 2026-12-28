using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Resolves executable identity and program-list precedence once for WFP filters and <c>sing-box</c>
/// routing rules. Consumers receive canonical exact paths rather than spoofable process names.
/// </summary>
public sealed class NetworkPolicy
{
    const bool IsLogEnabled = true;

    /// <summary>Active mode of the system-wide internet firewall list.</summary>
    public readonly ProgramListMode InternetMode;

    /// <summary>Active mode of the Tor tunnel split-routing list.</summary>
    public readonly ProgramListMode TunnelMode;

    /// <summary>All resolved helper binary spellings belonging to Tor, pluggable transports, and <c>sing-box</c>.</summary>
    public readonly IReadOnlyList<string> InfrastructurePaths;

    /// <summary>Exact executable spellings of <c>sing-box.exe</c>.</summary>
    public readonly IReadOnlyList<string> SingBoxPaths;

    /// <summary>Infrastructure binary spellings excluding <c>sing-box.exe</c> (Tor and pluggable transports).</summary>
    public readonly IReadOnlyList<string> TunnelInfrastructurePaths;

    /// <summary>Sanitized whitelisted executable spellings enforced by <see cref="InternetFirewall"/> when program whitelist is active.</summary>
    public readonly IReadOnlyList<string> InternetWhitelistPaths;

    /// <summary>Sanitized blacklisted executable spellings enforced by <see cref="InternetFirewall"/> when program blacklist is active.</summary>
    public readonly IReadOnlyList<string> InternetBlacklistPaths;

    /// <summary>Primary executable spellings enforced by <see cref="InternetFirewall"/> (retained for single-mode callers).</summary>
    public readonly IReadOnlyList<string> InternetPaths;

    /// <summary>Primary executable spellings enforced by tunnel routing rules.</summary>
    public readonly IReadOnlyList<string> TunnelPaths;

    /// <summary>Executable spellings allowed to bypass Tor by default (populated when tunnel blacklist is active without program whitelist).</summary>
    public readonly IReadOnlyList<string> DirectPaths;

    /// <summary>Executable spellings pinned to Tor by default (populated whenever tunnel whitelist is active; empty when only websites are whitelisted).</summary>
    public readonly IReadOnlyList<string>? TunnelOnlyPaths;

    /// <summary>Whether non-listed applications route through Tor by default when no website rule matches.</summary>
    public readonly bool DefaultUsesTor;

    /// <summary>Exact executable paths permitted by <see cref="KillSwitchGuard"/> outside the TUN adapter.</summary>
    public readonly IReadOnlyList<string> PermittedPaths;

    /// <summary>Captures the active program-list policy against the session's verified helper executables.</summary>
    /// <param name="settings">Effective profile network preferences.</param>
    /// <param name="binaries">Resolved helper binaries and discovered descendant images.</param>
    public NetworkPolicy(SettingsValues settings, Binaries binaries)
    {
        InfrastructurePaths = binaries.InfrastructurePaths;
        SingBoxPaths = ProgramListRules.SpellingsOf([binaries.SingBox.Path, AppPaths.BundledSingBoxExe]);
        HashSet<string> singBoxSet = SingBoxPaths.ToHashSet(StringComparer.OrdinalIgnoreCase);
        TunnelInfrastructurePaths = InfrastructurePaths.Where(path => !singBoxSet.Contains(path)).ToArray();

        ProgramLists internet = settings.InternetLists;
        ProgramLists tunnel = settings.TunnelLists;
        InternetMode = internet.Mode;
        TunnelMode = tunnel.Mode;

        InternetBlacklistPaths = internet.BlacklistEnabled
            ? ProgramListRules.WithoutInfrastructure(ProgramListRules.SpellingsOf(internet.Blacklist), binaries).ToArray()
            : [];
        HashSet<string> internetBlackSet = InternetBlacklistPaths.ToHashSet(StringComparer.OrdinalIgnoreCase);
        InternetWhitelistPaths = internet.WhitelistEnabled
            ? ProgramListRules.WithoutInfrastructure(ProgramListRules.SpellingsOf(internet.Whitelist), binaries)
                .Where(path => !internetBlackSet.Contains(path))
                .ToArray()
            : [];
        InternetPaths = internet.WhitelistEnabled ? InternetWhitelistPaths : InternetBlacklistPaths;

        IReadOnlyList<string> tunnelBlackPaths = tunnel.BlacklistEnabled
            ? ProgramListRules.WithoutInfrastructure(ProgramListRules.SpellingsOf(tunnel.Blacklist), binaries).ToArray()
            : [];
        HashSet<string> tunnelBlackSet = tunnelBlackPaths.ToHashSet(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<string> tunnelWhitePaths = tunnel.WhitelistEnabled
            ? ProgramListRules.WithoutInfrastructure(ProgramListRules.SpellingsOf(tunnel.Whitelist), binaries)
                .Where(path => !tunnelBlackSet.Contains(path))
                .ToArray()
            : [];

        TunnelPaths = tunnel.WhitelistEnabled ? tunnelWhitePaths : tunnelBlackPaths;
        DirectPaths = !tunnel.WhitelistEnabled && tunnel.BlacklistEnabled ? tunnelBlackPaths : [];
        TunnelOnlyPaths = tunnel.WhitelistEnabled ? tunnelWhitePaths : null;
        DefaultUsesTor = !tunnel.WhitelistEnabled;
        PermittedPaths = InfrastructurePaths.Concat(DirectPaths).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

        Log(
            $"NetworkPolicy built; internetMode={InternetMode}; tunnelMode={TunnelMode}; " +
            $"infrastructure={InfrastructurePaths.Count}; direct={DirectPaths.Count}; tunnelOnly={TunnelOnlyPaths?.Count ?? 0}",
            isRun: IsLogEnabled);
    }

    /// <summary>Converts exact executable paths into anchored case-insensitive Go regexes accepted by <c>sing-box</c>.</summary>
    /// <param name="paths">Selected executable paths.</param>
    /// <returns>Anchored Go regular expressions matching only those exact paths.</returns>
    public static string[] PathPatterns(IEnumerable<string> paths) =>
        paths.Select(ExecutablePaths.ToGoRegex).ToArray();
}
