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

    /// <summary>Sanitized executable spellings enforced by <see cref="InternetFirewall"/>.</summary>
    public readonly IReadOnlyList<string> InternetPaths;

    /// <summary>Sanitized executable spellings enforced by tunnel routing rules.</summary>
    public readonly IReadOnlyList<string> TunnelPaths;

    /// <summary>Executable spellings allowed to bypass Tor directly (populated in tunnel blacklist mode).</summary>
    public readonly IReadOnlyList<string> DirectPaths;

    /// <summary>Executable spellings pinned exclusively to Tor (populated in tunnel whitelist mode, otherwise <c>null</c>).</summary>
    public readonly IReadOnlyList<string>? TunnelOnlyPaths;

    /// <summary>Whether non-listed applications route through Tor by default.</summary>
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

        InternetMode = settings.InternetLists.Mode;
        TunnelMode = settings.TunnelLists.Mode;
        InternetPaths = ProgramListRules.WithoutInfrastructure(
            ProgramListRules.SpellingsOf(settings.InternetLists.ActiveEntries), binaries).ToArray();
        TunnelPaths = ProgramListRules.WithoutInfrastructure(
            ProgramListRules.SpellingsOf(settings.TunnelLists.ActiveEntries), binaries).ToArray();
        DirectPaths = TunnelMode == ProgramListMode.Blacklist ? TunnelPaths : [];
        TunnelOnlyPaths = TunnelMode == ProgramListMode.Whitelist ? TunnelPaths : null;
        DefaultUsesTor = TunnelMode != ProgramListMode.Whitelist;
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
