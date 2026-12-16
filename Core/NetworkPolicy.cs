using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Resolves executable identity and program-list precedence once for the Windows filters and the
/// DNS/traffic configuration. Consumers receive exact paths, never permission-bearing process names.
/// </summary>
public sealed class NetworkPolicy
{
    public ProgramListMode InternetMode { get; }
    public ProgramListMode TunnelMode { get; }
    public IReadOnlyList<string> InfrastructurePaths { get; }
    public IReadOnlyList<string> SingBoxPaths { get; }
    public IReadOnlyList<string> TunnelInfrastructurePaths { get; }
    public IReadOnlyList<string> InternetPaths { get; }
    public IReadOnlyList<string> TunnelPaths { get; }
    public IReadOnlyList<string> DirectPaths { get; }
    public IReadOnlyList<string>? TunnelOnlyPaths { get; }
    public bool DefaultUsesTor => TunnelMode != ProgramListMode.Whitelist;

    /// <summary>Captures the current lists against the verified executables used by this session.</summary>
    /// <param name="settings">The requested network preferences.</param>
    /// <param name="binaries">The resolved tools and actual images discovered behind their launchers.</param>
    public NetworkPolicy(SettingsValues settings, Binaries binaries)
    {
        InfrastructurePaths = binaries.InfrastructurePaths;
        SingBoxPaths = ProgramListRules.SpellingsOf([binaries.SingBox.Path, AppPaths.BundledSingBoxExe]);
        var singBoxSet = SingBoxPaths.ToHashSet(StringComparer.OrdinalIgnoreCase);
        TunnelInfrastructurePaths = InfrastructurePaths.Where(path => !singBoxSet.Contains(path)).ToArray();

        InternetMode = settings.InternetLists.Mode;
        TunnelMode = settings.TunnelLists.Mode;
        InternetPaths = ProgramListRules.WithoutInfrastructure(
            ProgramListRules.SpellingsOf(settings.InternetLists.ActiveEntries), binaries).ToArray();
        TunnelPaths = ProgramListRules.WithoutInfrastructure(
            ProgramListRules.SpellingsOf(settings.TunnelLists.ActiveEntries), binaries).ToArray();
        DirectPaths = TunnelMode == ProgramListMode.Blacklist ? TunnelPaths : [];
        TunnelOnlyPaths = TunnelMode == ProgramListMode.Whitelist ? TunnelPaths : null;
    }

    /// <summary>Exact executables that the kill switch permits outside the tunnel.</summary>
    public IReadOnlyList<string> PermittedPaths => InfrastructurePaths.Concat(DirectPaths)
        .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    /// <summary>Whole-path expressions for a wire configuration; matching cannot borrow a file name.</summary>
    /// <param name="paths">Paths already selected by this policy.</param>
    /// <returns>Culture-independent, anchored expressions accepted by sing-box.</returns>
    public static string[] PathPatterns(IEnumerable<string> paths) => paths.Select(ExecutablePaths.ToGoRegex).ToArray();
}
