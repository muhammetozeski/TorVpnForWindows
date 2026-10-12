namespace TorVpnForWindows.Core;

/// <summary>
/// The executables the session actually runs. Resolved once per connect so that a tool the machine
/// keeps updated is preferred over the copy shipped inside this application, and a change to PATH
/// is picked up without restarting.
/// </summary>
public sealed record Binaries(ResolvedBinary Tor, ResolvedBinary Lyrebird, ResolvedBinary SingBox)
{
    readonly Lock RuntimeGate = new();
    readonly HashSet<string> RuntimePaths = new(StringComparer.OrdinalIgnoreCase);
    public static Binaries Resolve()
    {
        var tor = BinaryResolver.Resolve(
            "tor.exe",
            AppPaths.BundledTorExe,
            path => BinaryResolver.ProbeVersion(path, "--version", "Tor version"));

        // lyrebird is only started by Tor when bridges are in use. It has no version flag that
        // prints a recognisable banner, so the name match on PATH is all there is to go on.
        var lyrebird = BinaryResolver.Resolve("lyrebird.exe", AppPaths.BundledLyrebirdExe);

        var singBox = BinaryResolver.Resolve(
            "sing-box.exe",
            AppPaths.BundledSingBoxExe,
            path => BinaryResolver.ProbeVersion(path, "version", "sing-box"));

        return new Binaries(tor, lyrebird, singBox);
    }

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
    public IReadOnlyList<string> DiscoverProcessImages(int rootProcessId)
    {
        var added = new List<string>();
        foreach (var reported in ProcessTree.GetImagePaths(rootProcessId))
        {
            var path = ExecutablePaths.Canonicalize(reported);
            if (path is null) continue;
            lock (RuntimeGate)
                if (RuntimePaths.Add(path)) added.Add(path);
        }
        return added;
    }
}
