namespace TorVpnForWindows.Core;

/// <summary>
/// Enforces the fail-closed WFP kill switch so outbound traffic cannot bypass Tor by binding a
/// physical interface or installing a more specific route. Runs inside a dynamic
/// <see cref="WfpSession"/> so unexpected process termination immediately restores networking.
/// </summary>
public sealed class KillSwitchGuard : IDisposable
{
    const bool IsLogEnabled = true;
    const byte WeightBlock = 1;
    const byte WeightPermitDirectWhenConnected = 2;
    const byte WeightBlockWhitelist = 3;
    const byte WeightBlockPlaintextNameLeaks = 4;
    const byte WeightPermitDhcp = 6;
    const byte WeightPermitEncryptedDns = 7;
    const byte WeightPermitLoopback = 8;
    const byte WeightPermitTunnel = 9;
    const byte WeightPermitApp = 12;

    readonly List<ulong> TunnelFilterIds = [];
    readonly HashSet<string> PermittedInSession = new(StringComparer.OrdinalIgnoreCase);
    readonly Lock Gate = new();

    WfpSession? Session;
    string? ArmedConfiguration;
    bool AllowDirectWithTunnel;
    bool Disposed;

    /// <summary>Whether the kill switch WFP session is currently blocking non-permitted outbound traffic.</summary>
    public bool IsArmed
    {
        get
        {
            lock (Gate)
            {
                return Session is not null;
            }
        }
    }

    /// <summary>
    /// Builds the initial kill-switch permit list combining infrastructure binaries and tunnel-bypass
    /// executable spellings, deliberately excluding this host executable to prevent direct leaks.
    /// </summary>
    /// <param name="binaries">Resolved helper binaries for the active session.</param>
    /// <param name="tunnelBypassPaths">Executable spellings allowed to bypass the tunnel directly.</param>
    /// <returns>Existing, deduplicated executable paths permitted outside the tunnel.</returns>
    public static List<string> BuildPermitList(Binaries binaries, IReadOnlyList<string> tunnelBypassPaths)
    {
        HashSet<string> selfSpellings = Environment.ProcessPath is { Length: > 0 } currentProcessPath
            ? ProgramListRules.SpellingsOf([currentProcessPath]).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        List<string> permittedPaths = [.. binaries.InfrastructurePaths, .. tunnelBypassPaths];
        return permittedPaths
            .Where(path => !selfSpellings.Contains(path) && File.Exists(path))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Arms or atomically rebuilds the WFP kill switch, permitting only <paramref name="permittedExecutables"/>,
    /// loopback, DHCP lease renewal, and encrypted DoH lookups until <see cref="OpenTunnel"/> opens the TUN interface.
    /// </summary>
    /// <param name="permittedExecutables">Executable paths permitted to reach the network outside the tunnel.</param>
    /// <param name="blockOnly">
    /// <c>null</c> to force all non-exempt traffic through the tunnel; otherwise the tunnel-whitelist
    /// executables that remain pinned to the tunnel even after non-listed apps gain direct access.
    /// </param>
    /// <returns><c>true</c> when the kill switch is armed; otherwise <c>false</c>.</returns>
    public bool Arm(IReadOnlyList<string> permittedExecutables, IReadOnlyList<string>? blockOnly = null)
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return false;
            }

            string configuration = DescribeConfiguration(permittedExecutables, blockOnly);
            bool wasArmed = Session is not null;
            if (wasArmed && configuration == ArmedConfiguration)
            {
                return true;
            }

            WfpSession? nextSession = null;
            try
            {
                nextSession = WfpSession.Open(
                    AppConstants.DisplayName,
                    "Kill switch filters, removed when the process exits.",
                    "Kill switch");

                nextSession.BlockAllOutbound(WeightBlock);

                bool allWhitelistBlocksInstalled = true;
                if (blockOnly is not null)
                {
                    foreach (string executablePath in blockOnly)
                    {
                        if (!nextSession.TryBlockExecutable(
                            executablePath,
                            WeightBlockWhitelist,
                            "keep to tunnel",
                            missingFileReturnsTrue: true))
                        {
                            Log($"Kill switch: WFP could not build an AppId for '{executablePath}'; keeping direct non-tunnel bypass disabled so it cannot leak", isRun: IsLogEnabled);
                            allWhitelistBlocksInstalled = false;
                        }
                    }
                }

                nextSession.PermitLoopback(WeightPermitLoopback);
                nextSession.PermitAddressLease(WeightPermitDhcp);

                string? hostExecutable = Environment.ProcessPath;
                if (!string.IsNullOrEmpty(hostExecutable))
                {
                    nextSession.PermitEncryptedDnsResolvers(
                        hostExecutable,
                        EncryptedDns.ResolverAddresses,
                        WeightPermitEncryptedDns);
                }

                var attemptedPermits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var newlyPermitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string executablePath in permittedExecutables)
                {
                    if (attemptedPermits.Add(executablePath) &&
                        nextSession.TryPermitExecutable(executablePath, WeightPermitApp, "kill switch", logMissingFile: true))
                    {
                        newlyPermitted.Add(executablePath);
                    }
                }

                WfpSession? previousSession = Session;
                Session = nextSession;
                nextSession = null;
                previousSession?.Dispose();

                TunnelFilterIds.Clear();
                PermittedInSession.Clear();
                foreach (string permittedPath in newlyPermitted)
                {
                    PermittedInSession.Add(permittedPath);
                }

                // Fail-closed: if any whitelist target failed AppId creation, keep direct non-tunnel bypass disabled.
                AllowDirectWithTunnel = blockOnly is not null && allWhitelistBlocksInstalled;
                ArmedConfiguration = allWhitelistBlocksInstalled ? configuration : null;

                Log(blockOnly is null
                    ? $"Kill switch {(wasArmed ? "rebuilt" : "armed")}; {permittedExecutables.Count} executable(s) permitted"
                    : $"Kill switch {(wasArmed ? "rebuilt" : "armed")} for the tunnel white list; " +
                      $"all normal traffic blocked until the tunnel opens, {blockOnly.Count} executable(s) kept to the tunnel",
                    isRun: IsLogEnabled);

                return true;
            }
            catch (Exception exception)
            {
                Log("Arming the kill switch failed", exception, isRun: IsLogEnabled);
                return false;
            }
            finally
            {
                nextSession?.Dispose();
            }
        }
    }

    /// <summary>
    /// Permits traffic on the active Wintun interface and, in tunnel-whitelist mode, enables direct
    /// non-tunnel access for non-listed programs while blocking plaintext name-resolution leaks.
    /// </summary>
    /// <param name="interfaceIndex">Windows interface index of the active TUN adapter.</param>
    /// <returns><c>true</c> when tunnel permits were installed; otherwise <c>false</c>.</returns>
    public bool OpenTunnel(int interfaceIndex)
    {
        lock (Gate)
        {
            if (Disposed || Session is null)
            {
                return false;
            }

            try
            {
                CloseTunnelCore();

                TunnelFilterIds.Add(Session.AddFilter(
                    WfpSession.LayerAleAuthConnectV4,
                    WfpSession.ActionPermit,
                    WeightPermitTunnel,
                    "permit IPv4 on the tunnel",
                    WfpSession.InterfaceIndex(interfaceIndex)));
                TunnelFilterIds.Add(Session.AddFilter(
                    WfpSession.LayerAleAuthConnectV6,
                    WfpSession.ActionPermit,
                    WeightPermitTunnel,
                    "permit IPv6 on the tunnel",
                    WfpSession.InterfaceIndex(interfaceIndex)));

                if (AllowDirectWithTunnel)
                {
                    Session.BlockPlaintextNameLeaks(WeightBlockPlaintextNameLeaks, TunnelFilterIds);

                    // Insert direct permits at indices 0..1 so CloseTunnel revokes direct access before tunnel permits.
                    TunnelFilterIds.Insert(0, Session.AddFilter(
                        WfpSession.LayerAleAuthConnectV4,
                        WfpSession.ActionPermit,
                        WeightPermitDirectWhenConnected,
                        "permit other IPv4 applications while Tor is connected"));
                    TunnelFilterIds.Insert(1, Session.AddFilter(
                        WfpSession.LayerAleAuthConnectV6,
                        WfpSession.ActionPermit,
                        WeightPermitDirectWhenConnected,
                        "permit other IPv6 applications while Tor is connected"));
                }

                Log($"Kill switch: traffic allowed on interface {interfaceIndex}", isRun: IsLogEnabled);
                return true;
            }
            catch (Exception exception)
            {
                Log("Permitting the tunnel adapter failed", exception, isRun: IsLogEnabled);
                try
                {
                    CloseTunnelCore();
                }
                catch (Exception cleanupException)
                {
                    Log("Removing partially installed tunnel permits failed", cleanupException, isRun: IsLogEnabled);
                }

                return false;
            }
        }
    }

    /// <summary>Adds live WFP permits for a runtime-discovered helper executable and its file-system spellings.</summary>
    /// <param name="executablePath">Discovered executable path to permit.</param>
    public void PermitProgram(string executablePath)
    {
        lock (Gate)
        {
            if (Disposed || Session is null || string.IsNullOrWhiteSpace(executablePath))
            {
                return;
            }

            foreach (string spelling in ProgramListRules.SpellingsOf([executablePath]))
            {
                if (!File.Exists(spelling) || !PermittedInSession.Add(spelling))
                {
                    continue;
                }

                try
                {
                    if (Session.TryPermitExecutable(spelling, WeightPermitApp, "kill switch"))
                    {
                        Log($"Kill switch: also permitting {spelling}", isRun: IsLogEnabled);
                    }
                    else
                    {
                        PermittedInSession.Remove(spelling);
                    }
                }
                catch (Exception exception)
                {
                    PermittedInSession.Remove(spelling);
                    Log($"Kill switch: permitting {spelling} failed", exception, isRun: IsLogEnabled);
                }
            }
        }
    }

    /// <summary>Revokes the tunnel and direct-access permits while keeping the base kill-switch block active.</summary>
    public void CloseTunnel()
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return;
            }

            try
            {
                if (CloseTunnelCore())
                {
                    Log("Kill switch: the tunnel permit was revoked, traffic is blocked again", isRun: IsLogEnabled);
                }
            }
            catch (Exception exception)
            {
                Log("Revoking the tunnel permit failed", exception, isRun: IsLogEnabled);
            }
        }
    }

    /// <summary>Closes the WFP session and restores normal unfiltered system networking.</summary>
    public void Disarm()
    {
        lock (Gate)
        {
            try
            {
                DisarmCore();
            }
            catch (Exception exception)
            {
                Log("Disarming the kill switch failed", exception, isRun: IsLogEnabled);
            }
        }
    }

    /// <summary>Disarms the kill switch and releases its WFP resources.</summary>
    public void Dispose()
    {
        lock (Gate)
        {
            if (Disposed)
            {
                return;
            }

            Disposed = true;
            try
            {
                DisarmCore();
            }
            catch (Exception exception)
            {
                Log("Disarming the kill switch failed", exception, isRun: IsLogEnabled);
            }
        }
    }

    #region Internal Helpers

    /// <summary>Builds a canonical cache key capturing permitted paths, tunnel-only paths, DoH resolvers, and host path existence.</summary>
    /// <param name="permitted">Executables permitted outside the tunnel.</param>
    /// <param name="blockOnly">Optional tunnel-whitelist executables pinned to the tunnel.</param>
    /// <returns>Order-independent configuration fingerprint string.</returns>
    static string DescribeConfiguration(IReadOnlyList<string> permitted, IReadOnlyList<string>? blockOnly) =>
        string.Join("|", permitted.Select(static path => $"{path.ToUpperInvariant()}:{File.Exists(path)}").Order(StringComparer.Ordinal)) + "#" +
        (blockOnly is null
            ? "all"
            : string.Join("|", blockOnly.Select(static path => $"{path.ToUpperInvariant()}:{File.Exists(path)}").Order(StringComparer.Ordinal))) + "#" +
        string.Join("|", EncryptedDns.ResolverAddresses.Select(static resolver => resolver.ToUpperInvariant()).Order(StringComparer.Ordinal)) + "#" +
        (Environment.ProcessPath?.ToUpperInvariant() ?? string.Empty);

    /// <summary>Deletes every active tunnel-interface and direct-when-connected filter recorded in <see cref="TunnelFilterIds"/>.</summary>
    /// <returns><c>true</c> when at least one tunnel filter was removed; otherwise <c>false</c>.</returns>
    bool CloseTunnelCore()
    {
        if (TunnelFilterIds.Count == 0 || Session is null)
        {
            return false;
        }

        List<ulong> remainingFilterIds = [];
        bool removedAny = false;
        foreach (ulong filterId in TunnelFilterIds)
        {
            if (Session.DeleteFilter(filterId))
            {
                removedAny = true;
            }
            else
            {
                remainingFilterIds.Add(filterId);
            }
        }

        TunnelFilterIds.Clear();
        TunnelFilterIds.AddRange(remainingFilterIds);
        return removedAny;
    }

    /// <summary>Clears tracked session state and disposes the active <see cref="WfpSession"/> (caller holds <see cref="Gate"/>).</summary>
    void DisarmCore()
    {
        TunnelFilterIds.Clear();
        PermittedInSession.Clear();
        ArmedConfiguration = null;
        AllowDirectWithTunnel = false;

        WfpSession? session = Session;
        Session = null;
        if (session is null)
        {
            return;
        }

        session.Dispose();
        Log("Kill switch disarmed; normal networking restored", isRun: IsLogEnabled);
    }

    #endregion
}
