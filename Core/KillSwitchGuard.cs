using System.Net;

namespace TorVpnForWindows.Core;

/// <summary>
/// Blocks all outbound traffic at the Windows Filtering Platform, permitting only what the tunnel
/// needs, so nothing can leave the machine unless it goes through Tor.
///
/// Routing alone is not enough for a kill switch. A program that binds to a specific adapter, or
/// anything that installs a more specific route, travels around the tunnel without ever consulting
/// the default route. These filters sit at the connect layer, below routing, so that cannot happen.
///
/// The filters live in a dynamic <see cref="WfpSession"/>: if this process dies for any reason,
/// Windows removes every filter it added. A crash therefore restores the machine's networking rather
/// than leaving it cut off.
/// </summary>
public sealed class KillSwitchGuard : IDisposable
{
    const bool IsLogEnabled = true;
    private const ushort HttpsPort = EncryptedDns.DefaultHttpsPort;

    // Weights inside our own sublayer. The block sits at the bottom; every permit outranks it.
    private const byte WeightBlock = 1;
    private const byte WeightPermitDirectWhenConnected = 2;
    private const byte WeightBlockWhitelist = 3;
    private const byte WeightBlockPlaintextNameLeaks = 4;
    private const byte WeightPermitDhcp = 6;
    private const byte WeightPermitEncryptedDns = 7;
    private const byte WeightPermitLoopback = 8;
    private const byte WeightPermitTunnel = 9;
    private const byte WeightPermitApp = 12;

    private readonly List<ulong> _tunnelFilterIds = [];
    private readonly HashSet<string> _permittedInSession = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _gate = new();

    private WfpSession? _session;
    private bool _disposed;

    /// <summary>What the filters in place were built from, so a changed list rebuilds them.</summary>
    private string? _armedConfiguration;
    private bool _allowDirectWithTunnel;

    /// <summary>True while everything except the permitted traffic is blocked.</summary>
    public bool IsArmed
    {
        get
        {
            lock (_gate)
            {
                return _session is not null;
            }
        }
    }

    /// <summary>
    /// Starts blocking. Traffic from the given executables is permitted so Tor itself can reach the
    /// network and build the circuits the rest of the machine is waiting for.
    ///
    /// Arming again with a different configuration rebuilds the filters. The new set goes in before
    /// the old one comes out, so a changed list never opens a gap.
    /// </summary>
    /// <param name="blockOnly">
    /// Null keeps all non-exempt programs in the tunnel. A list keeps those executables in the
    /// tunnel while allowing other programs directly only after the tunnel has opened. All normal
    /// traffic remains blocked while connecting or recovering a lost connection.
    /// </param>
    public bool Arm(IReadOnlyList<string> permittedExecutables, IReadOnlyList<string>? blockOnly = null)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return false;
            }

            var configuration = DescribeConfiguration(permittedExecutables, blockOnly);
            var wasArmed = _session is not null;

            if (wasArmed && configuration == _armedConfiguration)
            {
                return true;
            }

            WfpSession? next = null;

            try
            {
                next = WfpSession.Open(
                    "Tor VPN for Windows",
                    "Kill switch filters, removed when the process exits.",
                    "Kill switch");

                // Order does not matter to WFP, only weight, but the block goes in first so a
                // failure part way through leaves the machine blocked rather than half open.
                next.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionBlock, WeightBlock, "block all IPv4");
                next.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionBlock, WeightBlock, "block all IPv6");
                var allWhitelistBlocksInstalled = true;
                if (blockOnly is not null)
                {
                    foreach (var executable in blockOnly)
                    {
                        if (!AddApplicationBlock(next, executable))
                        {
                            allWhitelistBlocksInstalled = false;
                        }
                    }
                }

                next.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit, WeightPermitLoopback,
                    "permit IPv4 loopback", WfpSession.Loopback());
                next.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit, WeightPermitLoopback,
                    "permit IPv6 loopback", WfpSession.Loopback());

                next.PermitAddressLease(WeightPermitDhcp);

                var self = Environment.ProcessPath;

                if (!string.IsNullOrEmpty(self))
                {
                    foreach (var resolver in EncryptedDns.ResolverAddresses)
                    {
                        AddEncryptedDnsPermit(next, self, resolver);
                    }
                }

                var attemptedPermits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var newlyPermitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var executable in permittedExecutables)
                {
                    if (attemptedPermits.Add(executable) && AddApplicationPermit(next, executable))
                    {
                        newlyPermitted.Add(executable);
                    }
                }

                // Only now does the previous set go. Closing a dynamic session removes its filters.
                var previous = _session;
                _session = next;
                next = null;
                previous?.Dispose();

                _tunnelFilterIds.Clear();
                _permittedInSession.Clear();
                foreach (var item in newlyPermitted)
                {
                    _permittedInSession.Add(item);
                }

                // Fail-closed: if any whitelist target could not be converted into a WFP AppId,
                // keep direct non-tunnel bypass disabled so that unreadable target cannot leak,
                // and leave _armedConfiguration uncached so subsequent Arm calls retry.
                _allowDirectWithTunnel = blockOnly is not null && allWhitelistBlocksInstalled;
                _armedConfiguration = allWhitelistBlocksInstalled ? configuration : null;

                Log(blockOnly is null
                    ? $"Kill switch {(wasArmed ? "rebuilt" : "armed")}; {permittedExecutables.Count} executable(s) permitted"
                    : $"Kill switch {(wasArmed ? "rebuilt" : "armed")} for the tunnel white list; " +
                      $"all normal traffic blocked until the tunnel opens, {blockOnly.Count} executable(s) kept to the tunnel", isRun: IsLogEnabled);

                return true;
            }
            catch (Exception ex)
            {
                // A previous set that was blocking stays exactly as it was: failing to change the
                // lists must not take the protection down.
                Log("Arming the kill switch failed", ex, isRun: IsLogEnabled);
                return false;
            }
            finally
            {
                // Only set when the new set did not make it into place.
                next?.Dispose();
            }
        }
    }

    /// <summary>
    /// Opens the block for the tunnel adapter once it exists. Called when the tunnel comes up, and
    /// reversed by <see cref="CloseTunnel"/> when it goes down, which is what makes the block bite
    /// again the moment Tor stops.
    /// </summary>
    public bool OpenTunnel(int interfaceIndex)
    {
        lock (_gate)
        {
            if (_disposed || _session is null)
            {
                return false;
            }

            try
            {
                CloseTunnelCore();

                _tunnelFilterIds.Add(_session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit,
                    WeightPermitTunnel, "permit IPv4 on the tunnel", WfpSession.InterfaceIndex(interfaceIndex)));
                _tunnelFilterIds.Add(_session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit,
                    WeightPermitTunnel, "permit IPv6 on the tunnel", WfpSession.InterfaceIndex(interfaceIndex)));

                if (_allowDirectWithTunnel)
                {
                    // Block plaintext DNS (53), mDNS (5353), LLMNR (5355), and NetBIOS (137/138) outside the
                    // tunnel (weight 4 < WeightPermitLoopback 8 < WeightPermitTunnel 9) so Windows Dnscache
                    // (svchost.exe) and non-whitelisted apps never leak DNS or local discovery queries onto
                    // corporate Wi-Fi when AllowLan excludes RFC 1918 subnets from TUN routes.
                    AddPlaintextNameLeakBlocks(_session, _tunnelFilterIds);

                    // Listed applications have a heavier block and still require the tunnel.
                    // Put these first so CloseTunnel revokes direct access before the tunnel permit.
                    _tunnelFilterIds.Insert(0, _session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit,
                        WeightPermitDirectWhenConnected, "permit other IPv4 applications while Tor is connected"));
                    _tunnelFilterIds.Insert(1, _session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit,
                        WeightPermitDirectWhenConnected, "permit other IPv6 applications while Tor is connected"));
                }

                Log($"Kill switch: traffic allowed on interface {interfaceIndex}", isRun: IsLogEnabled);
                return true;
            }
            catch (Exception ex)
            {
                Log("Permitting the tunnel adapter failed", ex, isRun: IsLogEnabled);
                try
                {
                    CloseTunnelCore();
                }
                catch (Exception cleanupEx)
                {
                    Log("Removing partially installed tunnel permits failed", cleanupEx, isRun: IsLogEnabled);
                }
                return false;
            }
        }
    }

    /// <summary>
    /// Adds permits for a process and everything it started, polling briefly because a launcher
    /// starts the real program a moment after it starts itself.
    ///
    /// Without this a shim on PATH is permitted while the executable it launches is not, and Tor
    /// sits at zero per cent forever with no indication why.
    /// </summary>
    public void PermitProgram(string executablePath)
    {
        lock (_gate)
        {
            if (_disposed || _session is null || string.IsNullOrWhiteSpace(executablePath)) return;
            foreach (var spelling in ProgramListRules.SpellingsOf([executablePath]))
            {
                if (!File.Exists(spelling) || !_permittedInSession.Add(spelling))
                {
                    continue;
                }

                try
                {
                    if (AddApplicationPermit(_session, spelling))
                    {
                        Log($"Kill switch: also permitting {spelling}", isRun: IsLogEnabled);
                    }
                    else
                    {
                        _permittedInSession.Remove(spelling);
                    }
                }
                catch (Exception ex)
                {
                    _permittedInSession.Remove(spelling);
                    Log($"Kill switch: permitting {spelling} failed", ex, isRun: IsLogEnabled);
                }
            }
        }
    }

    /// <summary>Revokes the tunnel permit, so only Tor's own processes can still reach the network.</summary>
    public void CloseTunnel()
    {
        lock (_gate)
        {
            if (_disposed)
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
            catch (Exception ex)
            {
                Log("Revoking the tunnel permit failed", ex, isRun: IsLogEnabled);
            }
        }
    }

    public void Disarm()
    {
        lock (_gate)
        {
            try
            {
                DisarmCore();
            }
            catch (Exception ex)
            {
                Log("Disarming the kill switch failed", ex, isRun: IsLogEnabled);
            }
        }
    }

    // ------------------------------------------------------------------ internals

    private static string DescribeConfiguration(IReadOnlyList<string> permitted, IReadOnlyList<string>? blockOnly) =>
        string.Join("|", permitted.Select(p => $"{p.ToUpperInvariant()}:{File.Exists(p)}").Order(StringComparer.Ordinal)) + "#" +
        (blockOnly is null
            ? "all"
            : string.Join("|", blockOnly.Select(p => $"{p.ToUpperInvariant()}:{File.Exists(p)}").Order(StringComparer.Ordinal))) + "#" +
        string.Join("|", EncryptedDns.ResolverAddresses.Select(r => r.ToUpperInvariant()).Order(StringComparer.Ordinal)) + "#" +
        (Environment.ProcessPath?.ToUpperInvariant() ?? string.Empty);

    /// <summary>
    /// Lets one named program reach one numeric address on the HTTPS port, and nothing else.
    ///
    /// This is what carries the encrypted name lookups a bridge needs before Tor exists. It is
    /// written with all three conditions on purpose: naming the program alone would let it reach
    /// anything, and naming the address alone would let anything on the machine reach it.
    /// </summary>
    private static void AddEncryptedDnsPermit(WfpSession session, string executablePath, string resolverAddress)
    {
        if (!IPAddress.TryParse(resolverAddress, out var parsed))
        {
            Log($"Kill switch: '{resolverAddress}' is not a valid IP address, no permit added", isRun: IsLogEnabled);
            return;
        }

        using var appId = WfpSession.AppId.For(executablePath);
        if (appId is null)
        {
            return;
        }

        if (parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit, WeightPermitEncryptedDns,
                $"permit encrypted DNS to {resolverAddress}",
                appId.Condition, WfpSession.RemoteAddressV4(parsed), WfpSession.RemotePort(HttpsPort));
        }
        else if (parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            using var remoteV6 = new WfpSession.AddressV6(parsed);
            session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit, WeightPermitEncryptedDns,
                $"permit encrypted IPv6 DNS to {resolverAddress}",
                appId.Condition, remoteV6.Condition, WfpSession.RemotePort(HttpsPort));
        }
    }

    /// <summary>
    /// Blocks one executable everywhere except where a heavier permit applies: loopback, and the
    /// tunnel adapter once it is open. Used for the tunnel white list.
    /// </summary>
    private static bool AddApplicationBlock(WfpSession session, string executablePath)
    {
        if (!File.Exists(executablePath))
        {
            // Nothing can run from a path with no file behind it; the next arm picks it up if the
            // program comes back.
            return true;
        }

        using var appId = WfpSession.AppId.For(executablePath);
        if (appId is null)
        {
            Log($"Kill switch: WFP could not build an AppId for '{executablePath}'; keeping direct non-tunnel bypass disabled so it cannot leak", isRun: IsLogEnabled);
            return false;
        }

        var name = Path.GetFileName(executablePath);
        session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionBlock, WeightBlockWhitelist,
            $"keep {name} to the tunnel (IPv4)", appId.Condition);
        session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionBlock, WeightBlockWhitelist,
            $"keep {name} to the tunnel (IPv6)", appId.Condition);
        return true;
    }

    private static void AddPlaintextNameLeakBlocks(WfpSession session, List<ulong> filterIds)
    {
        foreach (var layer in new[] { WfpSession.LayerAleAuthConnectV4, WfpSession.LayerAleAuthConnectV6 })
        {
            filterIds.Add(session.AddFilter(layer, WfpSession.ActionBlock, WeightBlockPlaintextNameLeaks,
                "block plaintext UDP DNS outside tunnel",
                WfpSession.Protocol(WfpSession.ProtocolUdp), WfpSession.RemotePort(WfpSession.PortDns)));
            filterIds.Add(session.AddFilter(layer, WfpSession.ActionBlock, WeightBlockPlaintextNameLeaks,
                "block plaintext TCP DNS outside tunnel",
                WfpSession.Protocol(WfpSession.ProtocolTcp), WfpSession.RemotePort(WfpSession.PortDns)));
            filterIds.Add(session.AddFilter(layer, WfpSession.ActionBlock, WeightBlockPlaintextNameLeaks,
                "block mDNS outside tunnel",
                WfpSession.Protocol(WfpSession.ProtocolUdp), WfpSession.RemotePort(WfpSession.PortMdns)));
            filterIds.Add(session.AddFilter(layer, WfpSession.ActionBlock, WeightBlockPlaintextNameLeaks,
                "block LLMNR outside tunnel",
                WfpSession.Protocol(WfpSession.ProtocolUdp), WfpSession.RemotePort(WfpSession.PortLlmnr)));
            filterIds.Add(session.AddFilter(layer, WfpSession.ActionBlock, WeightBlockPlaintextNameLeaks,
                "block NetBIOS-NS outside tunnel",
                WfpSession.Protocol(WfpSession.ProtocolUdp), WfpSession.RemotePort(WfpSession.PortNetBiosNs)));
            filterIds.Add(session.AddFilter(layer, WfpSession.ActionBlock, WeightBlockPlaintextNameLeaks,
                "block NetBIOS-DGM outside tunnel",
                WfpSession.Protocol(WfpSession.ProtocolUdp), WfpSession.RemotePort(WfpSession.PortNetBiosDgm)));
        }
    }

    private static bool AddApplicationPermit(WfpSession session, string executablePath)
    {
        if (!File.Exists(executablePath))
        {
            Log($"Kill switch: not permitting {executablePath}, the file does not exist", isRun: IsLogEnabled);
            return false;
        }

        using var appId = WfpSession.AppId.For(executablePath);
        if (appId is null)
        {
            return false;
        }

        var name = Path.GetFileName(executablePath);
        session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit, WeightPermitApp,
            $"permit IPv4 for {name}", appId.Condition);
        session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit, WeightPermitApp,
            $"permit IPv6 for {name}", appId.Condition);
        return true;
    }

    private bool CloseTunnelCore()
    {
        if (_tunnelFilterIds.Count == 0 || _session is null)
        {
            return false;
        }

        foreach (var id in _tunnelFilterIds)
        {
            _session.DeleteFilter(id);
        }

        _tunnelFilterIds.Clear();
        return true;
    }

    private void DisarmCore()
    {
        _tunnelFilterIds.Clear();
        _permittedInSession.Clear();
        _armedConfiguration = null;
        _allowDirectWithTunnel = false;

        var session = _session;
        _session = null;

        if (session is null)
        {
            return;
        }

        // Closing a dynamic session removes every filter and the sublayer with it.
        session.Dispose();
        Log("Kill switch disarmed; normal networking restored", isRun: IsLogEnabled);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                DisarmCore();
            }
            catch (Exception ex)
            {
                Log("Disarming the kill switch failed", ex, isRun: IsLogEnabled);
            }
        }

        GC.SuppressFinalize(this);
    }

    ~KillSwitchGuard() => Dispose();

    /// <summary>
    /// Executables that must keep working while the block is on: Tor and its transports, and every
    /// spelling of the programs the tunnel black list sends around the tunnel. Leaving those out
    /// would block the very programs that were meant to bypass it.
    /// </summary>
    public static List<string> BuildPermitList(Binaries binaries, IReadOnlyList<string> tunnelBypassPaths)
    {
        // This application is deliberately not here.
        //
        // It used to be, from when it fetched the bridge list from the Tor Project before Tor
        // existed. That fetch now happens through Tor, and everything else it does is either
        // loopback, which the loopback rule already covers, or goes over the tunnel adapter, which
        // the tunnel rule covers once it is up. Leaving the permit in place would keep open a hole
        // through which the application could reach the network directly, and a hole that nothing
        // uses is a hole waiting for the next feature to walk through it.
        var list = new List<string>(binaries.InfrastructurePaths);

        // Paths, not names: the permit applies to that file and nothing else, whether or not the
        // program is running yet.
        list.AddRange(tunnelBypassPaths);

        return list.Where(File.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}
