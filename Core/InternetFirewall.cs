using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>
/// Enforces the internet lists like a firewall: which programs may connect to anything outside this
/// machine at all, whether Tor is connected or not, and whether or not connect has been pressed.
///
/// It is in force for as long as the application runs, in a dynamic WFP session of its own, so
/// quitting or a crash removes it with everything else. It works beside the kill switch rather than
/// through it. Windows lets a block in any sublayer win over a permit in another, so a program these
/// lists block stays blocked even where the kill switch would let it through the tunnel, which is
/// the order the lists are meant to have: whether a program may go out at all comes first, and only
/// then where its traffic goes.
///
/// Some traffic is always allowed, whatever the lists say: connections that stay on this machine,
/// Tor and everything it starts, sing-box, this application, and the address lease the network
/// adapter needs. A white list also lets the Windows name resolver ask for names, because every
/// program resolves through it; without that the listed programs could not find anything either.
/// </summary>
public sealed class InternetFirewall : IDisposable
{
    const bool IsLogEnabled = true;
    private const ushort DnsPort = WfpSession.PortDns;
    private const ushort HttpsPort = EncryptedDns.DefaultHttpsPort;

    // Inside the firewall's own sublayer. Every permit outranks the blocks.
    private const byte WeightBlock = 1;
    private const byte WeightPermit = 15;

    private readonly Lock _gate = new();
    private readonly HashSet<string> _permittedInSession = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _discoveredInfrastructure = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Executables discovered at run time that belong to the tunnel, such as the real tor.exe behind
    /// a launcher on PATH. Kept so that rebuilding the rules for a changed list permits them again.
    /// </summary>

    private WfpSession? _session;
    private ProgramLists? _lists;
    private Binaries? _binaries;
    private string? _appliedConfiguration;
    private bool _disposed;

    /// <summary>
    /// Puts the lists in force, replacing whatever was in force. The new rules go in before the old
    /// ones come out. Lists that are off remove every rule. When the new rules cannot be built, the
    /// previous ones stay.
    /// </summary>
    public void Apply(ProgramLists lists, Binaries binaries)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _lists = lists;
            _binaries = binaries;
            ApplyCore();
        }
    }

    /// <summary>
    /// Permits a process and everything it starts, polling briefly because a launcher starts the real
    /// program a moment after itself. Only a white list needs it, but the paths are remembered either
    /// way so switching to a white list later keeps Tor working.
    /// </summary>
    public void PermitProgram(string executablePath)
    {
        lock (_gate)
        {
            if (_disposed || string.IsNullOrWhiteSpace(executablePath)) return;
            var spellings = ProgramListRules.SpellingsOf([executablePath]);
            foreach (var spelling in spellings)
            {
                _discoveredInfrastructure.Add(spelling);
            }

            if (_session is not null && _lists?.Mode == ProgramListMode.Whitelist)
            {
                foreach (var spelling in spellings)
                {
                    if (!File.Exists(spelling) || !_permittedInSession.Add(spelling))
                    {
                        continue;
                    }

                    try
                    {
                        if (!AddPermit(_session, spelling, "tunnel process"))
                        {
                            _permittedInSession.Remove(spelling);
                        }
                    }
                    catch (Exception ex)
                    {
                        _permittedInSession.Remove(spelling);
                        Log($"Internet firewall: permitting {spelling} failed", ex, isRun: IsLogEnabled);
                    }
                }
            }
        }
    }

    private void ApplyCore()
    {
        var lists = _lists;
        var binaries = _binaries;

        if (lists is null || binaries is null)
        {
            return;
        }

        var policy = new NetworkPolicy(new SettingsValues { InternetLists = lists }, binaries);
        var entries = policy.InternetPaths;
        var allInfrastructure = policy.InfrastructurePaths
            .Concat(_discoveredInfrastructure)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var configuration = $"{lists.Mode}#" +
            string.Join("|", entries.Concat(allInfrastructure)
                .Select(e => $"{e.ToUpperInvariant()}:{File.Exists(e)}")
                .Order(StringComparer.Ordinal)) + "#" +
            string.Join("|", EncryptedDns.ResolverAddresses.Select(r => r.ToUpperInvariant()).Order(StringComparer.Ordinal));

        if (configuration == _appliedConfiguration)
        {
            return;
        }

        WfpSession? next = null;
        var sessionPermitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            if (lists.Mode != ProgramListMode.Off)
            {
                next = WfpSession.Open(
                    "Tor VPN for Windows",
                    "Internet list filters, removed when the process exits.",
                    "Internet lists");

                if (lists.Mode == ProgramListMode.Blacklist)
                {
                    BuildBlacklist(next, entries);
                }
                else
                {
                    BuildWhitelist(next, entries, binaries, sessionPermitted);
                }
            }

            var previous = _session;
            _session = next;
            next = null;
            previous?.Dispose();

            _permittedInSession.Clear();
            foreach (var item in sessionPermitted)
            {
                _permittedInSession.Add(item);
            }

            _appliedConfiguration = configuration;
            Log(ProgramListRules.Describe("Internet lists in force", lists), isRun: IsLogEnabled);
        }
        catch (Exception ex)
        {
            Log("Applying the internet lists failed; the previous rules stay in force", ex, isRun: IsLogEnabled);
            throw;
        }
        finally
        {
            next?.Dispose();
        }
    }

    /// <summary>The listed programs cannot connect anywhere but this machine itself.</summary>
    private static void BuildBlacklist(WfpSession session, IReadOnlyList<string> entries)
    {
        foreach (var entry in entries)
        {
            if (!File.Exists(entry))
            {
                continue;
            }

            using var appId = WfpSession.AppId.For(entry);
            if (appId is null)
            {
                Log($"Internet firewall: skipping blacklist entry '{entry}' because WFP could not build an AppId for it", isRun: IsLogEnabled);
                continue;
            }

            var name = Path.GetFileName(entry);
            session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionBlock, WeightBlock, $"block {name} (IPv4)", appId.Condition);
            session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionBlock, WeightBlock, $"block {name} (IPv6)", appId.Condition);
        }

        AddLoopbackPermits(session);
    }

    /// <summary>Only the listed programs, and the traffic that is always allowed, can connect out.</summary>
    private void BuildWhitelist(WfpSession session, IReadOnlyList<string> entries, Binaries binaries, HashSet<string> sessionPermitted)
    {
        // The block goes in first so a failure part way through leaves the machine blocked rather
        // than open.
        session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionBlock, WeightBlock, "block all IPv4");
        session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionBlock, WeightBlock, "block all IPv6");

        AddLoopbackPermits(session);

        session.PermitAddressLease(WeightPermit);

        // The Windows resolver asks on behalf of every program. Let its DNS (53) and configured
        // encrypted DoH (443 to configured resolvers) queries out.
        var svchost = WfpSession.WindowsServiceHost;
        using (var resolver = WfpSession.AppId.For(svchost))
        {
            if (resolver is not null)
            {
                session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit, WeightPermit,
                    "permit the Windows resolver (IPv4)", resolver.Condition, WfpSession.RemotePort(DnsPort));
                session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit, WeightPermit,
                    "permit the Windows resolver (IPv6)", resolver.Condition, WfpSession.RemotePort(DnsPort));

                foreach (var dohIp in EncryptedDns.ResolverAddresses)
                {
                    if (!System.Net.IPAddress.TryParse(dohIp, out var parsedDoh)) continue;
                    if (parsedDoh.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                    {
                        session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit, WeightPermit,
                            $"permit Windows DoH to {dohIp}", resolver.Condition, WfpSession.RemoteAddressV4(parsedDoh), WfpSession.RemotePort(HttpsPort));
                    }
                    else if (parsedDoh.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                    {
                        using var remoteV6 = new WfpSession.AddressV6(parsedDoh);
                        session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit, WeightPermit,
                            $"permit Windows IPv6 DoH to {dohIp}", resolver.Condition, remoteV6.Condition, WfpSession.RemotePort(HttpsPort));
                    }
                }
            }
        }

        var always = binaries.InfrastructurePaths
            .Concat(_discoveredInfrastructure)
            .Concat(new[] { Environment.ProcessPath }.OfType<string>());

        foreach (var path in ProgramListRules.SpellingsOf(always))
        {
            if (sessionPermitted.Add(path))
            {
                AddPermit(session, path, "tunnel process");
            }
        }

        foreach (var entry in entries)
        {
            if (!sessionPermitted.Contains(entry) && AddPermit(session, entry, "white list"))
            {
                sessionPermitted.Add(entry);
            }
        }
    }

    private static void AddLoopbackPermits(WfpSession session)
    {
        session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit, WeightPermit, "permit IPv4 loopback", WfpSession.Loopback());
        session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit, WeightPermit, "permit IPv6 loopback", WfpSession.Loopback());
    }

    private static bool AddPermit(WfpSession session, string path, string reason)
    {
        using var appId = WfpSession.AppId.For(path);
        if (appId is null)
        {
            return false;
        }

        var name = Path.GetFileName(path);
        session.AddFilter(WfpSession.LayerAleAuthConnectV4, WfpSession.ActionPermit, WeightPermit, $"permit {name}, {reason} (IPv4)", appId.Condition);
        session.AddFilter(WfpSession.LayerAleAuthConnectV6, WfpSession.ActionPermit, WeightPermit, $"permit {name}, {reason} (IPv6)", appId.Condition);
        return true;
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

            var session = _session;
            _session = null;

            if (session is not null)
            {
                session.Dispose();
                Log("Internet lists removed", isRun: IsLogEnabled);
            }
        }

        GC.SuppressFinalize(this);
    }

    ~InternetFirewall() => Dispose();
}
