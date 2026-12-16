using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace TorVpnForWindows.Core;

/// <summary>
/// Reads the state of the machine's real network adapters. This has to happen before the TUN
/// adapter is created, because afterwards the TUN is the default route and the answers change.
/// </summary>
public static class NetworkProbe
{
    const bool IsLogEnabled = true;

    public readonly record struct OccupiedIpv4Range(uint Start, uint End, string Owner, string Cidr);
    public readonly record struct OccupiedIpv6Range(UInt128 Start, UInt128 End, string Owner, string Cidr);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetBestInterface(uint dwDestAddr, out uint pdwBestIfIndex);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetBestInterfaceEx(byte[] pDestAddr, out uint pdwBestIfIndex);

    private static readonly string[] ReservedNonTunIpv4Blocks =
    [
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4"
    ];

    private static readonly string[] ProhibitedOnionIpv4Blocks =
    [
        "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"
    ];

    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 50, Max = 5000, Order = 1)]
    public static TimeSpan AdapterGonePollInterval = TimeSpan.FromMilliseconds(500);

    private static bool IsExcludedAdapter(string adapterName, string? excludeAdapterName, IReadOnlySet<string>? additionalExcludedNames = null) =>
        (!string.IsNullOrEmpty(excludeAdapterName) && adapterName.Equals(excludeAdapterName, StringComparison.OrdinalIgnoreCase)) ||
        (additionalExcludedNames is not null && additionalExcludedNames.Any(n => n.Equals(adapterName, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// Splits a <c>[ipv6]:port</c> or <c>host:port</c> endpoint without misinterpreting bare unbracketed IPv6 literals.
    /// </summary>
    public static bool TrySplitHostPort(string? endpoint, out string host, out int port)
    {
        host = string.Empty;
        port = 0;

        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        var value = endpoint.Trim();
        string portText;

        if (value.StartsWith('['))
        {
            var close = value.IndexOf(']');
            if (close <= 1 || close + 2 > value.Length || value[close + 1] != ':')
            {
                return false;
            }

            host = value[1..close].Trim();
            portText = value[(close + 2)..];
        }
        else
        {
            var firstColon = value.IndexOf(':');
            var lastColon = value.LastIndexOf(':');
            if (firstColon <= 0 || firstColon != lastColon || lastColon >= value.Length - 1)
            {
                return false;
            }

            host = value[..lastColon].Trim();
            portText = value[(lastColon + 1)..];
        }

        if (host.Length == 0 ||
            !int.TryParse(portText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) ||
            port is < 1 or > 65535)
        {
            host = string.Empty;
            port = 0;
            return false;
        }

        return true;
    }

    /// <summary>
    /// Recognizes point-to-point cellular/PPP links (PPP, WWANPP=243, WWANPP2=244), which Windows
    /// frequently reports with an on-link <c>0.0.0.0</c> gateway while actively carrying internet.
    /// </summary>
    internal static bool IsPointToPointLink(NetworkInterfaceType interfaceType) =>
        interfaceType is NetworkInterfaceType.Ppp or (NetworkInterfaceType)243 or (NetworkInterfaceType)244;

    private static uint GetProbeDestinationIpv4NetworkOrder()
    {
        foreach (var resolver in EncryptedDns.ResolverAddresses)
        {
            if (IPAddress.TryParse(resolver, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                return BitConverter.ToUInt32(ip.GetAddressBytes(), 0);
            }
        }

        return 0x09090909u; // 9.9.9.9
    }

    /// <summary>
    /// DNS servers configured on the interface that currently carries the default route.
    /// Used to give excluded applications working name resolution while the tunnel is up.
    /// </summary>
    public static IReadOnlyList<string> GetUpstreamDnsServers(
        string? excludeAdapterName = null,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        var result = new List<string>();

        try
        {
            var allNics = NetworkInterface.GetAllNetworkInterfaces();
            uint? bestIfIndex = GetBestInterface(GetProbeDestinationIpv4NetworkOrder(), out var idx) == 0 ? idx : null;

            // Inspect the kernel-selected default-route interface first so secondary virtual/VPN
            // adapters never outrank the real physical egress adapter by enumeration order.
            var orderedNics = allNics
                .OrderByDescending(nic =>
                {
                    if (bestIfIndex is null) return false;
                    try { return (uint)nic.GetIPProperties().GetIPv4Properties().Index == bestIfIndex.Value; }
                    catch { return false; }
                });

            var ipv4Dns = new List<string>();
            var ipv6Dns = new List<string>();
            var allowGlobalV6 = HasGlobalIpv6(excludeAdapterName, additionalExcludedNames);

            foreach (var nic in orderedNics)
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                    IsExcludedAdapter(nic.Name, excludeAdapterName, additionalExcludedNames))
                {
                    continue;
                }

                IPInterfaceProperties properties;
                try
                {
                    properties = nic.GetIPProperties();
                }
                catch
                {
                    continue;
                }

                var hasRealGateway = properties.GatewayAddresses.Any(g =>
                    (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) ||
                    (g.Address.AddressFamily == AddressFamily.InterNetworkV6 && !g.Address.Equals(IPAddress.IPv6Any)));

                // An interface with no real gateway (other than point-to-point cellular/PPP links) is not carrying general internet traffic.
                if (!hasRealGateway && !IsPointToPointLink(nic.NetworkInterfaceType))
                {
                    continue;
                }

                foreach (var dns in properties.DnsAddresses)
                {
                    if (dns.AddressFamily == AddressFamily.InterNetwork)
                    {
                        if (IPAddress.IsLoopback(dns) || dns.Equals(IPAddress.Any))
                        {
                            continue;
                        }

                        var text = dns.ToString();
                        if (!ipv4Dns.Contains(text, StringComparer.Ordinal))
                        {
                            ipv4Dns.Add(text);
                        }
                    }
                    else if (allowGlobalV6 && IsGlobalUnicastIpv6(dns) && dns.ScopeId == 0)
                    {
                        var text = dns.ToString();
                        if (!ipv6Dns.Contains(text, StringComparer.OrdinalIgnoreCase))
                        {
                            ipv6Dns.Add(text);
                        }
                    }
                }
            }

            result.AddRange(ipv4Dns);
            result.AddRange(ipv6Dns);
        }
        catch (Exception ex)
        {
            Log("Could not read upstream DNS servers", ex, isRun: IsLogEnabled);
        }

        if (result.Count == 0)
        {
            // Nothing usable was found; fall back to the primary configured encrypted resolver so
            // excluded applications are not left without name resolution.
            var fallbackResolver = EncryptedDns.ResolverAddresses.FirstOrDefault(r =>
                IPAddress.TryParse(r, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork) ?? "9.9.9.9";
            Log($"No upstream DNS server detected, falling back to {fallbackResolver}", isRun: IsLogEnabled);
            result.Add(fallbackResolver);
        }

        return result;
    }

    /// <summary>
    /// Whether any active internet-carrying physical adapter has IPv6 bound and usable.
    ///
    /// Giving the TUN an IPv6 address fails outright with "element not found" when IPv6 is
    /// unbound or disabled, and enabling an IPv6 default route on the TUN solely because a
    /// gateway-less virtual switch (such as Hyper-V Default Switch) has link-local IPv6 advertises
    /// a <c>::/0</c> route that physical egress cannot carry. Only real gateway/PPP adapters other
    /// than the tunnel itself are considered.
    /// </summary>
    public static bool HasUsableIpv6(string? excludeAdapterName = null, IReadOnlySet<string>? additionalExcludedNames = null) =>
        ProbePhysicalIpv6(excludeAdapterName, requireGlobalRoute: false, additionalExcludedNames);

    /// <summary>
    /// Whether any active physical adapter has global IPv6 connectivity (an IPv6 gateway or PPP
    /// link plus a global IPv6 unicast address) capable of carrying <c>direct-out</c> IPv6 traffic.
    /// </summary>
    public static bool HasGlobalIpv6(string? excludeAdapterName = null, IReadOnlySet<string>? additionalExcludedNames = null) =>
        ProbePhysicalIpv6(excludeAdapterName, requireGlobalRoute: true, additionalExcludedNames);

    private static bool ProbePhysicalIpv6(
        string? excludeAdapterName,
        bool requireGlobalRoute,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                try
                {
                    if (nic.OperationalStatus != OperationalStatus.Up ||
                        nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                        IsExcludedAdapter(nic.Name, excludeAdapterName, additionalExcludedNames))
                    {
                        continue;
                    }

                    if (!nic.Supports(NetworkInterfaceComponent.IPv6))
                    {
                        continue;
                    }

                    var properties = nic.GetIPProperties();
                    var hasIpv4Gateway = properties.GatewayAddresses.Any(g =>
                        g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any));
                    var hasIpv6Gateway = properties.GatewayAddresses.Any(g =>
                        g.Address.AddressFamily == AddressFamily.InterNetworkV6 && !g.Address.Equals(IPAddress.IPv6Any));
                    var isPpp = IsPointToPointLink(nic.NetworkInterfaceType);

                    // Gateway-less virtual switches (Hyper-V, WSL, VirtualBox Host-Only) do not carry upstream internet.
                    if (!hasIpv4Gateway && !hasIpv6Gateway && !isPpp)
                    {
                        continue;
                    }

                    if (requireGlobalRoute)
                    {
                        if (!hasIpv6Gateway && !isPpp)
                        {
                            continue;
                        }

                        var hasGlobal6 = properties.UnicastAddresses
                            .Select(u => u.Address)
                            .Any(IsGlobalUnicastIpv6);
                        if (hasGlobal6)
                        {
                            return true;
                        }

                        continue;
                    }

                    if (properties.UnicastAddresses.Any(u => u.Address.AddressFamily == AddressFamily.InterNetworkV6))
                    {
                        return true;
                    }
                }
                catch
                {
                    // Skip a virtual adapter tearing down concurrently without aborting physical NIC checks.
                }
            }
        }
        catch (Exception ex)
        {
            Log("Could not determine IPv6 availability", ex, isRun: IsLogEnabled);
        }

        return false;
    }

    /// <summary>
    /// Waits for an adapter with the given name to disappear.
    ///
    /// Wintun removes the adapter when the process that created it exits, but the removal is not
    /// instant. Creating a second adapter with the same name while the previous one is still on its
    /// way out makes the address configuration fail, so a new session waits for the old one first.
    /// </summary>
    public static async Task<bool> WaitForAdapterGoneAsync(
        string name,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + timeout;
        var reported = false;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!AdapterExists(name))
            {
                if (reported)
                {
                    Log($"The previous {name} adapter is gone", isRun: IsLogEnabled);
                }

                return true;
            }

            if (!reported)
            {
                Log($"An adapter named {name} is still present from a previous session; waiting for it to go", isRun: IsLogEnabled);
                reported = true;
            }

            await Task.Delay(AdapterGonePollInterval, cancellationToken).ConfigureAwait(false);
        }

        return false;
    }

    /// <summary>IPv4 interface index of an adapter, or null when it is not present.</summary>
    public static int? GetInterfaceIndex(string name)
    {
        try
        {
            var matching = NetworkInterface.GetAllNetworkInterfaces()
                .Where(nic => nic.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(static nic => nic.OperationalStatus == OperationalStatus.Up);

            foreach (var nic in matching)
            {
                try
                {
                    var properties = nic.GetIPProperties();
                    try
                    {
                        return properties.GetIPv4Properties().Index;
                    }
                    catch (NetworkInformationException)
                    {
                        // No IPv4 on this adapter; the IPv6 index is the same value on Windows.
                        return properties.GetIPv6Properties().Index;
                    }
                }
                catch
                {
                    continue;
                }
            }
        }
        catch (Exception ex)
        {
            Log($"Could not read the interface index of {name}", ex, isRun: IsLogEnabled);
        }

        return null;
    }

    /// <summary>
    /// Whether an adapter with this name is present and running.
    ///
    /// Operational status is part of the question on purpose. Wintun leaves the device node behind
    /// after the process that created it exits, so the name stays visible in a Down state
    /// indefinitely. Treating that as a live tunnel made every session wait the full timeout for
    /// something that was never going to disappear.
    /// </summary>
    public static bool IsGlobalUnicastIpv6(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6 ||
            address.IsIPv6LinkLocal ||
            address.IsIPv6SiteLocal ||
            address.IsIPv6Multicast ||
            IPAddress.IsLoopback(address) ||
            address.Equals(IPAddress.IPv6Any))
        {
            return false;
        }

        // Exclude RFC 4193 Unique Local Addresses (fc00::/7 -> first byte 0xFC or 0xFD).
        var firstByte = address.GetAddressBytes()[0];
        return (firstByte & 0xFE) != 0xFC;
    }

    public static bool AdapterExists(string name)
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(nic =>
                nic.OperationalStatus == OperationalStatus.Up &&
                nic.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex)
        {
            Log($"Could not check whether the adapter {name} exists", ex, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>
    /// Whether the named adapter is both <see cref="OperationalStatus.Up"/> and already configured
    /// with the expected IPv4 address from <paramref name="expectedIpv4Cidr"/>.
    ///
    /// Wintun brings the adapter node Up moments before sing-box applies its IPv4 address. Checking
    /// the assigned address prevents reporting the tunnel ready when address assignment is about to
    /// fail with <c>ERROR_OBJECT_ALREADY_EXISTS</c>.
    /// </summary>
    public static bool AdapterHasIpv4Address(string name, string expectedIpv4Cidr)
    {
        if (!TryParseIpv4Cidr(expectedIpv4Cidr, out var expectedHost, out _, out _, out _))
        {
            return AdapterExists(name);
        }

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    !nic.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily == AddressFamily.InterNetwork &&
                        ToUInt32(unicast.Address) == expectedHost)
                    {
                        return true;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            Log($"Could not verify the IPv4 address on adapter {name}", ex, isRun: IsLogEnabled);
        }

        return false;
    }

    /// <summary>
    /// Collects every IPv4 subnet and address currently claimed on the machine (across both Up and
    /// Down interfaces, plus optionally Tor's virtual onion mapping range) so a TUN subnet never
    /// collides with Hyper-V Default Switch, WSL, Docker, LAN, or static adapter bindings.
    /// </summary>
    public static IReadOnlyList<OccupiedIpv4Range> GetOccupiedIpv4Subnets(
        string? excludeAdapterName = null,
        bool includeOnionMapRange = true,
        string? activeOnionMapRange = null,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        var ranges = new List<OccupiedIpv4Range>();

        if (includeOnionMapRange)
        {
            var onionCidr = string.IsNullOrWhiteSpace(activeOnionMapRange) ? SessionEndpoints.OnionMapRange : activeOnionMapRange;
            if (TryParseIpv4Cidr(onionCidr, out _, out _, out var onionStart, out var onionEnd))
            {
                ranges.Add(new OccupiedIpv4Range(onionStart, onionEnd, "Tor OnionMapRange", onionCidr));
            }
        }

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (IsExcludedAdapter(nic.Name, excludeAdapterName, additionalExcludedNames))
                {
                    continue;
                }

                IPInterfaceProperties properties;
                try
                {
                    properties = nic.GetIPProperties();
                }
                catch
                {
                    continue;
                }

                foreach (var unicast in properties.UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork)
                    {
                        continue;
                    }

                    var ip = ToUInt32(unicast.Address);
                    var prefix = unicast.PrefixLength is > 0 and <= 32
                        ? unicast.PrefixLength
                        : MaskToPrefixLength(unicast.IPv4Mask);
                    var (start, end) = ComputeRange(ip, prefix);
                    ranges.Add(new OccupiedIpv4Range(start, end, nic.Name, $"{unicast.Address}/{prefix}"));
                }

                foreach (var gateway in properties.GatewayAddresses)
                {
                    if (gateway.Address.AddressFamily != AddressFamily.InterNetwork ||
                        gateway.Address.Equals(IPAddress.Any))
                    {
                        continue;
                    }

                    var gw = ToUInt32(gateway.Address);
                    ranges.Add(new OccupiedIpv4Range(gw, gw, $"{nic.Name} gateway", $"{gateway.Address}/32"));
                }
            }
        }
        catch (Exception ex)
        {
            Log("Could not enumerate existing IPv4 subnets for conflict checking", ex, isRun: IsLogEnabled);
        }

        return ranges;
    }

    /// <summary>
    /// Selects a conflict-free IPv4 CIDR (prefix &lt;= 16, outside RFC 1918 private space so
    /// <c>AllowLan</c> exclusions never steal <c>.onion</c> traffic) for Tor's
    /// <c>VirtualAddrNetworkIPv4</c> mapping range.
    /// </summary>
    public static string SelectConflictFreeOnionMapRange(
        string? preferredRange,
        string? excludeAdapterName = null,
        IReadOnlyList<OccupiedIpv4Range>? occupiedOverride = null)
    {
        var adapterOccupied = occupiedOverride ?? GetOccupiedIpv4Subnets(excludeAdapterName, includeOnionMapRange: false);
        var prohibited = BuildProhibitedOnionRanges(adapterOccupied);

        var effectivePreferred = string.IsNullOrWhiteSpace(preferredRange)
            ? SessionEndpoints.DefaultOnionMapRange
            : preferredRange.Trim();

        if (IsValidOnionMapRange(effectivePreferred, out var prefLen, out var prefStart, out var prefEnd) &&
            FindOverlap(prefStart, prefEnd, prohibited) is null)
        {
            return $"{FromUInt32(prefStart)}/{prefLen}";
        }

        foreach (var candidate in EnumerateCandidateOnionMapRanges())
        {
            if (IsValidOnionMapRange(candidate, out var cLen, out var cStart, out var cEnd) &&
                cLen <= 16 &&
                FindOverlap(cStart, cEnd, prohibited) is null)
            {
                Log($"Tor OnionMapRange '{effectivePreferred}' was unavailable or conflicted with a local network; selected '{candidate}'", isRun: IsLogEnabled);
                return candidate;
            }
        }

        return SessionEndpoints.DefaultOnionMapRange;
    }

    public static bool IsValidOnionMapRange(string? cidr, out int prefixLength, out uint networkStart, out uint networkEnd)
    {
        prefixLength = 0;
        networkStart = 0;
        networkEnd = 0;

        if (!TryParseIpv4Cidr(cidr ?? string.Empty, out _, out prefixLength, out networkStart, out networkEnd) ||
            prefixLength is < 8 or > 16)
        {
            return false;
        }

        var prohibited = BuildProhibitedOnionRanges(Array.Empty<OccupiedIpv4Range>());
        return FindOverlap(networkStart, networkEnd, prohibited) is null;
    }

    private static List<OccupiedIpv4Range> BuildProhibitedOnionRanges(IReadOnlyList<OccupiedIpv4Range> adapterOccupied)
    {
        var prohibited = new List<OccupiedIpv4Range>(adapterOccupied.Count + 12);
        prohibited.AddRange(adapterOccupied);
        foreach (var privateCidr in ProhibitedOnionIpv4Blocks.Concat(SingBoxConfigBuilder.PrivateRanges ?? []))
        {
            if (TryParseIpv4Cidr(privateCidr, out _, out _, out var pStart, out var pEnd))
            {
                prohibited.Add(new OccupiedIpv4Range(pStart, pEnd, "Private/Reserved", privateCidr));
            }
        }

        return prohibited;
    }

    private static IEnumerable<string> EnumerateCandidateOnionMapRanges()
    {
        yield return "198.18.0.0/15";
        yield return "198.18.0.0/16";
        yield return "198.19.0.0/16";

        for (var second = 112; second <= 126; second += 2)
        {
            yield return $"100.{second}.0.0/15";
        }

        for (var second = 96; second <= 110; second += 2)
        {
            yield return $"100.{second}.0.0/15";
        }

        for (var second = 64; second <= 127; second++)
        {
            yield return $"100.{second}.0.0/16";
        }
    }

    /// <summary>
    /// Returns <paramref name="preferredCidr"/> when it does not overlap any existing adapter subnet
    /// or <paramref name="rejectedCidrs"/>; otherwise picks the first conflict-free <c>/30</c> block
    /// from private/CGNAT ranges so dynamic virtual switches (such as Hyper-V Default Switch claiming
    /// <c>172.19.0.1/20</c> at boot) never break TUN creation.
    /// </summary>
    public static string SelectConflictFreeTunIpv4Cidr(
        string preferredCidr,
        string? excludeAdapterName = null,
        IReadOnlySet<string>? rejectedCidrs = null,
        IReadOnlyList<OccupiedIpv4Range>? occupiedOverride = null,
        string? activeOnionMapRange = null)
    {
        var occupied = occupiedOverride ?? GetOccupiedIpv4Subnets(excludeAdapterName, includeOnionMapRange: true, activeOnionMapRange: activeOnionMapRange);
        var effectivePreferred = string.IsNullOrWhiteSpace(preferredCidr) ? SingBoxConfigBuilder.DefaultTunIpv4 : preferredCidr.Trim();

        if (IsValidTunIpv4HostCidr(effectivePreferred, out _, out _, out var prefStart, out var prefEnd) &&
            (rejectedCidrs is null || !rejectedCidrs.Contains(effectivePreferred)))
        {
            if (FindOverlap(prefStart, prefEnd, occupied) is null)
            {
                return effectivePreferred;
            }
        }

        OccupiedIpv4Range? preferredConflict = IsValidTunIpv4HostCidr(effectivePreferred, out _, out _, out var pStart, out var pEnd)
            ? FindOverlap(pStart, pEnd, occupied)
            : null;

        foreach (var candidate in EnumerateCandidateTunIpv4Cidrs())
        {
            if (rejectedCidrs is not null && rejectedCidrs.Contains(candidate))
            {
                continue;
            }

            if (!TryParseIpv4Cidr(candidate, out _, out _, out var candStart, out var candEnd))
            {
                continue;
            }

            if (FindOverlap(candStart, candEnd, occupied) is null)
            {
                Log(
                    preferredConflict is { } conflict
                        ? $"TUN IPv4 '{effectivePreferred}' conflicts with '{conflict.Owner}' ({conflict.Cidr}); selected conflict-free '{candidate}'"
                        : $"TUN IPv4 '{effectivePreferred}' was unavailable; selected conflict-free '{candidate}'",
                    isRun: IsLogEnabled);
                return candidate;
            }
        }

        throw new IOException("No conflict-free IPv4 /30 subnet was available on this machine for the TUN adapter.");
    }

    public static IReadOnlyList<OccupiedIpv6Range> GetOccupiedIpv6Subnets(
        string? excludeAdapterName = null,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        var ranges = new List<OccupiedIpv6Range>();

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (IsExcludedAdapter(nic.Name, excludeAdapterName, additionalExcludedNames))
                {
                    continue;
                }

                try
                {
                    foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (unicast.Address.AddressFamily != AddressFamily.InterNetworkV6)
                        {
                            continue;
                        }

                        var addr = ToUInt128(unicast.Address);
                        var prefix = unicast.PrefixLength is > 0 and <= 128 ? unicast.PrefixLength : 64;
                        var (start, end) = ComputeRangeV6(addr, prefix);
                        ranges.Add(new OccupiedIpv6Range(start, end, nic.Name, $"{unicast.Address}/{prefix}"));
                    }
                }
                catch
                {
                    // Ignore transient virtual adapter teardown while reading.
                }
            }
        }
        catch (Exception ex)
        {
            Log("Could not enumerate existing IPv6 subnets for conflict checking", ex, isRun: IsLogEnabled);
        }

        return ranges;
    }

    /// <summary>
    /// Returns <paramref name="preferredCidr"/> unless another adapter already holds an overlapping
    /// IPv6 prefix or <paramref name="rejectedCidrs"/> rejected it.
    /// </summary>
    public static string SelectConflictFreeTunIpv6Cidr(
        string preferredCidr,
        string? excludeAdapterName = null,
        IReadOnlySet<string>? rejectedCidrs = null,
        IReadOnlyList<OccupiedIpv6Range>? occupiedOverride = null)
    {
        var effective = string.IsNullOrWhiteSpace(preferredCidr) ? SingBoxConfigBuilder.DefaultTunIpv6 : preferredCidr.Trim();
        var occupied = occupiedOverride ?? GetOccupiedIpv6Subnets(excludeAdapterName);

        bool IsFree(string cidr)
        {
            if (rejectedCidrs is not null && rejectedCidrs.Contains(cidr))
            {
                return false;
            }

            if (!TryParseIpv6Cidr(cidr, out _, out _, out var start, out var end))
            {
                return false;
            }

            foreach (var range in occupied)
            {
                if (start <= range.End && end >= range.Start)
                {
                    return false;
                }
            }

            return true;
        }

        if (IsFree(effective))
        {
            return effective;
        }

        foreach (var ulaPrefix in new[] { "fdfe:dcba:9876", "fdfd:746f:7276", "fdfa:546f:7256" })
        {
            for (var subnet = 1; subnet <= 255; subnet++)
            {
                var candidate = $"{ulaPrefix}:{subnet:x}::1/126";
                if (IsFree(candidate))
                {
                    Log($"TUN IPv6 '{effective}' was unavailable; selected conflict-free '{candidate}'", isRun: IsLogEnabled);
                    return candidate;
                }
            }
        }

        throw new IOException("No conflict-free IPv6 ULA /126 subnet was available on this machine for the TUN adapter.");
    }

    /// <summary>
    /// Selects a free Wintun adapter name when a previous driver instance left the configured name
    /// wedged in the kernel.
    /// </summary>
    public static string SelectFallbackInterfaceName(string preferredName, IReadOnlySet<string> rejectedNames)
    {
        var baseName = string.IsNullOrWhiteSpace(preferredName) ? Config.SettingDefinitions.Defaults.TunInterfaceName : preferredName.Trim();
        var existingNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                existingNames.Add(nic.Name);
            }
        }
        catch
        {
            // Fall through to deterministic numbering.
        }

        for (var suffix = 2; suffix <= 64; suffix++)
        {
            var candidate = $"{baseName}{suffix}";
            if (!rejectedNames.Contains(candidate) && !existingNames.Contains(candidate))
            {
                return candidate;
            }
        }

        for (var attempt = 0; attempt < 16; attempt++)
        {
            var randomCandidate = $"{baseName}_{System.Security.Cryptography.RandomNumberGenerator.GetHexString(4)}";
            if (!rejectedNames.Contains(randomCandidate) && !existingNames.Contains(randomCandidate))
            {
                return randomCandidate;
            }
        }

        throw new IOException($"Could not select an unused Wintun interface name based on '{baseName}'.");
    }

    public static bool TryParseIpv6Cidr(string cidr, out UInt128 hostAddress, out int prefixLength, out UInt128 networkStart, out UInt128 networkEnd)
    {
        hostAddress = 0;
        prefixLength = 0;
        networkStart = 0;
        networkEnd = 0;

        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        var parts = cidr.Trim().Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2 ||
            !IPAddress.TryParse(parts[0].Trim('[', ']'), out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetworkV6 ||
            !int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out prefixLength) ||
            prefixLength is < 1 or > 128)
        {
            return false;
        }

        hostAddress = ToUInt128(ip);
        (networkStart, networkEnd) = ComputeRangeV6(hostAddress, prefixLength);
        return true;
    }

    public static bool IsValidTunIpv4HostCidr(string? cidr, out uint hostAddress, out int prefixLength, out uint networkStart, out uint networkEnd)
    {
        hostAddress = 0;
        prefixLength = 0;
        networkStart = 0;
        networkEnd = 0;

        if (!TryParseIpv4Cidr(cidr ?? string.Empty, out hostAddress, out prefixLength, out networkStart, out networkEnd))
        {
            return false;
        }

        // Reject network and broadcast addresses on standard point-to-point/subnet prefixes (<= /30).
        if (prefixLength <= 30 && (hostAddress == networkStart || hostAddress == networkEnd))
        {
            return false;
        }

        foreach (var block in ReservedNonTunIpv4Blocks)
        {
            if (TryParseIpv4Cidr(block, out _, out _, out var rStart, out var rEnd) &&
                networkStart <= rEnd && networkEnd >= rStart)
            {
                return false;
            }
        }

        return true;
    }

    public static bool TryParseIpv4Cidr(string cidr, out uint hostAddress, out int prefixLength, out uint networkStart, out uint networkEnd)
    {
        hostAddress = 0;
        prefixLength = 0;
        networkStart = 0;
        networkEnd = 0;

        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        var parts = cidr.Trim().Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2 ||
            !TryParseStrictDottedIpv4(parts[0], out var ip) ||
            !int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out prefixLength) ||
            prefixLength is < 1 or > 32)
        {
            return false;
        }

        hostAddress = ToUInt32(ip);
        (networkStart, networkEnd) = ComputeRange(hostAddress, prefixLength);
        return true;
    }

    private static bool TryParseStrictDottedIpv4(string text, out IPAddress address)
    {
        address = IPAddress.None;
        var octets = text.Trim().Split('.');
        if (octets.Length != 4)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        for (var i = 0; i < 4; i++)
        {
            if (octets[i].Length == 0 ||
                (octets[i].Length > 1 && octets[i][0] == '0') ||
                !byte.TryParse(octets[i], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out bytes[i]))
            {
                return false;
            }
        }

        address = new IPAddress(bytes);
        return true;
    }

    private static IEnumerable<string> EnumerateCandidateTunIpv4Cidrs()
    {
        // Search across distinct RFC 1918 /16 blocks first (keeping identical PrivateRanges behaviour
        // when AllowLan is enabled), then 10.x high blocks, then RFC 6598 CGNAT 100.64.0.0/10.
        for (var second = 19; second <= 31; second++)
        {
            for (var third = 240; third <= 254; third += 2)
            {
                yield return $"172.{second}.{third}.1/30";
            }
        }

        for (var second = 16; second <= 18; second++)
        {
            for (var third = 240; third <= 254; third += 2)
            {
                yield return $"172.{second}.{third}.1/30";
            }
        }

        for (var second = 247; second <= 254; second++)
        {
            for (var third = 240; third <= 254; third += 2)
            {
                yield return $"10.{second}.{third}.1/30";
            }
        }

        for (var third = 240; third <= 254; third += 2)
        {
            yield return $"192.168.{third}.1/30";
        }

        for (var second = 16; second <= 31; second++)
        {
            for (var third = 2; third < 240; third += 4)
            {
                yield return $"172.{second}.{third}.1/30";
            }
        }

        for (var second = 200; second <= 246; second++)
        {
            for (var third = 240; third <= 254; third += 2)
            {
                yield return $"10.{second}.{third}.1/30";
            }
        }

        for (var second = 100; second <= 127; second++)
        {
            for (var third = 240; third <= 254; third += 2)
            {
                yield return $"100.{second}.{third}.1/30";
            }
        }

        for (var second = 64; second < 100; second++)
        {
            for (var third = 240; third <= 254; third += 2)
            {
                yield return $"100.{second}.{third}.1/30";
            }
        }
    }

    private static OccupiedIpv4Range? FindOverlap(uint start, uint end, IReadOnlyList<OccupiedIpv4Range> occupied)
    {
        foreach (var range in occupied)
        {
            if (start <= range.End && end >= range.Start)
            {
                return range;
            }
        }

        return null;
    }

    private static uint ToUInt32(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    private static int MaskToPrefixLength(IPAddress? mask)
    {
        if (mask is null || mask.AddressFamily != AddressFamily.InterNetwork)
        {
            return 32;
        }

        var bits = ToUInt32(mask);
        return bits == 0 ? 32 : System.Numerics.BitOperations.PopCount(bits);
    }

    private static (uint Start, uint End) ComputeRange(uint address, int prefixLength)
    {
        if (prefixLength >= 32)
        {
            return (address, address);
        }

        var mask = prefixLength <= 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        var start = address & mask;
        var end = start | ~mask;
        return (start, end);
    }

    private static IPAddress FromUInt32(uint value) =>
        new([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);

    private static UInt128 ToUInt128(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        UInt128 result = 0;
        for (var i = 0; i < 16; i++)
        {
            result = (result << 8) | bytes[i];
        }

        return result;
    }

    private static (UInt128 Start, UInt128 End) ComputeRangeV6(UInt128 address, int prefixLength)
    {
        if (prefixLength >= 128)
        {
            return (address, address);
        }

        var mask = prefixLength <= 0 ? UInt128.Zero : UInt128.MaxValue << (128 - prefixLength);
        var start = address & mask;
        var end = start | ~mask;
        return (start, end);
    }

    /// <summary>Name of the physical/tethered interface that currently owns the default route.</summary>
    public static string? GetDefaultInterfaceName(
        string? excludeAdapterName = null,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();

            // Ask the Windows IPv4 and IPv6 routing tables directly which interface carries traffic to the
            // primary DoH IP, so multi-adapter and IPv6-only machines never pick a higher-metric secondary adapter.
            if (GetBestInterface(GetProbeDestinationIpv4NetworkOrder(), out var bestIndex) == 0 &&
                TryFindMatchingInterfaceName(interfaces, bestIndex, isIpv6: false, excludeAdapterName, additionalExcludedNames) is { } bestV4Name)
            {
                return bestV4Name;
            }

            if (TryGetBestIpv6InterfaceIndex(out var bestV6Index) &&
                TryFindMatchingInterfaceName(interfaces, bestV6Index, isIpv6: true, excludeAdapterName, additionalExcludedNames) is { } bestV6Name)
            {
                return bestV6Name;
            }

            string? bestIpv4GatewayNic = null;
            var bestIpv4Index = int.MaxValue;
            string? fallback = null;
            var bestFallbackIndex = int.MaxValue;

            foreach (var nic in interfaces)
            {
                try
                {
                    if (nic.OperationalStatus != OperationalStatus.Up ||
                        nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                        IsExcludedAdapter(nic.Name, excludeAdapterName, additionalExcludedNames))
                    {
                        continue;
                    }

                    var properties = nic.GetIPProperties();
                    var candidateIndex = TryGetInterfaceIndex(properties);
                    foreach (var gateway in properties.GatewayAddresses)
                    {
                        if (gateway.Address.AddressFamily == AddressFamily.InterNetwork &&
                            !gateway.Address.Equals(IPAddress.Any) &&
                            candidateIndex < bestIpv4Index)
                        {
                            bestIpv4Index = candidateIndex;
                            bestIpv4GatewayNic = nic.Name;
                        }

                        if (gateway.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                            !gateway.Address.Equals(IPAddress.IPv6Any) &&
                            candidateIndex < bestFallbackIndex)
                        {
                            bestFallbackIndex = candidateIndex;
                            fallback = nic.Name;
                        }
                    }

                    if (IsPointToPointLink(nic.NetworkInterfaceType) &&
                        properties.UnicastAddresses.Any(u =>
                            u.Address.AddressFamily == AddressFamily.InterNetwork || IsGlobalUnicastIpv6(u.Address)) &&
                        candidateIndex < bestFallbackIndex)
                    {
                        bestFallbackIndex = candidateIndex;
                        fallback = nic.Name;
                    }
                }
                catch
                {
                    continue;
                }
            }

            return bestIpv4GatewayNic ?? fallback;
        }
        catch (Exception ex)
        {
            Log("Could not determine the default interface", ex, isRun: IsLogEnabled);
        }

        return null;
    }

    private static string? TryFindMatchingInterfaceName(
        NetworkInterface[] interfaces,
        uint targetIndex,
        bool isIpv6,
        string? excludeAdapterName,
        IReadOnlySet<string>? additionalExcludedNames)
    {
        foreach (var nic in interfaces)
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                IsExcludedAdapter(nic.Name, excludeAdapterName, additionalExcludedNames))
            {
                continue;
            }

            try
            {
                var props = nic.GetIPProperties();
                var idx = isIpv6 ? (uint)props.GetIPv6Properties().Index : (uint)props.GetIPv4Properties().Index;
                if (idx == targetIndex)
                {
                    return nic.Name;
                }
            }
            catch (NetworkInformationException)
            {
                // Adapter does not expose the requested IP family.
            }
        }

        return null;
    }

    private static int TryGetInterfaceIndex(IPInterfaceProperties properties)
    {
        try { return properties.GetIPv4Properties().Index; } catch { }
        try { return properties.GetIPv6Properties().Index; } catch { }
        return int.MaxValue - 1;
    }

    private static bool TryGetBestIpv6InterfaceIndex(out uint bestIfIndex)
    {
        bestIfIndex = 0;
        foreach (var resolver in EncryptedDns.ResolverAddresses)
        {
            if (!IPAddress.TryParse(resolver, out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6)
            {
                continue;
            }

            // SOCKADDR_IN6 layout (28 bytes): sin6_family=AF_INET6(23), sin6_port=443, sin6_flowinfo=0, sin6_addr(16), sin6_scope_id=0
            var sockAddrIn6 = new byte[28];
            sockAddrIn6[0] = 23; // AF_INET6 little-endian
            sockAddrIn6[2] = 0x01;
            sockAddrIn6[3] = 0xBB;
            Buffer.BlockCopy(ip.GetAddressBytes(), 0, sockAddrIn6, 8, 16);
            return GetBestInterfaceEx(sockAddrIn6, out bestIfIndex) == 0;
        }

        return false;
    }

    /// <summary>Reserves a free loopback TCP+UDP port while avoiding active wildcard/loopback listeners and already-chosen session ports.</summary>
    public static int FindFreeTcpPort(int preferred, IReadOnlySet<int>? excludedPorts = null)
    {
        if (preferred > 0 && (excludedPorts is null || !excludedPorts.Contains(preferred)) && IsPortFreeForTor(preferred))
        {
            return preferred;
        }

        for (var attempt = 0; attempt < 24; attempt++)
        {
            int port;
            using (var listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Server.ExclusiveAddressUse = true;
                listener.Start();
                port = ((IPEndPoint)listener.LocalEndpoint).Port;
                listener.Stop();
            }

            if ((excludedPorts is null || !excludedPorts.Contains(port)) && IsPortFreeForTor(port))
            {
                return port;
            }
        }

        throw new IOException("Could not allocate a conflict-free local TCP/UDP port for Tor.");
    }

    public static bool IsPortFreeForTor(int port)
    {
        if (port is <= 0 or > 65535)
        {
            return false;
        }

        try
        {
            var ipProps = IPGlobalProperties.GetIPGlobalProperties();
            foreach (var tcp in ipProps.GetActiveTcpListeners())
            {
                if (tcp.Port == port && (IPAddress.IsLoopback(tcp.Address) || tcp.Address.Equals(IPAddress.Any) || tcp.Address.Equals(IPAddress.IPv6Any)))
                {
                    return false;
                }
            }

            foreach (var udp in ipProps.GetActiveUdpListeners())
            {
                if (udp.Port == port && (IPAddress.IsLoopback(udp.Address) || udp.Address.Equals(IPAddress.Any) || udp.Address.Equals(IPAddress.IPv6Any)))
                {
                    return false;
                }
            }
        }
        catch
        {
            // Fall through to direct socket bind checks below.
        }

        try
        {
            using var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Server.ExclusiveAddressUse = true;
            listener.Start();
            listener.Stop();
        }
        catch (SocketException)
        {
            return false;
        }

        // Tor binds the DNS port on UDP with the same number, so check both families.
        try
        {
            using var udp = new UdpClient();
            udp.Client.ExclusiveAddressUse = true;
            udp.Client.Bind(new IPEndPoint(IPAddress.Loopback, port));
        }
        catch (SocketException)
        {
            return false;
        }

        return true;
    }
}
