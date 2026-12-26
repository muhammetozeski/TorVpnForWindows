using TorVpnForWindows.Config;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Networking.WinSock;

namespace TorVpnForWindows.Core;

/// <summary>
/// Inspects Windows network adapters, routing tables, occupied IPv4/IPv6 subnets, and local loopback
/// ports before the Wintun adapter takes over the default route.
/// </summary>
[ShowInUISection(AdvancedSection.TunnelAndDns, Order = 22)]
public static class NetworkProbe
{
    const bool IsLogEnabled = true;
    const uint FallbackQuad9NetworkOrder = 0x09090909U;
    const int MaxPortAllocationAttempts = 24;
    const int MaxInterfaceSuffix = 64;
    const int MaxRandomInterfaceAttempts = 16;
    const int MinIpv4PrefixLength = 1;
    const int MaxIpv4PrefixLength = 32;
    const int MinIpv6PrefixLength = 1;
    const int MaxIpv6PrefixLength = 128;
    const int DefaultIpv6PrefixLength = 64;
    const int MinOnionPrefixLength = 8;
    const int MaxOnionPrefixLength = 16;
    const int MaxTunPointToPointPrefix = 30;
    const int MaxPortNumber = 65535;
    const int Ipv6ByteLength = 16;

    internal const string UnspecifiedIpv4Cidr = "0.0.0.0/8";
    internal const string LoopbackIpv4Cidr = "127.0.0.0/8";
    internal const string PrivateClassACidr = "10.0.0.0/8";
    internal const string PrivateClassBCidr = "172.16.0.0/12";
    internal const string PrivateClassCCidr = "192.168.0.0/16";
    internal const string LinkLocalIpv4Cidr = "169.254.0.0/16";
    internal const string MulticastIpv4Cidr = "224.0.0.0/4";
    internal const string ReservedClassECidr = "240.0.0.0/4";
    internal const string BroadcastIpv4Cidr = "255.255.255.255/32";
    internal const string UniqueLocalIpv6Cidr = "fc00::/7";
    internal const string LinkLocalIpv6Cidr = "fe80::/10";
    internal const string MulticastIpv6Cidr = "ff00::/8";

    /// <summary>Polling interval while waiting for a previous Wintun adapter to disappear before recreating it.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 50, Max = 5000, Order = 1)]
    public static TimeSpan AdapterGonePollInterval = TimeSpan.FromMilliseconds(500);

    static readonly string[] ReservedNonTunIpv4Blocks =
    [
        UnspecifiedIpv4Cidr, LoopbackIpv4Cidr, LinkLocalIpv4Cidr, MulticastIpv4Cidr, ReservedClassECidr
    ];

    static readonly string[] ProhibitedOnionIpv4Blocks =
    [
        UnspecifiedIpv4Cidr, PrivateClassACidr, LoopbackIpv4Cidr, LinkLocalIpv4Cidr,
        PrivateClassBCidr, PrivateClassCCidr, MulticastIpv4Cidr, ReservedClassECidr
    ];

    static readonly string[] CandidateUlaPrefixes = ["fdfe:dcba:9876", "fdfd:746f:7276", "fdfa:546f:7256"];

    /// <summary>Represents one occupied IPv4 subnet or host route claimed by an adapter or Tor range.</summary>
    /// <param name="Start">Inclusive start IPv4 address in host byte order.</param>
    /// <param name="End">Inclusive end IPv4 address in host byte order.</param>
    /// <param name="Owner">Adapter or component claiming the subnet.</param>
    /// <param name="Cidr">Canonical CIDR text.</param>
    public readonly record struct OccupiedIpv4Range(uint Start, uint End, string Owner, string Cidr);

    /// <summary>Represents one occupied IPv6 subnet claimed by an adapter.</summary>
    /// <param name="Start">Inclusive start IPv6 address as unsigned 128-bit integer.</param>
    /// <param name="End">Inclusive end IPv6 address as unsigned 128-bit integer.</param>
    /// <param name="Owner">Adapter claiming the subnet.</param>
    /// <param name="Cidr">Canonical CIDR text.</param>
    public readonly record struct OccupiedIpv6Range(UInt128 Start, UInt128 End, string Owner, string Cidr);

    #region Endpoint And Address Classification

    /// <summary>
    /// Splits a <c>[ipv6]:port</c> or <c>host:port</c> endpoint without misinterpreting bare unbracketed IPv6 literals.
    /// </summary>
    /// <param name="endpoint">Endpoint text to split.</param>
    /// <param name="host">Extracted host or unbracketed IP literal when successful.</param>
    /// <param name="port">Extracted TCP/UDP port in <c>1..65535</c> when successful.</param>
    /// <returns><c>true</c> when <paramref name="endpoint"/> parses cleanly.</returns>
    public static bool TrySplitHostPort(string? endpoint, out string host, out int port)
    {
        host = string.Empty;
        port = 0;

        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        string trimmed = endpoint.Trim();
        string portText;

        if (trimmed.StartsWith('['))
        {
            int closeBracket = trimmed.IndexOf(']');
            if (closeBracket <= 1 || closeBracket + 2 > trimmed.Length || trimmed[closeBracket + 1] != ':')
            {
                return false;
            }

            host = trimmed[1..closeBracket].Trim();
            portText = trimmed[(closeBracket + 2)..];
        }
        else
        {
            int firstColon = trimmed.IndexOf(':');
            int lastColon = trimmed.LastIndexOf(':');
            if (firstColon <= 0 || firstColon != lastColon || lastColon >= trimmed.Length - 1)
            {
                return false;
            }

            host = trimmed[..lastColon].Trim();
            portText = trimmed[(lastColon + 1)..];
        }

        if (host.Length == 0 ||
            !int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out port) ||
            port is < 1 or > MaxPortNumber)
        {
            host = string.Empty;
            port = 0;
            return false;
        }

        return true;
    }

    /// <summary>Determines whether <paramref name="address"/> is a globally routable IPv6 unicast address (excluding ULA/link-local).</summary>
    /// <param name="address">Candidate IP address.</param>
    /// <returns><c>true</c> when <paramref name="address"/> is a global unicast IPv6 address.</returns>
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
        byte firstByte = address.GetAddressBytes()[0];
        return (firstByte & 0xFE) != 0xFC;
    }

    /// <summary>
    /// Recognizes point-to-point cellular/PPP interface types (<c>PPP</c>, <c>IF_TYPE_WWANPP</c>,
    /// <c>IF_TYPE_WWANPP2</c>) which Windows often reports with an on-link <c>0.0.0.0</c> gateway.
    /// </summary>
    /// <param name="interfaceType">Adapter interface type.</param>
    /// <returns><c>true</c> for PPP and cellular WWAN point-to-point links.</returns>
    internal static bool IsPointToPointLink(NetworkInterfaceType interfaceType) =>
        interfaceType == NetworkInterfaceType.Ppp ||
        (uint)interfaceType == PInvoke.IF_TYPE_WWANPP ||
        (uint)interfaceType == PInvoke.IF_TYPE_WWANPP2;

    /// <summary>Converts a host-order 32-bit IPv4 integer into an <see cref="IPAddress"/>.</summary>
    /// <param name="value">IPv4 address in host byte order.</param>
    /// <returns>Corresponding IPv4 <see cref="IPAddress"/>.</returns>
    internal static IPAddress Ipv4FromUInt32(uint value) =>
        new([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);

    #endregion

    #region Upstream Interface And Adapter Probing

    /// <summary>
    /// Reads upstream DNS servers from active physical internet-carrying adapters, prioritizing the
    /// Windows kernel-selected default-route interface.
    /// </summary>
    /// <param name="excludeAdapterName">Primary tunnel adapter name to ignore.</param>
    /// <param name="additionalExcludedNames">Additional fallback tunnel adapter names to ignore.</param>
    /// <returns>Ordered IPv4/IPv6 upstream DNS server literals, falling back to the primary configured DoH IP.</returns>
    public static IReadOnlyList<string> GetUpstreamDnsServers(
        string? excludeAdapterName = null,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        List<string> result = [];

        try
        {
            NetworkInterface[] allAdapters = NetworkInterface.GetAllNetworkInterfaces();
            uint? bestInterfaceIndex =
                PInvoke.GetBestInterface(GetProbeDestinationIpv4NetworkOrder(), out uint queriedIndex) == (uint)WIN32_ERROR.NO_ERROR
                    ? queriedIndex
                    : null;

            IEnumerable<NetworkInterface> orderedAdapters = allAdapters.OrderByDescending(adapter =>
            {
                if (bestInterfaceIndex is null)
                {
                    return false;
                }

                try
                {
                    return (uint)adapter.GetIPProperties().GetIPv4Properties().Index == bestInterfaceIndex.Value;
                }
                catch
                {
                    return false;
                }
            });

            List<string> ipv4Servers = [];
            List<string> ipv6Servers = [];
            bool allowGlobalIpv6 = HasGlobalIpv6(excludeAdapterName, additionalExcludedNames);

            foreach (NetworkInterface adapter in orderedAdapters)
            {
                if (adapter.OperationalStatus != OperationalStatus.Up ||
                    adapter.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                    IsExcludedAdapter(adapter.Name, excludeAdapterName, additionalExcludedNames))
                {
                    continue;
                }

                IPInterfaceProperties properties;
                try
                {
                    properties = adapter.GetIPProperties();
                }
                catch
                {
                    continue;
                }

                bool hasRealGateway = properties.GatewayAddresses.Any(static gateway =>
                    (gateway.Address.AddressFamily == AddressFamily.InterNetwork && !gateway.Address.Equals(IPAddress.Any)) ||
                    (gateway.Address.AddressFamily == AddressFamily.InterNetworkV6 && !gateway.Address.Equals(IPAddress.IPv6Any)));

                if (!hasRealGateway && !IsPointToPointLink(adapter.NetworkInterfaceType))
                {
                    continue;
                }

                foreach (IPAddress dnsAddress in properties.DnsAddresses)
                {
                    if (dnsAddress.AddressFamily == AddressFamily.InterNetwork)
                    {
                        if (IPAddress.IsLoopback(dnsAddress) || dnsAddress.Equals(IPAddress.Any))
                        {
                            continue;
                        }

                        string text = dnsAddress.ToString();
                        if (!ipv4Servers.Contains(text, StringComparer.Ordinal))
                        {
                            ipv4Servers.Add(text);
                        }
                    }
                    else if (allowGlobalIpv6 && IsGlobalUnicastIpv6(dnsAddress) && dnsAddress.ScopeId == 0)
                    {
                        string text = dnsAddress.ToString();
                        if (!ipv6Servers.Contains(text, StringComparer.OrdinalIgnoreCase))
                        {
                            ipv6Servers.Add(text);
                        }
                    }
                }
            }

            result.AddRange(ipv4Servers);
            result.AddRange(ipv6Servers);
        }
        catch (Exception exception)
        {
            Log("Could not read upstream DNS servers", exception, isRun: IsLogEnabled);
        }

        if (result.Count == 0)
        {
            string fallbackResolver = EncryptedDns.ResolverAddresses.FirstOrDefault(static resolver =>
                IPAddress.TryParse(resolver, out IPAddress? parsed) &&
                parsed.AddressFamily == AddressFamily.InterNetwork) ?? EncryptedDns.PrimaryQuad9Ipv4;
            Log($"No upstream DNS server detected, falling back to {fallbackResolver}", isRun: IsLogEnabled);
            result.Add(fallbackResolver);
        }

        return result;
    }

    /// <summary>Checks whether any active internet-carrying physical adapter has IPv6 bound.</summary>
    /// <param name="excludeAdapterName">Primary tunnel adapter name to ignore.</param>
    /// <param name="additionalExcludedNames">Additional tunnel adapter names to ignore.</param>
    /// <returns><c>true</c> when at least one gateway/PPP adapter has an IPv6 unicast address.</returns>
    public static bool HasUsableIpv6(
        string? excludeAdapterName = null,
        IReadOnlySet<string>? additionalExcludedNames = null) =>
        ProbePhysicalIpv6(excludeAdapterName, requireGlobalRoute: false, additionalExcludedNames);

    /// <summary>Checks whether any active physical adapter has global IPv6 connectivity (gateway/PPP plus global unicast).</summary>
    /// <param name="excludeAdapterName">Primary tunnel adapter name to ignore.</param>
    /// <param name="additionalExcludedNames">Additional tunnel adapter names to ignore.</param>
    /// <returns><c>true</c> when direct IPv6 egress is globally routable.</returns>
    public static bool HasGlobalIpv6(
        string? excludeAdapterName = null,
        IReadOnlySet<string>? additionalExcludedNames = null) =>
        ProbePhysicalIpv6(excludeAdapterName, requireGlobalRoute: true, additionalExcludedNames);

    /// <summary>Waits until a previously active Wintun adapter with <paramref name="name"/> leaves <see cref="OperationalStatus.Up"/>.</summary>
    /// <param name="name">Adapter name to wait on.</param>
    /// <param name="timeout">Maximum wait duration.</param>
    /// <param name="cancellationToken">Cancellation token aborting the wait.</param>
    /// <returns><c>true</c> if the adapter disappeared before <paramref name="timeout"/>; otherwise <c>false</c>.</returns>
    public static async Task<bool> WaitForAdapterGoneAsync(
        string name,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        bool reportedWaiting = false;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!AdapterExists(name))
            {
                if (reportedWaiting)
                {
                    Log($"The previous {name} adapter is gone", isRun: IsLogEnabled);
                }

                return true;
            }

            if (!reportedWaiting)
            {
                Log($"An adapter named {name} is still present from a previous session; waiting for it to go", isRun: IsLogEnabled);
                reportedWaiting = true;
            }

            await Task.Delay(AdapterGonePollInterval, cancellationToken).ConfigureAwait(false);
        }

        return false;
    }

    /// <summary>Returns the Windows interface index of the named adapter, or <c>null</c> when absent.</summary>
    /// <param name="name">Adapter name to look up.</param>
    /// <returns>Interface index, or <c>null</c> if not found.</returns>
    public static int? GetInterfaceIndex(string name)
    {
        try
        {
            IEnumerable<NetworkInterface> matching = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(static adapter => adapter.OperationalStatus == OperationalStatus.Up);

            foreach (NetworkInterface adapter in matching)
            {
                try
                {
                    IPInterfaceProperties properties = adapter.GetIPProperties();
                    try
                    {
                        return properties.GetIPv4Properties().Index;
                    }
                    catch (NetworkInformationException)
                    {
                        return properties.GetIPv6Properties().Index;
                    }
                }
                catch
                {
                    continue;
                }
            }
        }
        catch (Exception exception)
        {
            Log($"Could not read the interface index of {name}", exception, isRun: IsLogEnabled);
        }

        return null;
    }

    /// <summary>
    /// Determines whether an adapter named <paramref name="name"/> is present and currently
    /// <see cref="OperationalStatus.Up"/> (ignoring dormant Wintun device nodes left in Down state).
    /// </summary>
    /// <param name="name">Adapter name to inspect.</param>
    /// <returns><c>true</c> when an active Up adapter with that name exists.</returns>
    public static bool AdapterExists(string name)
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(adapter =>
                adapter.OperationalStatus == OperationalStatus.Up &&
                adapter.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception exception)
        {
            Log($"Could not check whether the adapter {name} exists", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>
    /// Verifies that the named adapter is both <see cref="OperationalStatus.Up"/> and already bound
    /// to the host IPv4 address specified by <paramref name="expectedIpv4Cidr"/>.
    /// </summary>
    /// <param name="name">Adapter name to check.</param>
    /// <param name="expectedIpv4Cidr">Expected IPv4 host CIDR assigned to the TUN adapter.</param>
    /// <returns><c>true</c> when the adapter is up and holds the expected IPv4 address.</returns>
    public static bool AdapterHasIpv4Address(string name, string expectedIpv4Cidr)
    {
        if (!TryParseIpv4Cidr(expectedIpv4Cidr, out uint expectedHost, out _, out _, out _))
        {
            return AdapterExists(name);
        }

        try
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up ||
                    !adapter.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation unicast in adapter.GetIPProperties().UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily == AddressFamily.InterNetwork &&
                        ToUInt32(unicast.Address) == expectedHost)
                    {
                        return true;
                    }
                }
            }
        }
        catch (Exception exception)
        {
            Log($"Could not verify the IPv4 address on adapter {name}", exception, isRun: IsLogEnabled);
        }

        return false;
    }

    /// <summary>Returns the name of the active physical/tethered interface carrying the default route.</summary>
    /// <param name="excludeAdapterName">Primary tunnel adapter name to ignore.</param>
    /// <param name="additionalExcludedNames">Additional tunnel adapter names to ignore.</param>
    /// <returns>Default egress interface name, or <c>null</c> when none can be determined.</returns>
    public static string? GetDefaultInterfaceName(
        string? excludeAdapterName = null,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        try
        {
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();

            if (PInvoke.GetBestInterface(GetProbeDestinationIpv4NetworkOrder(), out uint bestIpv4Index) == (uint)WIN32_ERROR.NO_ERROR &&
                TryFindMatchingInterfaceName(interfaces, bestIpv4Index, isIpv6: false, excludeAdapterName, additionalExcludedNames) is { } bestIpv4Name)
            {
                return bestIpv4Name;
            }

            if (TryGetBestIpv6InterfaceIndex(out uint bestIpv6Index) &&
                TryFindMatchingInterfaceName(interfaces, bestIpv6Index, isIpv6: true, excludeAdapterName, additionalExcludedNames) is { } bestIpv6Name)
            {
                return bestIpv6Name;
            }

            string? bestIpv4GatewayAdapter = null;
            int bestIpv4GatewayIndex = int.MaxValue;
            string? fallbackAdapter = null;
            int bestFallbackIndex = int.MaxValue;

            foreach (NetworkInterface adapter in interfaces)
            {
                try
                {
                    if (adapter.OperationalStatus != OperationalStatus.Up ||
                        adapter.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                        IsExcludedAdapter(adapter.Name, excludeAdapterName, additionalExcludedNames))
                    {
                        continue;
                    }

                    IPInterfaceProperties properties = adapter.GetIPProperties();
                    int candidateIndex = TryGetInterfaceIndex(properties);
                    foreach (GatewayIPAddressInformation gateway in properties.GatewayAddresses)
                    {
                        if (gateway.Address.AddressFamily == AddressFamily.InterNetwork &&
                            !gateway.Address.Equals(IPAddress.Any) &&
                            candidateIndex < bestIpv4GatewayIndex)
                        {
                            bestIpv4GatewayIndex = candidateIndex;
                            bestIpv4GatewayAdapter = adapter.Name;
                        }

                        if (gateway.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                            !gateway.Address.Equals(IPAddress.IPv6Any) &&
                            candidateIndex < bestFallbackIndex)
                        {
                            bestFallbackIndex = candidateIndex;
                            fallbackAdapter = adapter.Name;
                        }
                    }

                    if (IsPointToPointLink(adapter.NetworkInterfaceType) &&
                        properties.UnicastAddresses.Any(static unicast =>
                            unicast.Address.AddressFamily == AddressFamily.InterNetwork || IsGlobalUnicastIpv6(unicast.Address)) &&
                        candidateIndex < bestFallbackIndex)
                    {
                        bestFallbackIndex = candidateIndex;
                        fallbackAdapter = adapter.Name;
                    }
                }
                catch
                {
                    continue;
                }
            }

            return bestIpv4GatewayAdapter ?? fallbackAdapter;
        }
        catch (Exception exception)
        {
            Log("Could not determine the default interface", exception, isRun: IsLogEnabled);
        }

        return null;
    }

    #endregion

    #region Conflict-Free Subnet And Interface Selection

    /// <summary>Collects every IPv4 subnet and gateway currently claimed on the machine across Up and Down adapters.</summary>
    /// <param name="excludeAdapterName">Primary tunnel adapter name to omit.</param>
    /// <param name="includeOnionMapRange">Whether to reserve Tor's virtual onion range as occupied.</param>
    /// <param name="activeOnionMapRange">Optional session onion CIDR overriding <see cref="SessionEndpoints.OnionMapRange"/>.</param>
    /// <param name="additionalExcludedNames">Additional tunnel adapter names to omit.</param>
    /// <returns>Occupied IPv4 address ranges.</returns>
    public static IReadOnlyList<OccupiedIpv4Range> GetOccupiedIpv4Subnets(
        string? excludeAdapterName = null,
        bool includeOnionMapRange = true,
        string? activeOnionMapRange = null,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        List<OccupiedIpv4Range> ranges = [];

        if (includeOnionMapRange)
        {
            string onionCidr = string.IsNullOrWhiteSpace(activeOnionMapRange)
                ? SessionEndpoints.OnionMapRange
                : activeOnionMapRange;
            if (TryParseIpv4Cidr(onionCidr, out _, out _, out uint onionStart, out uint onionEnd))
            {
                ranges.Add(new OccupiedIpv4Range(onionStart, onionEnd, "Tor OnionMapRange", onionCidr));
            }
        }

        try
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (IsExcludedAdapter(adapter.Name, excludeAdapterName, additionalExcludedNames))
                {
                    continue;
                }

                IPInterfaceProperties properties;
                try
                {
                    properties = adapter.GetIPProperties();
                }
                catch
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation unicast in properties.UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork)
                    {
                        continue;
                    }

                    uint addressValue = ToUInt32(unicast.Address);
                    int prefixLength = unicast.PrefixLength is > 0 and <= MaxIpv4PrefixLength
                        ? unicast.PrefixLength
                        : MaskToPrefixLength(unicast.IPv4Mask);
                    (uint start, uint end) = ComputeRange(addressValue, prefixLength);
                    ranges.Add(new OccupiedIpv4Range(start, end, adapter.Name, $"{unicast.Address}/{prefixLength}"));
                }

                foreach (GatewayIPAddressInformation gateway in properties.GatewayAddresses)
                {
                    if (gateway.Address.AddressFamily != AddressFamily.InterNetwork ||
                        gateway.Address.Equals(IPAddress.Any))
                    {
                        continue;
                    }

                    uint gatewayValue = ToUInt32(gateway.Address);
                    ranges.Add(new OccupiedIpv4Range(gatewayValue, gatewayValue, $"{adapter.Name} gateway", $"{gateway.Address}/32"));
                }
            }
        }
        catch (Exception exception)
        {
            Log("Could not enumerate existing IPv4 subnets for conflict checking", exception, isRun: IsLogEnabled);
        }

        return ranges;
    }

    /// <summary>
    /// Selects a conflict-free non-RFC1918 IPv4 CIDR (<c>/8../16</c>) for Tor's <c>VirtualAddrNetworkIPv4</c>
    /// so <c>AllowLan</c> exclusions never steal <c>.onion</c> traffic.
    /// </summary>
    /// <param name="preferredRange">Preferred CIDR configured by the user or defaults.</param>
    /// <param name="excludeAdapterName">Tunnel adapter name excluded from local subnet scanning.</param>
    /// <param name="occupiedOverride">Optional pre-built occupied range list for deterministic testing.</param>
    /// <returns>Valid, non-overlapping IPv4 CIDR for <c>.onion</c> mapping.</returns>
    public static string SelectConflictFreeOnionMapRange(
        string? preferredRange,
        string? excludeAdapterName = null,
        IReadOnlyList<OccupiedIpv4Range>? occupiedOverride = null)
    {
        IReadOnlyList<OccupiedIpv4Range> adapterOccupied =
            occupiedOverride ?? GetOccupiedIpv4Subnets(excludeAdapterName, includeOnionMapRange: false);
        List<OccupiedIpv4Range> prohibited = BuildProhibitedOnionRanges(adapterOccupied);

        string effectivePreferred = string.IsNullOrWhiteSpace(preferredRange)
            ? SessionEndpoints.DefaultOnionMapRange
            : preferredRange.Trim();

        if (TryParseOnionRangeBounds(effectivePreferred, out int preferredPrefixLength, out uint preferredStart, out uint preferredEnd) &&
            FindOverlap(preferredStart, preferredEnd, prohibited) is null)
        {
            return $"{Ipv4FromUInt32(preferredStart)}/{preferredPrefixLength}";
        }

        foreach (string candidate in EnumerateCandidateOnionMapRanges())
        {
            if (TryParseOnionRangeBounds(candidate, out int candidatePrefixLength, out uint candidateStart, out uint candidateEnd) &&
                FindOverlap(candidateStart, candidateEnd, prohibited) is null)
            {
                Log($"Tor OnionMapRange '{effectivePreferred}' was unavailable or conflicted with a local network; selected '{candidate}'", isRun: IsLogEnabled);
                return candidate;
            }
        }

        Log($"Every candidate Tor OnionMapRange conflicted with local networks; falling back to '{SessionEndpoints.DefaultOnionMapRange}'", isRun: IsLogEnabled);
        return SessionEndpoints.DefaultOnionMapRange;
    }

    /// <summary>Validates that <paramref name="cidr"/> is a legal <c>/8../16</c> block outside private/reserved space.</summary>
    /// <param name="cidr">Candidate CIDR string.</param>
    /// <param name="prefixLength">Parsed prefix length when valid.</param>
    /// <param name="networkStart">Inclusive start address when valid.</param>
    /// <param name="networkEnd">Inclusive end address when valid.</param>
    /// <returns><c>true</c> when suitable for Tor's virtual onion address pool.</returns>
    public static bool IsValidOnionMapRange(
        string? cidr,
        out int prefixLength,
        out uint networkStart,
        out uint networkEnd)
    {
        if (!TryParseOnionRangeBounds(cidr, out prefixLength, out networkStart, out networkEnd))
        {
            return false;
        }

        List<OccupiedIpv4Range> prohibited = BuildProhibitedOnionRanges([]);
        return FindOverlap(networkStart, networkEnd, prohibited) is null;
    }

    /// <summary>
    /// Returns <paramref name="preferredCidr"/> when free of conflicts, or selects the first free
    /// private/CGNAT <c>/30</c> subnet for the Wintun adapter.
    /// </summary>
    /// <param name="preferredCidr">Preferred TUN IPv4 host CIDR.</param>
    /// <param name="excludeAdapterName">Tunnel adapter name to exclude from occupied scans.</param>
    /// <param name="rejectedCidrs">Subnets already rejected by Wintun during this startup sequence.</param>
    /// <param name="occupiedOverride">Optional occupied range list for deterministic testing.</param>
    /// <param name="activeOnionMapRange">Active Tor onion mapping range to avoid.</param>
    /// <returns>Conflict-free IPv4 host CIDR.</returns>
    public static string SelectConflictFreeTunIpv4Cidr(
        string preferredCidr,
        string? excludeAdapterName = null,
        IReadOnlySet<string>? rejectedCidrs = null,
        IReadOnlyList<OccupiedIpv4Range>? occupiedOverride = null,
        string? activeOnionMapRange = null)
    {
        IReadOnlyList<OccupiedIpv4Range> occupied = occupiedOverride ?? GetOccupiedIpv4Subnets(
            excludeAdapterName,
            includeOnionMapRange: true,
            activeOnionMapRange: activeOnionMapRange);
        string effectivePreferred = string.IsNullOrWhiteSpace(preferredCidr)
            ? SingBoxConfigBuilder.DefaultTunIpv4
            : preferredCidr.Trim();

        if (IsValidTunIpv4HostCidr(effectivePreferred, out _, out _, out uint preferredStart, out uint preferredEnd) &&
            (rejectedCidrs is null || !rejectedCidrs.Contains(effectivePreferred)) &&
            FindOverlap(preferredStart, preferredEnd, occupied) is null)
        {
            return effectivePreferred;
        }

        OccupiedIpv4Range? preferredConflict =
            IsValidTunIpv4HostCidr(effectivePreferred, out _, out _, out uint conflictStart, out uint conflictEnd)
                ? FindOverlap(conflictStart, conflictEnd, occupied)
                : null;

        foreach (string candidate in EnumerateCandidateTunIpv4Cidrs())
        {
            if (rejectedCidrs is not null && rejectedCidrs.Contains(candidate))
            {
                continue;
            }

            if (!TryParseIpv4Cidr(candidate, out _, out _, out uint candidateStart, out uint candidateEnd))
            {
                continue;
            }

            if (FindOverlap(candidateStart, candidateEnd, occupied) is null)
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

    /// <summary>Collects every IPv6 unicast prefix currently claimed across Windows network adapters.</summary>
    /// <param name="excludeAdapterName">Primary tunnel adapter name to exclude.</param>
    /// <param name="additionalExcludedNames">Additional tunnel adapter names to exclude.</param>
    /// <returns>Occupied IPv6 address ranges.</returns>
    public static IReadOnlyList<OccupiedIpv6Range> GetOccupiedIpv6Subnets(
        string? excludeAdapterName = null,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        List<OccupiedIpv6Range> ranges = [];

        try
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (IsExcludedAdapter(adapter.Name, excludeAdapterName, additionalExcludedNames))
                {
                    continue;
                }

                try
                {
                    foreach (UnicastIPAddressInformation unicast in adapter.GetIPProperties().UnicastAddresses)
                    {
                        if (unicast.Address.AddressFamily != AddressFamily.InterNetworkV6)
                        {
                            continue;
                        }

                        UInt128 addressValue = ToUInt128(unicast.Address);
                        int prefixLength = unicast.PrefixLength is > 0 and <= MaxIpv6PrefixLength
                            ? unicast.PrefixLength
                            : DefaultIpv6PrefixLength;
                        (UInt128 start, UInt128 end) = ComputeRangeV6(addressValue, prefixLength);
                        ranges.Add(new OccupiedIpv6Range(start, end, adapter.Name, $"{unicast.Address}/{prefixLength}"));
                    }
                }
                catch
                {
                    // Skip adapters tearing down concurrently.
                }
            }
        }
        catch (Exception exception)
        {
            Log("Could not enumerate existing IPv6 subnets for conflict checking", exception, isRun: IsLogEnabled);
        }

        return ranges;
    }

    /// <summary>Returns <paramref name="preferredCidr"/> when free, or selects an unused ULA <c>/126</c> subnet.</summary>
    /// <param name="preferredCidr">Preferred TUN IPv6 CIDR.</param>
    /// <param name="excludeAdapterName">Tunnel adapter name to exclude.</param>
    /// <param name="rejectedCidrs">Previously rejected IPv6 CIDRs.</param>
    /// <param name="occupiedOverride">Optional occupied IPv6 ranges for testing.</param>
    /// <returns>Conflict-free IPv6 ULA CIDR.</returns>
    public static string SelectConflictFreeTunIpv6Cidr(
        string preferredCidr,
        string? excludeAdapterName = null,
        IReadOnlySet<string>? rejectedCidrs = null,
        IReadOnlyList<OccupiedIpv6Range>? occupiedOverride = null)
    {
        string effectivePreferred = string.IsNullOrWhiteSpace(preferredCidr)
            ? SingBoxConfigBuilder.DefaultTunIpv6
            : preferredCidr.Trim();
        IReadOnlyList<OccupiedIpv6Range> occupied = occupiedOverride ?? GetOccupiedIpv6Subnets(excludeAdapterName);

        bool IsFree(string cidr)
        {
            if (rejectedCidrs is not null && rejectedCidrs.Contains(cidr))
            {
                return false;
            }

            if (!TryParseIpv6Cidr(cidr, out _, out _, out UInt128 start, out UInt128 end))
            {
                return false;
            }

            foreach (OccupiedIpv6Range range in occupied)
            {
                if (start <= range.End && end >= range.Start)
                {
                    return false;
                }
            }

            return true;
        }

        if (IsFree(effectivePreferred))
        {
            return effectivePreferred;
        }

        foreach (string ulaPrefix in CandidateUlaPrefixes)
        {
            for (int subnet = 1; subnet <= 255; subnet++)
            {
                string candidate = $"{ulaPrefix}:{subnet:x}::1/126";
                if (IsFree(candidate))
                {
                    Log($"TUN IPv6 '{effectivePreferred}' was unavailable; selected conflict-free '{candidate}'", isRun: IsLogEnabled);
                    return candidate;
                }
            }
        }

        throw new IOException("No conflict-free IPv6 ULA /126 subnet was available on this machine for the TUN adapter.");
    }

    /// <summary>Selects an unused Wintun interface name when a wedged driver instance still holds <paramref name="preferredName"/>.</summary>
    /// <param name="preferredName">Configured base adapter name.</param>
    /// <param name="rejectedNames">Names already rejected during this connection attempt.</param>
    /// <returns>Available Wintun interface name.</returns>
    public static string SelectFallbackInterfaceName(string preferredName, IReadOnlySet<string> rejectedNames)
    {
        string baseName = string.IsNullOrWhiteSpace(preferredName)
            ? SettingDefinitions.Defaults.TunInterfaceName
            : preferredName.Trim();
        var existingNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                existingNames.Add(adapter.Name);
            }
        }
        catch
        {
            // Fall through to deterministic numbering.
        }

        for (int suffix = 2; suffix <= MaxInterfaceSuffix; suffix++)
        {
            string candidate = $"{baseName}{suffix}";
            if (!rejectedNames.Contains(candidate) && !existingNames.Contains(candidate))
            {
                return candidate;
            }
        }

        for (int attempt = 0; attempt < MaxRandomInterfaceAttempts; attempt++)
        {
            string randomCandidate = $"{baseName}_{RandomNumberGenerator.GetHexString(4)}";
            if (!rejectedNames.Contains(randomCandidate) && !existingNames.Contains(randomCandidate))
            {
                return randomCandidate;
            }
        }

        throw new IOException($"Could not select an unused Wintun interface name based on '{baseName}'.");
    }

    /// <summary>Parses an IPv6 CIDR string into its host value, prefix length, and network bounds.</summary>
    /// <param name="cidr">Input IPv6 CIDR text.</param>
    /// <param name="hostAddress">Parsed IPv6 address.</param>
    /// <param name="prefixLength">Prefix length (<c>1..128</c>).</param>
    /// <param name="networkStart">Inclusive subnet start address.</param>
    /// <param name="networkEnd">Inclusive subnet end address.</param>
    /// <returns><c>true</c> when valid.</returns>
    public static bool TryParseIpv6Cidr(
        string cidr,
        out UInt128 hostAddress,
        out int prefixLength,
        out UInt128 networkStart,
        out UInt128 networkEnd)
    {
        hostAddress = 0;
        prefixLength = 0;
        networkStart = 0;
        networkEnd = 0;

        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        string[] parts = cidr.Trim().Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2 ||
            !IPAddress.TryParse(parts[0].Trim('[', ']'), out IPAddress? parsedIp) ||
            parsedIp.AddressFamily != AddressFamily.InterNetworkV6 ||
            !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength) ||
            prefixLength is < MinIpv6PrefixLength or > MaxIpv6PrefixLength)
        {
            return false;
        }

        hostAddress = ToUInt128(parsedIp);
        (networkStart, networkEnd) = ComputeRangeV6(hostAddress, prefixLength);
        return true;
    }

    /// <summary>Validates that <paramref name="cidr"/> is a usable non-loopback, non-link-local, non-multicast IPv6 host CIDR for a Wintun interface.</summary>
    /// <param name="cidr">Candidate IPv6 CIDR string.</param>
    /// <returns><c>true</c> when suitable as a Wintun IPv6 interface address.</returns>
    public static bool IsValidTunIpv6HostCidr(string? cidr)
    {
        if (string.IsNullOrWhiteSpace(cidr) ||
            !TryParseIpv6Cidr(cidr, out UInt128 hostAddress, out int prefixLength, out UInt128 networkStart, out UInt128 networkEnd) ||
            prefixLength is < DefaultIpv6PrefixLength or > 126 ||
            hostAddress == networkStart ||
            hostAddress == networkEnd)
        {
            return false;
        }

        string hostPart = cidr.Trim().Split('/')[0].Trim('[', ']');
        return IPAddress.TryParse(hostPart, out IPAddress? parsedIp) &&
               !IPAddress.IsLoopback(parsedIp) &&
               !parsedIp.Equals(IPAddress.IPv6Any) &&
               !parsedIp.IsIPv6LinkLocal &&
               !parsedIp.IsIPv6Multicast;
    }

    /// <summary>Validates that <paramref name="cidr"/> is a usable non-reserved IPv4 host CIDR for a Wintun interface.</summary>
    /// <param name="cidr">Candidate IPv4 CIDR string.</param>
    /// <param name="hostAddress">Parsed host IPv4 address.</param>
    /// <param name="prefixLength">Parsed prefix length.</param>
    /// <param name="networkStart">Inclusive subnet start.</param>
    /// <param name="networkEnd">Inclusive subnet end.</param>
    /// <returns><c>true</c> when suitable as a TUN IPv4 host address.</returns>
    public static bool IsValidTunIpv4HostCidr(
        string? cidr,
        out uint hostAddress,
        out int prefixLength,
        out uint networkStart,
        out uint networkEnd)
    {
        hostAddress = 0;
        prefixLength = 0;
        networkStart = 0;
        networkEnd = 0;

        if (!TryParseIpv4Cidr(cidr ?? string.Empty, out hostAddress, out prefixLength, out networkStart, out networkEnd))
        {
            return false;
        }

        if (prefixLength <= MaxTunPointToPointPrefix && (hostAddress == networkStart || hostAddress == networkEnd))
        {
            return false;
        }

        foreach (string reservedBlock in ReservedNonTunIpv4Blocks)
        {
            if (TryParseIpv4Cidr(reservedBlock, out _, out _, out uint reservedStart, out uint reservedEnd) &&
                networkStart <= reservedEnd && networkEnd >= reservedStart)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Parses a strict dotted-quad IPv4 CIDR string into host address, prefix length, and network bounds.</summary>
    /// <param name="cidr">Input IPv4 CIDR text.</param>
    /// <param name="hostAddress">Parsed IPv4 host address in host byte order.</param>
    /// <param name="prefixLength">Parsed prefix length (<c>1..32</c>).</param>
    /// <param name="networkStart">Inclusive subnet start address.</param>
    /// <param name="networkEnd">Inclusive subnet end address.</param>
    /// <returns><c>true</c> when valid.</returns>
    public static bool TryParseIpv4Cidr(
        string cidr,
        out uint hostAddress,
        out int prefixLength,
        out uint networkStart,
        out uint networkEnd)
    {
        hostAddress = 0;
        prefixLength = 0;
        networkStart = 0;
        networkEnd = 0;

        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        string[] parts = cidr.Trim().Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2 ||
            !TryParseStrictDottedIpv4(parts[0], out IPAddress parsedIp) ||
            !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength) ||
            prefixLength is < MinIpv4PrefixLength or > MaxIpv4PrefixLength)
        {
            return false;
        }

        hostAddress = ToUInt32(parsedIp);
        (networkStart, networkEnd) = ComputeRange(hostAddress, prefixLength);
        return true;
    }

    #endregion

    #region Loopback Port Allocation

    /// <summary>Finds a free loopback TCP+UDP port, preferring <paramref name="preferred"/> unless occupied or excluded.</summary>
    /// <param name="preferred">Preferred port number, or <c>0</c> to allocate dynamically.</param>
    /// <param name="excludedPorts">Optional set of ports already reserved by this session.</param>
    /// <returns>Available local port number.</returns>
    public static int FindFreeTcpPort(int preferred, IReadOnlySet<int>? excludedPorts = null)
    {
        if (preferred > 0 &&
            (excludedPorts is null || !excludedPorts.Contains(preferred)) &&
            IsPortFreeForTor(preferred))
        {
            return preferred;
        }

        for (int attempt = 0; attempt < MaxPortAllocationAttempts; attempt++)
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

    /// <summary>Verifies that <paramref name="port"/> is free for exclusive TCP and UDP binding on IPv4 loopback.</summary>
    /// <param name="port">Candidate local port number.</param>
    /// <returns><c>true</c> when unbound on both TCP and UDP.</returns>
    public static bool IsPortFreeForTor(int port)
    {
        if (port is <= 0 or > MaxPortNumber)
        {
            return false;
        }

        try
        {
            IPGlobalProperties globalProperties = IPGlobalProperties.GetIPGlobalProperties();
            foreach (IPEndPoint tcpEndpoint in globalProperties.GetActiveTcpListeners())
            {
                if (tcpEndpoint.Port == port &&
                    (IPAddress.IsLoopback(tcpEndpoint.Address) ||
                     tcpEndpoint.Address.Equals(IPAddress.Any) ||
                     tcpEndpoint.Address.Equals(IPAddress.IPv6Any)))
                {
                    return false;
                }
            }

            foreach (IPEndPoint udpEndpoint in globalProperties.GetActiveUdpListeners())
            {
                if (udpEndpoint.Port == port &&
                    (IPAddress.IsLoopback(udpEndpoint.Address) ||
                     udpEndpoint.Address.Equals(IPAddress.Any) ||
                     udpEndpoint.Address.Equals(IPAddress.IPv6Any)))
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
            using var tcpListener = new TcpListener(IPAddress.Loopback, port);
            tcpListener.Server.ExclusiveAddressUse = true;
            tcpListener.Start();
            tcpListener.Stop();
        }
        catch (SocketException)
        {
            return false;
        }

        try
        {
            using var udpClient = new UdpClient();
            udpClient.Client.ExclusiveAddressUse = true;
            udpClient.Client.Bind(new IPEndPoint(IPAddress.Loopback, port));
        }
        catch (SocketException)
        {
            return false;
        }

        return true;
    }

    #endregion

    #region Internal Helpers

    /// <summary>Parses <paramref name="cidr"/> and verifies its prefix length lies within <c>/8../16</c> for Tor virtual onion pools.</summary>
    /// <param name="cidr">Candidate IPv4 CIDR string.</param>
    /// <param name="prefixLength">Parsed prefix length.</param>
    /// <param name="networkStart">Inclusive start address.</param>
    /// <param name="networkEnd">Inclusive end address.</param>
    /// <returns><c>true</c> when syntactically valid within <c>/8../16</c>; otherwise <c>false</c>.</returns>
    static bool TryParseOnionRangeBounds(
        string? cidr,
        out int prefixLength,
        out uint networkStart,
        out uint networkEnd)
    {
        prefixLength = 0;
        networkStart = 0;
        networkEnd = 0;
        return TryParseIpv4Cidr(cidr ?? string.Empty, out _, out prefixLength, out networkStart, out networkEnd) &&
               prefixLength is >= MinOnionPrefixLength and <= MaxOnionPrefixLength;
    }

    /// <summary>Checks whether <paramref name="adapterName"/> matches the primary or any additional excluded tunnel adapter name.</summary>
    /// <param name="adapterName">Adapter name being inspected.</param>
    /// <param name="excludeAdapterName">Primary excluded tunnel name.</param>
    /// <param name="additionalExcludedNames">Optional additional excluded tunnel names.</param>
    /// <returns><c>true</c> when <paramref name="adapterName"/> belongs to the excluded set.</returns>
    static bool IsExcludedAdapter(
        string adapterName,
        string? excludeAdapterName,
        IReadOnlySet<string>? additionalExcludedNames = null) =>
        (!string.IsNullOrEmpty(excludeAdapterName) &&
         adapterName.Equals(excludeAdapterName, StringComparison.OrdinalIgnoreCase)) ||
        (additionalExcludedNames is not null &&
         additionalExcludedNames.Any(excluded => excluded.Equals(adapterName, StringComparison.OrdinalIgnoreCase)));

    /// <summary>Returns the first configured IPv4 DoH resolver in network byte order for <c>GetBestInterface</c> route probing.</summary>
    /// <returns>32-bit IPv4 destination address in network byte order.</returns>
    static uint GetProbeDestinationIpv4NetworkOrder()
    {
        foreach (string resolver in EncryptedDns.ResolverAddresses)
        {
            if (IPAddress.TryParse(resolver, out IPAddress? parsedIp) &&
                parsedIp.AddressFamily == AddressFamily.InterNetwork)
            {
                return BitConverter.ToUInt32(parsedIp.GetAddressBytes(), 0);
            }
        }

        return FallbackQuad9NetworkOrder;
    }

    /// <summary>Inspects active physical gateway and point-to-point adapters for usable or globally routable IPv6 connectivity.</summary>
    /// <param name="excludeAdapterName">Primary tunnel adapter name to exclude.</param>
    /// <param name="requireGlobalRoute">Whether an IPv6 gateway/PPP link and global unicast address are required.</param>
    /// <param name="additionalExcludedNames">Optional additional tunnel adapter names to exclude.</param>
    /// <returns><c>true</c> when a qualifying physical IPv6 adapter is active.</returns>
    static bool ProbePhysicalIpv6(
        string? excludeAdapterName,
        bool requireGlobalRoute,
        IReadOnlySet<string>? additionalExcludedNames = null)
    {
        try
        {
            foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                try
                {
                    if (adapter.OperationalStatus != OperationalStatus.Up ||
                        adapter.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                        IsExcludedAdapter(adapter.Name, excludeAdapterName, additionalExcludedNames) ||
                        !adapter.Supports(NetworkInterfaceComponent.IPv6))
                    {
                        continue;
                    }

                    IPInterfaceProperties properties = adapter.GetIPProperties();
                    bool hasIpv4Gateway = properties.GatewayAddresses.Any(static gateway =>
                        gateway.Address.AddressFamily == AddressFamily.InterNetwork && !gateway.Address.Equals(IPAddress.Any));
                    bool hasIpv6Gateway = properties.GatewayAddresses.Any(static gateway =>
                        gateway.Address.AddressFamily == AddressFamily.InterNetworkV6 && !gateway.Address.Equals(IPAddress.IPv6Any));
                    bool isPointToPoint = IsPointToPointLink(adapter.NetworkInterfaceType);

                    if (!hasIpv4Gateway && !hasIpv6Gateway && !isPointToPoint)
                    {
                        continue;
                    }

                    if (requireGlobalRoute)
                    {
                        if (!hasIpv6Gateway && !isPointToPoint)
                        {
                            continue;
                        }

                        if (properties.UnicastAddresses.Select(static unicast => unicast.Address).Any(IsGlobalUnicastIpv6))
                        {
                            return true;
                        }

                        continue;
                    }

                    if (properties.UnicastAddresses.Any(static unicast => unicast.Address.AddressFamily == AddressFamily.InterNetworkV6))
                    {
                        return true;
                    }
                }
                catch
                {
                    // Skip virtual adapters tearing down concurrently.
                }
            }
        }
        catch (Exception exception)
        {
            Log("Could not determine IPv6 availability", exception, isRun: IsLogEnabled);
        }

        return false;
    }

    /// <summary>Combines <paramref name="adapterOccupied"/> with RFC 1918, reserved, and user-configured private blocks prohibited for onion mapping.</summary>
    /// <param name="adapterOccupied">Subnets currently occupied on local network adapters.</param>
    /// <returns>Combined list of prohibited IPv4 ranges.</returns>
    static List<OccupiedIpv4Range> BuildProhibitedOnionRanges(IReadOnlyList<OccupiedIpv4Range> adapterOccupied)
    {
        List<OccupiedIpv4Range> prohibited = new(adapterOccupied.Count + 12);
        prohibited.AddRange(adapterOccupied);
        foreach (string privateCidr in ProhibitedOnionIpv4Blocks.Concat(SingBoxConfigBuilder.PrivateRanges ?? []))
        {
            if (TryParseIpv4Cidr(privateCidr, out _, out _, out uint privateStart, out uint privateEnd))
            {
                prohibited.Add(new OccupiedIpv4Range(privateStart, privateEnd, "Private/Reserved", privateCidr));
            }
        }

        return prohibited;
    }

    /// <summary>Yields candidate non-RFC1918 IPv4 blocks (RFC 2544 and RFC 6598 CGNAT) for Tor's virtual onion pool.</summary>
    /// <returns>Ordered sequence of candidate onion CIDR strings.</returns>
    static IEnumerable<string> EnumerateCandidateOnionMapRanges()
    {
        yield return "198.18.0.0/15";
        yield return "198.18.0.0/16";
        yield return "198.19.0.0/16";

        for (int secondOctet = 112; secondOctet <= 126; secondOctet += 2)
        {
            yield return $"100.{secondOctet}.0.0/15";
        }

        for (int secondOctet = 96; secondOctet <= 110; secondOctet += 2)
        {
            yield return $"100.{secondOctet}.0.0/15";
        }

        for (int secondOctet = 64; secondOctet <= 127; secondOctet++)
        {
            yield return $"100.{secondOctet}.0.0/16";
        }
    }

    /// <summary>Parses a strict four-octet decimal IPv4 literal, rejecting leading zeros and shorthand forms.</summary>
    /// <param name="text">Dotted-quad IPv4 text.</param>
    /// <param name="address">Parsed <see cref="IPAddress"/> when valid.</param>
    /// <returns><c>true</c> when <paramref name="text"/> is a canonical four-octet IPv4 literal.</returns>
    static bool TryParseStrictDottedIpv4(string text, out IPAddress address)
    {
        address = IPAddress.None;
        string[] octets = text.Trim().Split('.');
        if (octets.Length != 4)
        {
            return false;
        }

        Span<byte> bytes = stackalloc byte[4];
        for (int index = 0; index < 4; index++)
        {
            if (octets[index].Length == 0 ||
                (octets[index].Length > 1 && octets[index][0] == '0') ||
                !byte.TryParse(octets[index], NumberStyles.None, CultureInfo.InvariantCulture, out bytes[index]))
            {
                return false;
            }
        }

        address = new IPAddress(bytes);
        return true;
    }

    /// <summary>Yields candidate private and CGNAT <c>/30</c> host CIDRs for automatic Wintun subnet relocation.</summary>
    /// <returns>Ordered sequence of candidate <c>/30</c> host CIDR strings.</returns>
    static IEnumerable<string> EnumerateCandidateTunIpv4Cidrs()
    {
        for (int secondOctet = 19; secondOctet <= 31; secondOctet++)
        {
            for (int thirdOctet = 240; thirdOctet <= 254; thirdOctet += 2)
            {
                yield return $"172.{secondOctet}.{thirdOctet}.1/30";
            }
        }

        for (int secondOctet = 16; secondOctet <= 18; secondOctet++)
        {
            for (int thirdOctet = 240; thirdOctet <= 254; thirdOctet += 2)
            {
                yield return $"172.{secondOctet}.{thirdOctet}.1/30";
            }
        }

        for (int secondOctet = 247; secondOctet <= 254; secondOctet++)
        {
            for (int thirdOctet = 240; thirdOctet <= 254; thirdOctet += 2)
            {
                yield return $"10.{secondOctet}.{thirdOctet}.1/30";
            }
        }

        for (int thirdOctet = 240; thirdOctet <= 254; thirdOctet += 2)
        {
            yield return $"192.168.{thirdOctet}.1/30";
        }

        for (int secondOctet = 16; secondOctet <= 31; secondOctet++)
        {
            for (int thirdOctet = 2; thirdOctet < 240; thirdOctet += 4)
            {
                yield return $"172.{secondOctet}.{thirdOctet}.1/30";
            }
        }

        for (int secondOctet = 200; secondOctet <= 246; secondOctet++)
        {
            for (int thirdOctet = 240; thirdOctet <= 254; thirdOctet += 2)
            {
                yield return $"10.{secondOctet}.{thirdOctet}.1/30";
            }
        }

        for (int secondOctet = 100; secondOctet <= 127; secondOctet++)
        {
            for (int thirdOctet = 240; thirdOctet <= 254; thirdOctet += 2)
            {
                yield return $"100.{secondOctet}.{thirdOctet}.1/30";
            }
        }

        for (int secondOctet = 64; secondOctet < 100; secondOctet++)
        {
            for (int thirdOctet = 240; thirdOctet <= 254; thirdOctet += 2)
            {
                yield return $"100.{secondOctet}.{thirdOctet}.1/30";
            }
        }
    }

    /// <summary>Returns the first occupied IPv4 range overlapping <c>[start, end]</c>, or <c>null</c> when free.</summary>
    /// <param name="start">Candidate range start in host byte order.</param>
    /// <param name="end">Candidate range end in host byte order.</param>
    /// <param name="occupied">Occupied IPv4 ranges to test against.</param>
    /// <returns>First overlapping <see cref="OccupiedIpv4Range"/>, or <c>null</c>.</returns>
    static OccupiedIpv4Range? FindOverlap(uint start, uint end, IReadOnlyList<OccupiedIpv4Range> occupied)
    {
        foreach (OccupiedIpv4Range range in occupied)
        {
            if (start <= range.End && end >= range.Start)
            {
                return range;
            }
        }

        return null;
    }

    /// <summary>Converts an IPv4 <see cref="IPAddress"/> into a 32-bit unsigned integer in host byte order.</summary>
    /// <param name="address">IPv4 address to convert.</param>
    /// <returns>32-bit host-order IPv4 value.</returns>
    static uint ToUInt32(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    /// <summary>Counts set bits in an IPv4 subnet mask, defaulting to <c>/32</c> when null or zero.</summary>
    /// <param name="mask">IPv4 subnet mask.</param>
    /// <returns>Prefix length in <c>1..32</c>.</returns>
    static int MaskToPrefixLength(IPAddress? mask)
    {
        if (mask is null || mask.AddressFamily != AddressFamily.InterNetwork)
        {
            return MaxIpv4PrefixLength;
        }

        uint bits = ToUInt32(mask);
        return bits == 0 ? MaxIpv4PrefixLength : BitOperations.PopCount(bits);
    }

    /// <summary>Computes the inclusive network start and broadcast end addresses for an IPv4 address and prefix length.</summary>
    /// <param name="address">Host-order IPv4 address.</param>
    /// <param name="prefixLength">CIDR prefix length (<c>0..32</c>).</param>
    /// <returns>Inclusive start and end host-order IPv4 values.</returns>
    static (uint Start, uint End) ComputeRange(uint address, int prefixLength)
    {
        if (prefixLength >= MaxIpv4PrefixLength)
        {
            return (address, address);
        }

        uint mask = prefixLength <= 0 ? 0U : uint.MaxValue << (MaxIpv4PrefixLength - prefixLength);
        uint start = address & mask;
        uint end = start | ~mask;
        return (start, end);
    }

    /// <summary>Converts a 16-byte IPv6 <see cref="IPAddress"/> into a big-endian <see cref="UInt128"/> value.</summary>
    /// <param name="address">IPv6 address to convert.</param>
    /// <returns>128-bit unsigned integer representation.</returns>
    static UInt128 ToUInt128(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        UInt128 result = 0;
        for (int index = 0; index < Ipv6ByteLength; index++)
        {
            result = (result << 8) | bytes[index];
        }

        return result;
    }

    /// <summary>Computes the inclusive start and end addresses for an IPv6 address and prefix length.</summary>
    /// <param name="address">128-bit IPv6 address value.</param>
    /// <param name="prefixLength">CIDR prefix length (<c>0..128</c>).</param>
    /// <returns>Inclusive 128-bit subnet start and end values.</returns>
    static (UInt128 Start, UInt128 End) ComputeRangeV6(UInt128 address, int prefixLength)
    {
        if (prefixLength >= MaxIpv6PrefixLength)
        {
            return (address, address);
        }

        UInt128 mask = prefixLength <= 0 ? UInt128.Zero : UInt128.MaxValue << (MaxIpv6PrefixLength - prefixLength);
        UInt128 start = address & mask;
        UInt128 end = start | ~mask;
        return (start, end);
    }

    /// <summary>Finds the name of the active physical adapter owning <paramref name="targetIndex"/>.</summary>
    /// <param name="interfaces">Enumerated OS network interfaces.</param>
    /// <param name="targetIndex">Kernel interface index returned by <c>GetBestInterface</c> or <c>GetBestInterfaceEx</c>.</param>
    /// <param name="isIpv6">Whether <paramref name="targetIndex"/> is an IPv6 interface index.</param>
    /// <param name="excludeAdapterName">Primary tunnel adapter name to ignore.</param>
    /// <param name="additionalExcludedNames">Optional additional tunnel adapter names to ignore.</param>
    /// <returns>Matching physical adapter name, or <c>null</c> when none matches.</returns>
    static string? TryFindMatchingInterfaceName(
        NetworkInterface[] interfaces,
        uint targetIndex,
        bool isIpv6,
        string? excludeAdapterName,
        IReadOnlySet<string>? additionalExcludedNames)
    {
        foreach (NetworkInterface adapter in interfaces)
        {
            if (adapter.OperationalStatus != OperationalStatus.Up ||
                adapter.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                IsExcludedAdapter(adapter.Name, excludeAdapterName, additionalExcludedNames))
            {
                continue;
            }

            try
            {
                IPInterfaceProperties properties = adapter.GetIPProperties();
                uint adapterIndex = isIpv6
                    ? (uint)properties.GetIPv6Properties().Index
                    : (uint)properties.GetIPv4Properties().Index;
                if (adapterIndex == targetIndex)
                {
                    return adapter.Name;
                }
            }
            catch (NetworkInformationException)
            {
                // Adapter does not expose the requested IP family.
            }
        }

        return null;
    }

    /// <summary>Reads the IPv4 (or fallback IPv6) OS interface index of <paramref name="properties"/>.</summary>
    /// <param name="properties">Adapter IP properties to query.</param>
    /// <returns>Interface index, or <c>int.MaxValue - 1</c> when unavailable.</returns>
    static int TryGetInterfaceIndex(IPInterfaceProperties properties)
    {
        try
        {
            return properties.GetIPv4Properties().Index;
        }
        catch
        {
            // Fall back to IPv6 interface index.
        }

        try
        {
            return properties.GetIPv6Properties().Index;
        }
        catch
        {
            return int.MaxValue - 1;
        }
    }

    /// <summary>Queries Windows <c>GetBestInterfaceEx</c> across configured IPv6 DoH destinations for the best IPv6 egress index.</summary>
    /// <param name="bestInterfaceIndex">Resolved IPv6 interface index when successful.</param>
    /// <returns><c>true</c> when Windows selected a route to at least one configured IPv6 resolver; otherwise <c>false</c>.</returns>
    static unsafe bool TryGetBestIpv6InterfaceIndex(out uint bestInterfaceIndex)
    {
        bestInterfaceIndex = 0;
        foreach (string resolver in EncryptedDns.ResolverAddresses)
        {
            if (!IPAddress.TryParse(resolver, out IPAddress? parsedIp) ||
                parsedIp.AddressFamily != AddressFamily.InterNetworkV6)
            {
                continue;
            }

            var destination = new SOCKADDR_IN6
            {
                sin6_family = ADDRESS_FAMILY.AF_INET6,
                sin6_port = (ushort)IPAddress.HostToNetworkOrder((short)EncryptedDns.DefaultHttpsPort)
            };
            parsedIp.GetAddressBytes().CopyTo(destination.sin6_addr.u.Byte.AsSpan());

            if (PInvoke.GetBestInterfaceEx(in *(SOCKADDR*)&destination, out bestInterfaceIndex) == (uint)WIN32_ERROR.NO_ERROR)
            {
                return true;
            }
        }

        return false;
    }

    #endregion
}
