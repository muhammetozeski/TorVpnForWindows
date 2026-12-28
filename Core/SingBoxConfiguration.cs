using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>Routing rule actions serialized into <c>sing-box</c> JSON configuration.</summary>
public enum RouteAction
{
    /// <summary>Route matching packets to a named outbound or resolver.</summary>
    Route,

    /// <summary>Inspect protocol headers to classify DNS or TLS flows.</summary>
    Sniff,

    /// <summary>Intercept DNS packets and route them through the internal DNS stack.</summary>
    [JsonStringEnumMemberName("hijack-dns")]
    HijackDns,

    /// <summary>Reject or drop matching packets.</summary>
    Reject,

    /// <summary>Return a predefined DNS response code (for example <c>NOERROR</c> or <c>NXDOMAIN</c>).</summary>
    Predefined
}

/// <summary>Outbound identifiers referenced across generated <c>sing-box</c> routing rules.</summary>
public enum OutboundTag
{
    /// <summary>Tor local SOCKS5 outbound carrying anonymized TCP traffic.</summary>
    [JsonStringEnumMemberName("tor-out")]
    Tor,

    /// <summary>Loopback <see cref="DomainRouter"/> SOCKS5 outbound for processes whose default route is Tor.</summary>
    [JsonStringEnumMemberName("router-tor-out")]
    RouterTor,

    /// <summary>Loopback <see cref="DomainRouter"/> SOCKS5 outbound for processes whose default route is Direct.</summary>
    [JsonStringEnumMemberName("router-direct-out")]
    RouterDirect,

    /// <summary>Direct physical egress outbound for exempt binaries, UDP, and local LAN traffic.</summary>
    [JsonStringEnumMemberName("direct-out")]
    Direct
}

/// <summary>DNS resolver identifiers referenced by <c>sing-box</c> DNS rules and dialers.</summary>
public enum ResolverTag
{
    /// <summary>Encrypted RFC 8484 DoH resolver detoured through <see cref="OutboundTag.Tor"/>.</summary>
    [JsonStringEnumMemberName("tor-dns")]
    Tor,

    /// <summary>Local Tor <c>DNSPort</c> resolver handling <c>.onion</c> and <c>.exit</c> suffixes.</summary>
    [JsonStringEnumMemberName("onion-dns")]
    Onion,

    /// <summary>Encrypted RFC 8484 DoH resolver used directly for infrastructure processes.</summary>
    [JsonStringEnumMemberName("direct-dns")]
    Direct,

    /// <summary>Loopback <see cref="DomainRouter"/> UDP DNS resolver for processes whose default route is Tor.</summary>
    [JsonStringEnumMemberName("policy-tor-dns")]
    PolicyTor,

    /// <summary>Loopback <see cref="DomainRouter"/> UDP DNS resolver for processes whose default route is Direct.</summary>
    [JsonStringEnumMemberName("policy-direct-dns")]
    PolicyDirect
}

/// <summary>Supported <c>sing-box</c> inbound, outbound, and transport protocol types.</summary>
public enum TransportType
{
    /// <summary>Wintun layer-3 virtual network interface.</summary>
    Tun,

    /// <summary>UDP transport.</summary>
    Udp,

    /// <summary>TCP transport.</summary>
    Tcp,

    /// <summary>DNS-over-HTTPS transport.</summary>
    Https,

    /// <summary>SOCKS5 proxy inbound or outbound.</summary>
    Socks,

    /// <summary>Direct OS socket outbound.</summary>
    Direct,

    /// <summary>System TCP/IP stack for Wintun.</summary>
    System
}

/// <summary>Top-level typed JSON document serialized for <c>sing-box.exe</c>.</summary>
public sealed class SingBoxConfiguration
{
    /// <summary>Logging level and timestamp configuration.</summary>
    public LogConfiguration Log { get; init; } = new();

    /// <summary>DNS servers and routing rules.</summary>
    public DnsConfiguration Dns { get; init; } = new();

    /// <summary>Active TUN and loopback bridge inbound declarations.</summary>
    public TunConfiguration[] Inbounds { get; init; } = [];

    /// <summary>Configured Tor, router, and direct outbounds.</summary>
    public OutboundConfiguration[] Outbounds { get; init; } = [];

    /// <summary>Ordered packet routing table and default outbound.</summary>
    public RoutingConfiguration Route { get; init; } = new();
}

/// <summary><c>sing-box</c> log section.</summary>
public sealed class LogConfiguration
{
    /// <summary>Severity filter level (<c>warn</c> by default).</summary>
    public string Level { get; init; } = SingBoxConfigBuilder.DefaultLogLevel;

    /// <summary>Whether <c>sing-box</c> prefixes its own timestamps.</summary>
    public bool Timestamp { get; init; }
}

/// <summary><c>sing-box</c> DNS configuration section.</summary>
public sealed class DnsConfiguration
{
    /// <summary>Configured numeric DNS servers.</summary>
    public DnsServer[] Servers { get; init; } = [];

    /// <summary>Ordered DNS routing rules.</summary>
    public DnsRule[] Rules { get; init; } = [];

    /// <summary>Default resolver tag when no rule matches.</summary>
    public ResolverTag Final { get; init; } = ResolverTag.Tor;

    /// <summary>Address family query strategy (<c>ipv4_only</c>).</summary>
    public string Strategy { get; init; } = SingBoxConfigBuilder.Ipv4OnlyDnsStrategy;

    /// <summary>Whether <c>sing-box</c> disables internal DNS caching so live website rule edits take effect immediately.</summary>
    public bool? DisableCache { get; init; }
}

/// <summary>Single numeric DNS server entry in <c>sing-box</c>.</summary>
public sealed class DnsServer
{
    /// <summary>Server transport protocol.</summary>
    public TransportType Type { get; init; } = TransportType.Udp;

    /// <summary>Resolver identifier tag.</summary>
    public ResolverTag Tag { get; init; }

    /// <summary>Numeric IPv4 or IPv6 server address.</summary>
    public string Server { get; init; } = string.Empty;

    /// <summary>Server destination port.</summary>
    public int? ServerPort { get; init; }

    /// <summary>Optional HTTP path for DoH resolvers.</summary>
    public string? Path { get; init; }

    /// <summary>Optional outbound detour tag.</summary>
    public OutboundTag? Detour { get; init; }
}

/// <summary>Single DNS routing rule matching domain suffixes, query types, or exact process paths.</summary>
public sealed class DnsRule
{
    /// <summary>Domain suffixes routed to <see cref="Server"/>.</summary>
    public string[]? DomainSuffix { get; init; }

    /// <summary>Optional DNS record types matched (for example <c>["HTTPS", "SVCB"]</c>).</summary>
    public string[]? QueryType { get; init; }

    /// <summary>Anchored Go regexes matching exact executable paths.</summary>
    public string[]? ProcessPathRegex { get; init; }

    /// <summary>Rule action (<see cref="RouteAction.Route"/> or <see cref="RouteAction.Predefined"/>).</summary>
    public RouteAction Action { get; init; } = RouteAction.Route;

    /// <summary>Target resolver tag when <see cref="Action"/> is <see cref="RouteAction.Route"/>.</summary>
    public ResolverTag? Server { get; init; }

    /// <summary>Predefined DNS RCODE returned when <see cref="Action"/> is <see cref="RouteAction.Predefined"/>.</summary>
    public string? Rcode { get; init; }
}

/// <summary>RFC 1929 SOCKS5 inbound credential entry.</summary>
public sealed class SocksUser
{
    /// <summary>Required SOCKS5 username.</summary>
    public string Username { get; init; } = string.Empty;

    /// <summary>Required SOCKS5 password.</summary>
    public string Password { get; init; } = string.Empty;
}

/// <summary>Wintun or loopback SOCKS5 inbound configuration entry.</summary>
public sealed class TunConfiguration
{
    /// <summary>Inbound type (<see cref="TransportType.Tun"/> or <see cref="TransportType.Socks"/>).</summary>
    public TransportType Type { get; init; } = TransportType.Tun;

    /// <summary>Inbound identifier tag.</summary>
    public string Tag { get; init; } = SingBoxConfigBuilder.TunTag;

    /// <summary>Windows Wintun interface name (for TUN inbounds).</summary>
    public string? InterfaceName { get; init; }

    /// <summary>Assigned IPv4 (and optional IPv6) host CIDRs (for TUN inbounds).</summary>
    public string[]? Address { get; init; }

    /// <summary>Adapter MTU in bytes (for TUN inbounds).</summary>
    public int? Mtu { get; init; }

    /// <summary>Whether <c>sing-box</c> installs default system routes automatically (for TUN inbounds).</summary>
    public bool? AutoRoute { get; init; }

    /// <summary>Whether strict route mode enforces TUN priority (for TUN inbounds).</summary>
    public bool? StrictRoute { get; init; }

    /// <summary>TCP/IP stack implementation (for TUN inbounds).</summary>
    public TransportType? Stack { get; init; }

    /// <summary>Optional private/LAN subnets excluded from TUN routes when <c>AllowLan</c> is enabled.</summary>
    public string[]? RouteExcludeAddress { get; init; }

    /// <summary>Loopback listen address (for SOCKS5 inbounds).</summary>
    public string? Listen { get; init; }

    /// <summary>Loopback listen port (for SOCKS5 inbounds).</summary>
    public int? ListenPort { get; init; }

    /// <summary>Optional RFC 1929 authentication credentials (for SOCKS5 inbounds).</summary>
    public SocksUser[]? Users { get; init; }
}

/// <summary>Single <c>sing-box</c> outbound declaration.</summary>
public sealed class OutboundConfiguration
{
    /// <summary>Outbound transport protocol.</summary>
    public TransportType Type { get; init; }

    /// <summary>Outbound tag identifier.</summary>
    public OutboundTag Tag { get; init; }

    /// <summary>Optional target proxy server address.</summary>
    public string? Server { get; init; }

    /// <summary>Optional target proxy port.</summary>
    public int? ServerPort { get; init; }

    /// <summary>Optional SOCKS protocol version string.</summary>
    public string? Version { get; init; }

    /// <summary>Optional RFC 1929 SOCKS5 username.</summary>
    public string? Username { get; init; }

    /// <summary>Optional RFC 1929 SOCKS5 password.</summary>
    public string? Password { get; init; }

    /// <summary>Optional network restriction (TCP only for SOCKS).</summary>
    public TransportType? Network { get; init; }

    /// <summary>Optional domain resolver used by direct dialers.</summary>
    public ResolverTag? DomainResolver { get; init; }
}

/// <summary><c>sing-box</c> routing table section.</summary>
public sealed class RoutingConfiguration
{
    /// <summary>Ordered packet matching rules.</summary>
    public RouteRule[] Rules { get; init; } = [];

    /// <summary>Default outbound tag for unmatched traffic.</summary>
    public OutboundTag Final { get; init; }

    /// <summary>Whether <c>sing-box</c> auto-detects the default physical egress adapter.</summary>
    public bool AutoDetectInterface { get; init; } = true;

    /// <summary>Explicit physical egress interface captured prior to TUN creation.</summary>
    public string? DefaultInterface { get; init; }

    /// <summary>Fallback domain resolver tag.</summary>
    public ResolverTag DefaultDomainResolver { get; init; } = ResolverTag.Tor;

    /// <summary>Whether per-packet Windows process-path inspection is enabled.</summary>
    public bool FindProcess { get; init; } = true;
}

/// <summary>Single packet rule entry in <see cref="RoutingConfiguration.Rules"/>.</summary>
public sealed class RouteRule
{
    /// <summary>Action applied to matching packets.</summary>
    public RouteAction Action { get; init; }

    /// <summary>Optional inbound tag filter (for example <c>["direct-bridge-in"]</c>).</summary>
    public string[]? Inbound { get; init; }

    /// <summary>Optional sniffed protocol filter (such as <c>"dns"</c>).</summary>
    public string? Protocol { get; init; }

    /// <summary>Optional transport network filter (such as UDP).</summary>
    public TransportType? Network { get; init; }

    /// <summary>Optional destination port filter (for example <c>[443]</c> for QUIC fallback).</summary>
    public int[]? Port { get; init; }

    /// <summary>Optional exact executable path Go regular expressions.</summary>
    public string[]? ProcessPathRegex { get; init; }

    /// <summary>Optional destination IP CIDR filters.</summary>
    public string[]? IpCidr { get; init; }

    /// <summary>Optional flag matching RFC 1918/private destination addresses.</summary>
    public bool? IpIsPrivate { get; init; }

    /// <summary>Target outbound tag when <see cref="Action"/> is <see cref="RouteAction.Route"/>.</summary>
    public OutboundTag? Outbound { get; init; }

    /// <summary>Reject method (<c>"drop"</c> or <c>"default"</c>) when <see cref="Action"/> is <see cref="RouteAction.Reject"/>.</summary>
    public string? Method { get; init; }

    /// <summary>Prevents <c>sing-box</c> from escalating repeated rejects into silent drops.</summary>
    public bool? NoDrop { get; init; }
}

/// <summary>Builds complete, policy-driven <c>sing-box</c> JSON configuration documents from <see cref="NetworkPolicy"/>.</summary>
[ShowInUISection(AdvancedSection.TunnelAndDns, Order = 20)]
public static class SingBoxConfigBuilder
{
    const string RejectMethodDrop = "drop";
    const string RejectMethodDefault = "default";
    const string ProtocolDns = "dns";
    const string AllIpv6Cidr = "::/0";
    const string SocksVersionFive = "5";
    const string DnsRcodeNoError = "NOERROR";
    const int MinimumIpv6Mtu = 1280;
    const int QuicHttpsPort = 443;

    /// <summary>Inbound tag assigned to the Wintun interface.</summary>
    public const string TunTag = "tun-in";

    /// <summary>Inbound tag assigned to the authenticated loopback SOCKS5 bridge used for direct website bypass.</summary>
    public const string DirectBridgeInboundTag = "direct-bridge-in";

    /// <summary>Default TUN IPv4 host CIDR when conflict-free.</summary>
    public const string DefaultTunIpv4 = "172.19.0.1/30";

    /// <summary>Default TUN IPv6 ULA host CIDR when conflict-free.</summary>
    public const string DefaultTunIpv6 = "fdfe:dcba:9876::1/126";

    /// <summary>Default <c>sing-box</c> logging severity level.</summary>
    internal const string DefaultLogLevel = "warn";

    /// <summary>Default <c>sing-box</c> DNS query address-family strategy.</summary>
    internal const string Ipv4OnlyDnsStrategy = "ipv4_only";

    /// <summary>Configured preferred IPv4 host CIDR for the Wintun adapter.</summary>
    [ShowInUI(Effect = SettingsEffect.Connection, Order = 1)]
    public static string TunIpv4 = DefaultTunIpv4;

    /// <summary>Configured preferred IPv6 host CIDR for the Wintun adapter.</summary>
    [ShowInUI(Effect = SettingsEffect.Connection, Order = 2)]
    public static string TunIpv6 = DefaultTunIpv6;

    /// <summary>Configured <c>sing-box</c> log level (<c>trace</c>, <c>debug</c>, <c>info</c>, <c>warn</c>, <c>error</c>, <c>fatal</c>, <c>panic</c>).</summary>
    [ShowInUI(Effect = SettingsEffect.Connection, Order = 3)]
    public static string LogLevel = DefaultLogLevel;

    /// <summary>Private and link-local CIDRs excluded from TUN routing when <c>AllowLan</c> is enabled.</summary>
    [ShowInUI(Effect = SettingsEffect.Connection, Order = 4)]
    public static string[] PrivateRanges =
    [
        NetworkProbe.PrivateClassACidr, NetworkProbe.PrivateClassBCidr, NetworkProbe.PrivateClassCCidr, NetworkProbe.LinkLocalIpv4Cidr,
        NetworkProbe.MulticastIpv4Cidr, NetworkProbe.BroadcastIpv4Cidr, NetworkProbe.UniqueLocalIpv6Cidr, NetworkProbe.LinkLocalIpv6Cidr,
        NetworkProbe.MulticastIpv6Cidr
    ];

    static readonly string[] MulticastAndBroadcastRanges =
    [
        NetworkProbe.MulticastIpv4Cidr, NetworkProbe.BroadcastIpv4Cidr, NetworkProbe.MulticastIpv6Cidr
    ];
    static readonly string[] OnionDomainSuffixes = [".onion", ".exit"];
    static readonly string[] EchSuppressionQueryTypes = ["HTTPS", "SVCB"];
    static readonly int[] QuicPorts = [QuicHttpsPort];

    /// <summary>Shared snake_case JSON serializer options used by <c>sing-box</c> configuration output and tests.</summary>
    public static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower) }
    };

    /// <summary>Serializes a complete <c>sing-box</c> configuration for the active session and <see cref="NetworkPolicy"/>.</summary>
    /// <param name="settings">Network-interface preferences captured for this session.</param>
    /// <param name="endpoints">Allocated local Tor loopback listeners and onion range.</param>
    /// <param name="policy">Exact executable identity and split-tunnel routing rules.</param>
    /// <param name="upstreamDnsServers">Active adapter upstream DNS servers used to pick encrypted DoH resolvers.</param>
    /// <param name="forceIpv4Only">Whether Wintun previously rejected IPv6 address assignment.</param>
    /// <param name="defaultInterface">Physical egress adapter captured before creating the TUN.</param>
    /// <param name="hasUsableIpv6">Optional override indicating whether any physical gateway adapter has IPv6 bound.</param>
    /// <param name="hasGlobalIpv6">Optional override indicating whether any physical gateway adapter has global IPv6 internet.</param>
    /// <param name="tunIpv4Override">Conflict-checked IPv4 CIDR selected for this session.</param>
    /// <param name="tunIpv6Override">Conflict-checked IPv6 CIDR selected for this session.</param>
    /// <param name="interfaceNameOverride">Active Wintun interface name selected for this session.</param>
    /// <param name="excludedTunnelNames">Session tunnel names excluded from physical IPv6 probes.</param>
    /// <param name="routerEndpoints">Optional live <see cref="DomainRouter"/> loopback endpoints enabling zero-downtime website rules.</param>
    /// <returns>Formatted <c>sing-box</c> JSON configuration document.</returns>
    public static string Build(
        SettingsValues settings,
        SessionEndpoints endpoints,
        NetworkPolicy policy,
        IReadOnlyList<string> upstreamDnsServers,
        bool forceIpv4Only = false,
        string? defaultInterface = null,
        bool? hasUsableIpv6 = null,
        bool? hasGlobalIpv6 = null,
        string? tunIpv4Override = null,
        string? tunIpv6Override = null,
        string? interfaceNameOverride = null,
        IReadOnlySet<string>? excludedTunnelNames = null,
        DomainRouterEndpoints? routerEndpoints = null)
    {
        string activeInterfaceName = string.IsNullOrWhiteSpace(interfaceNameOverride)
            ? settings.TunInterfaceName
            : interfaceNameOverride;
        string rawIpv4 = string.IsNullOrWhiteSpace(tunIpv4Override) ? TunIpv4 : tunIpv4Override;
        string activeIpv4 = NetworkProbe.IsValidTunIpv4HostCidr(rawIpv4, out _, out _, out _, out _)
            ? rawIpv4.Trim()
            : DefaultTunIpv4;
        string rawIpv6 = string.IsNullOrWhiteSpace(tunIpv6Override) ? TunIpv6 : tunIpv6Override;
        string activeIpv6 = NetworkProbe.IsValidTunIpv6HostCidr(rawIpv6)
            ? rawIpv6.Trim()
            : DefaultTunIpv6;

        string activeOnionRange = endpoints.EffectiveOnionMapRange;
        if (!NetworkProbe.IsValidOnionMapRange(activeOnionRange, out int onionPrefixLength, out uint onionStart, out uint onionEnd))
        {
            activeOnionRange = SessionEndpoints.DefaultOnionMapRange;
            NetworkProbe.TryParseIpv4Cidr(activeOnionRange, out _, out onionPrefixLength, out onionStart, out onionEnd);
        }
        else
        {
            activeOnionRange = $"{NetworkProbe.Ipv4FromUInt32(onionStart)}/{onionPrefixLength}";
        }

        bool includeIpv6 = !forceIpv4Only && (hasUsableIpv6 ?? NetworkProbe.HasUsableIpv6(activeInterfaceName, excludedTunnelNames));
        bool allowDirectIpv6 = includeIpv6 && (hasGlobalIpv6 ?? NetworkProbe.HasGlobalIpv6(activeInterfaceName, excludedTunnelNames));
        int effectiveMtu = includeIpv6 ? Math.Max(MinimumIpv6Mtu, settings.Mtu) : settings.Mtu;
        string[] addresses = includeIpv6 ? [activeIpv4, activeIpv6] : [activeIpv4];

        string[] singBoxSelf = NetworkPolicy.PathPatterns(policy.SingBoxPaths);
        string[] infrastructure = NetworkPolicy.PathPatterns(policy.TunnelInfrastructurePaths);
        string[] direct = NetworkPolicy.PathPatterns(policy.DirectPaths);
        string[] tunneled = NetworkPolicy.PathPatterns(policy.TunnelOnlyPaths ?? []);
        bool useLiveRouter = routerEndpoints is not null;
        List<RouteRule> rules = [];

        // Drop any packet from sing-box itself arriving on tun-in to prevent a self-routing packet loop.
        if (singBoxSelf.Length > 0)
        {
            rules.Add(new() { Action = RouteAction.Reject, ProcessPathRegex = singBoxSelf, Method = RejectMethodDrop });
        }

        // Drop multicast and broadcast packets before Sniff/HijackDns so mDNS/LLMNR never reach DNS resolvers.
        rules.Add(new() { Action = RouteAction.Reject, IpCidr = MulticastAndBroadcastRanges, Method = RejectMethodDrop });
        rules.Add(new() { Action = RouteAction.Sniff });
        rules.Add(new() { Action = RouteAction.HijackDns, Protocol = ProtocolDns });

        if (useLiveRouter)
        {
            if (includeIpv6 && !allowDirectIpv6)
            {
                rules.Add(new()
                {
                    Action = RouteAction.Reject,
                    Inbound = [DirectBridgeInboundTag],
                    IpCidr = [AllIpv6Cidr],
                    Method = RejectMethodDefault,
                    NoDrop = true
                });
            }

            rules.Add(new()
            {
                Action = RouteAction.Route,
                Inbound = [DirectBridgeInboundTag],
                Outbound = OutboundTag.Direct
            });
        }

        if (infrastructure.Length > 0)
        {
            if (includeIpv6 && !allowDirectIpv6)
            {
                rules.Add(new()
                {
                    Action = RouteAction.Reject,
                    ProcessPathRegex = infrastructure,
                    IpCidr = [AllIpv6Cidr],
                    Method = RejectMethodDefault,
                    NoDrop = true
                });
            }

            rules.Add(new() { Action = RouteAction.Route, ProcessPathRegex = infrastructure, Outbound = OutboundTag.Direct });
        }

        // Virtual .onion/.exit mapped addresses (198.18.0.0/15) exist only inside Tor and must never
        // egress onto physical interfaces even when accessed by a tunnel-blacklisted direct application.
        rules.Add(new() { Action = RouteAction.Route, IpCidr = [activeOnionRange], Outbound = OutboundTag.Tor });

        if (settings.AllowLan)
        {
            if (includeIpv6 && !allowDirectIpv6)
            {
                rules.Add(new()
                {
                    Action = RouteAction.Reject,
                    IpCidr = [AllIpv6Cidr],
                    IpIsPrivate = true,
                    Method = RejectMethodDefault,
                    NoDrop = true
                });
            }

            rules.Add(new() { Action = RouteAction.Route, IpIsPrivate = true, Outbound = OutboundTag.Direct });
        }

        if (!useLiveRouter)
        {
            if (direct.Length > 0)
            {
                if (includeIpv6 && !allowDirectIpv6)
                {
                    rules.Add(new()
                    {
                        Action = RouteAction.Reject,
                        ProcessPathRegex = direct,
                        IpCidr = [AllIpv6Cidr],
                        Method = RejectMethodDefault,
                        NoDrop = true
                    });
                }

                rules.Add(new() { Action = RouteAction.Route, ProcessPathRegex = direct, Outbound = OutboundTag.Direct });
            }

            if (policy.DefaultUsesTor || tunneled.Length > 0)
            {
                rules.Add(new()
                {
                    Action = RouteAction.Reject,
                    Network = TransportType.Udp,
                    ProcessPathRegex = policy.DefaultUsesTor ? null : tunneled,
                    Method = RejectMethodDefault,
                    NoDrop = true
                });
            }

            if (!policy.DefaultUsesTor && tunneled.Length > 0)
            {
                rules.Add(new() { Action = RouteAction.Route, ProcessPathRegex = tunneled, Outbound = OutboundTag.Tor });
            }

            if (!policy.DefaultUsesTor && includeIpv6 && !allowDirectIpv6)
            {
                rules.Add(new() { Action = RouteAction.Reject, IpCidr = [AllIpv6Cidr], Method = RejectMethodDefault, NoDrop = true });
            }
        }
        else if (policy.DefaultUsesTor)
        {
            // Direct-blacklisted apps keep non-QUIC UDP direct, reject QUIC 443 so HTTPS falls back to TCP SNI inspection,
            // and pass TCP through RouterDirect so Internet website blocks and Tunnel website whitelists apply everywhere.
            if (direct.Length > 0)
            {
                if (includeIpv6 && !allowDirectIpv6)
                {
                    rules.Add(new()
                    {
                        Action = RouteAction.Reject,
                        ProcessPathRegex = direct,
                        IpCidr = [AllIpv6Cidr],
                        Method = RejectMethodDefault,
                        NoDrop = true
                    });
                }

                rules.Add(new()
                {
                    Action = RouteAction.Reject,
                    Network = TransportType.Udp,
                    Port = QuicPorts,
                    ProcessPathRegex = direct,
                    Method = RejectMethodDefault,
                    NoDrop = true
                });
                rules.Add(new()
                {
                    Action = RouteAction.Route,
                    Network = TransportType.Udp,
                    ProcessPathRegex = direct,
                    Outbound = OutboundTag.Direct
                });
                rules.Add(new()
                {
                    Action = RouteAction.Route,
                    ProcessPathRegex = direct,
                    Outbound = OutboundTag.RouterDirect
                });
            }

            rules.Add(new()
            {
                Action = RouteAction.Reject,
                Network = TransportType.Udp,
                Method = RejectMethodDefault,
                NoDrop = true
            });
        }
        else
        {
            // Tunnel Whitelist mode: whitelisted apps reject all UDP and send TCP to RouterTor;
            // all other apps reject QUIC 443 UDP, keep general UDP direct, and send TCP to RouterDirect.
            if (tunneled.Length > 0)
            {
                rules.Add(new()
                {
                    Action = RouteAction.Reject,
                    Network = TransportType.Udp,
                    ProcessPathRegex = tunneled,
                    Method = RejectMethodDefault,
                    NoDrop = true
                });
                rules.Add(new()
                {
                    Action = RouteAction.Route,
                    ProcessPathRegex = tunneled,
                    Outbound = OutboundTag.RouterTor
                });
            }

            if (includeIpv6 && !allowDirectIpv6)
            {
                rules.Add(new() { Action = RouteAction.Reject, IpCidr = [AllIpv6Cidr], Method = RejectMethodDefault, NoDrop = true });
            }

            rules.Add(new()
            {
                Action = RouteAction.Reject,
                Network = TransportType.Udp,
                Port = QuicPorts,
                Method = RejectMethodDefault,
                NoDrop = true
            });
            rules.Add(new()
            {
                Action = RouteAction.Route,
                Network = TransportType.Udp,
                Outbound = OutboundTag.Direct
            });
        }

        List<DnsRule> dnsRules = [];
        ResolverTag dnsFinal;
        if (!useLiveRouter)
        {
            dnsRules.Add(new() { DomainSuffix = OnionDomainSuffixes, Server = ResolverTag.Onion });
            string[] directDnsMatchers = infrastructure.Concat(direct).Distinct(StringComparer.Ordinal).ToArray();
            if (directDnsMatchers.Length > 0)
            {
                dnsRules.Add(new() { ProcessPathRegex = directDnsMatchers, Server = ResolverTag.Direct });
            }

            dnsFinal = ResolverTag.Tor;
        }
        else
        {
            // Suppress HTTPS/SVCB before onion-dns so .onion lookups never trigger Tor UDP DNSPort WinSock 10054 bursts.
            dnsRules.Add(new() { QueryType = EchSuppressionQueryTypes, Action = RouteAction.Predefined, Rcode = DnsRcodeNoError });
            dnsRules.Add(new() { DomainSuffix = OnionDomainSuffixes, Server = ResolverTag.Onion });
            if (infrastructure.Length > 0)
            {
                dnsRules.Add(new() { ProcessPathRegex = infrastructure, Server = ResolverTag.Direct });
            }

            if (direct.Length > 0)
            {
                dnsRules.Add(new() { ProcessPathRegex = direct, Server = ResolverTag.PolicyDirect });
            }

            // Keep dns.final on PolicyTor even in Tunnel Whitelist/Both mode because Windows Dnscache (svchost.exe)
            // originates UDP 53 queries on behalf of whitelisted apps; PolicyTor still resolves WebsiteBlacklist domains directly.
            dnsFinal = ResolverTag.PolicyTor;
        }

        string safeLogLevel = LogLevel?.Trim().ToLowerInvariant() switch
        {
            "trace" or "debug" or "info" or "warn" or "error" or "fatal" or "panic" => LogLevel.Trim().ToLowerInvariant(),
            _ => DefaultLogLevel
        };

        string[]? validPrivateRanges = null;
        if (settings.AllowLan && PrivateRanges is { Length: > 0 })
        {
            validPrivateRanges = PrivateRanges
                .Where(range =>
                {
                    if (NetworkProbe.TryParseIpv4Cidr(range, out _, out _, out uint privateStart, out uint privateEnd))
                    {
                        return privateStart > onionEnd || privateEnd < onionStart;
                    }

                    return NetworkProbe.TryParseIpv6Cidr(range, out _, out _, out _, out _);
                })
                .Select(static range => range.Trim())
                .ToArray();
        }

        List<DnsServer> dnsServers =
        [
            new()
            {
                Type = TransportType.Https,
                Tag = ResolverTag.Tor,
                Server = EncryptedDns.SelectTorResolver(upstreamDnsServers),
                ServerPort = EncryptedDns.DefaultHttpsPort,
                Path = EncryptedDns.DefaultDohPath,
                Detour = OutboundTag.Tor
            },
            new()
            {
                Type = TransportType.Udp,
                Tag = ResolverTag.Onion,
                Server = AppConstants.LoopbackIpv4,
                ServerPort = endpoints.DnsPort
            },
            new()
            {
                Type = TransportType.Https,
                Tag = ResolverTag.Direct,
                Server = EncryptedDns.SelectDirectResolver(upstreamDnsServers, allowIpv6: allowDirectIpv6),
                ServerPort = EncryptedDns.DefaultHttpsPort,
                Path = EncryptedDns.DefaultDohPath
            }
        ];

        if (routerEndpoints is not null)
        {
            dnsServers.Add(new()
            {
                Type = TransportType.Udp,
                Tag = ResolverTag.PolicyTor,
                Server = AppConstants.LoopbackIpv4,
                ServerPort = routerEndpoints.TorDefaultDnsPort
            });
            dnsServers.Add(new()
            {
                Type = TransportType.Udp,
                Tag = ResolverTag.PolicyDirect,
                Server = AppConstants.LoopbackIpv4,
                ServerPort = routerEndpoints.DirectDefaultDnsPort
            });
        }

        List<TunConfiguration> inbounds =
        [
            new()
            {
                Type = TransportType.Tun,
                Tag = TunTag,
                InterfaceName = activeInterfaceName,
                Address = addresses,
                Mtu = effectiveMtu,
                AutoRoute = true,
                StrictRoute = settings.StrictRoute,
                Stack = TransportType.System,
                RouteExcludeAddress = validPrivateRanges is { Length: > 0 } ? validPrivateRanges : null
            }
        ];

        if (routerEndpoints is not null)
        {
            inbounds.Add(new()
            {
                Type = TransportType.Socks,
                Tag = DirectBridgeInboundTag,
                Listen = AppConstants.LoopbackIpv4,
                ListenPort = routerEndpoints.DirectBridgePort,
                Users =
                [
                    new SocksUser
                    {
                        Username = routerEndpoints.DirectBridgeUsername,
                        Password = routerEndpoints.DirectBridgePassword
                    }
                ]
            });
        }

        List<OutboundConfiguration> outbounds =
        [
            new()
            {
                Type = TransportType.Socks,
                Tag = OutboundTag.Tor,
                Server = AppConstants.LoopbackIpv4,
                ServerPort = endpoints.SocksPort,
                Version = SocksVersionFive,
                Network = TransportType.Tcp
            },
            new()
            {
                Type = TransportType.Direct,
                Tag = OutboundTag.Direct,
                DomainResolver = ResolverTag.Direct
            }
        ];

        if (routerEndpoints is not null)
        {
            outbounds.Add(new()
            {
                Type = TransportType.Socks,
                Tag = OutboundTag.RouterTor,
                Server = AppConstants.LoopbackIpv4,
                ServerPort = routerEndpoints.TcpRouterPort,
                Version = SocksVersionFive,
                Username = routerEndpoints.TorDefaultUsername,
                Password = routerEndpoints.RouterPassword,
                Network = TransportType.Tcp
            });
            outbounds.Add(new()
            {
                Type = TransportType.Socks,
                Tag = OutboundTag.RouterDirect,
                Server = AppConstants.LoopbackIpv4,
                ServerPort = routerEndpoints.TcpRouterPort,
                Version = SocksVersionFive,
                Username = routerEndpoints.DirectDefaultUsername,
                Password = routerEndpoints.RouterPassword,
                Network = TransportType.Tcp
            });
        }

        OutboundTag routeFinal = useLiveRouter
            ? (policy.DefaultUsesTor ? OutboundTag.RouterTor : OutboundTag.RouterDirect)
            : (policy.DefaultUsesTor ? OutboundTag.Tor : OutboundTag.Direct);

        var document = new SingBoxConfiguration
        {
            Log = new() { Level = safeLogLevel },
            Dns = new()
            {
                Servers = [.. dnsServers],
                Rules = [.. dnsRules],
                Final = dnsFinal,
                DisableCache = useLiveRouter ? true : null
            },
            Inbounds = [.. inbounds],
            Outbounds = [.. outbounds],
            Route = new()
            {
                Rules = [.. rules],
                Final = routeFinal,
                DefaultInterface = string.IsNullOrWhiteSpace(defaultInterface) ? null : defaultInterface
            }
        };

        return JsonSerializer.Serialize(document, SerializerOptions);
    }
}
