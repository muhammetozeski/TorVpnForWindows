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
    Reject
}

/// <summary>Outbound identifiers referenced across generated <c>sing-box</c> routing rules.</summary>
public enum OutboundTag
{
    /// <summary>Tor local SOCKS5 outbound carrying anonymized TCP traffic.</summary>
    [JsonStringEnumMemberName("tor-out")]
    Tor,

    /// <summary>Direct physical egress outbound for exempt binaries and local LAN traffic.</summary>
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

    /// <summary>Encrypted RFC 8484 DoH resolver used directly for explicitly excluded applications.</summary>
    [JsonStringEnumMemberName("direct-dns")]
    Direct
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

    /// <summary>SOCKS5 proxy outbound.</summary>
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

    /// <summary>Active TUN inbound declarations.</summary>
    public TunConfiguration[] Inbounds { get; init; } = [];

    /// <summary>Configured Tor and direct outbounds.</summary>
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

/// <summary>Single DNS routing rule matching domain suffixes or exact process paths.</summary>
public sealed class DnsRule
{
    /// <summary>Domain suffixes routed to <see cref="Server"/>.</summary>
    public string[]? DomainSuffix { get; init; }

    /// <summary>Anchored Go regexes matching exact executable paths.</summary>
    public string[]? ProcessPathRegex { get; init; }

    /// <summary>Rule action (<see cref="RouteAction.Route"/>).</summary>
    public RouteAction Action { get; init; } = RouteAction.Route;

    /// <summary>Target resolver tag.</summary>
    public ResolverTag Server { get; init; }
}

/// <summary>Wintun inbound interface configuration section.</summary>
public sealed class TunConfiguration
{
    /// <summary>Inbound type (<see cref="TransportType.Tun"/>).</summary>
    public TransportType Type { get; init; } = TransportType.Tun;

    /// <summary>Inbound identifier tag.</summary>
    public string Tag { get; init; } = SingBoxConfigBuilder.TunTag;

    /// <summary>Windows Wintun interface name.</summary>
    public string InterfaceName { get; init; } = string.Empty;

    /// <summary>Assigned IPv4 (and optional IPv6) host CIDRs.</summary>
    public string[] Address { get; init; } = [];

    /// <summary>Adapter MTU in bytes.</summary>
    public int Mtu { get; init; }

    /// <summary>Whether <c>sing-box</c> installs default system routes automatically.</summary>
    public bool AutoRoute { get; init; } = true;

    /// <summary>Whether strict route mode enforces TUN priority.</summary>
    public bool StrictRoute { get; init; }

    /// <summary>TCP/IP stack implementation (<see cref="TransportType.System"/>).</summary>
    public TransportType Stack { get; init; } = TransportType.System;

    /// <summary>Optional private/LAN subnets excluded from TUN routes when <c>AllowLan</c> is enabled.</summary>
    public string[]? RouteExcludeAddress { get; init; }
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

    /// <summary>Optional network restriction (TCP only for Tor SOCKS).</summary>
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

    /// <summary>Optional sniffed protocol filter (such as <c>"dns"</c>).</summary>
    public string? Protocol { get; init; }

    /// <summary>Optional transport network filter (such as UDP).</summary>
    public TransportType? Network { get; init; }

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
    const int MinimumIpv6Mtu = 1280;

    /// <summary>Inbound tag assigned to the Wintun interface.</summary>
    public const string TunTag = "tun-in";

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
        IReadOnlySet<string>? excludedTunnelNames = null)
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

        List<DnsRule> dnsRules =
        [
            new() { DomainSuffix = OnionDomainSuffixes, Server = ResolverTag.Onion }
        ];

        string[] directDnsMatchers = infrastructure.Concat(direct).Distinct(StringComparer.Ordinal).ToArray();
        if (directDnsMatchers.Length > 0)
        {
            dnsRules.Add(new() { ProcessPathRegex = directDnsMatchers, Server = ResolverTag.Direct });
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

        var document = new SingBoxConfiguration
        {
            Log = new() { Level = safeLogLevel },
            Dns = new()
            {
                Servers =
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
                ],
                Rules = [.. dnsRules]
            },
            Inbounds =
            [
                new()
                {
                    InterfaceName = activeInterfaceName,
                    Address = addresses,
                    Mtu = effectiveMtu,
                    StrictRoute = settings.StrictRoute,
                    RouteExcludeAddress = validPrivateRanges is { Length: > 0 } ? validPrivateRanges : null
                }
            ],
            Outbounds =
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
            ],
            Route = new()
            {
                Rules = [.. rules],
                Final = policy.DefaultUsesTor ? OutboundTag.Tor : OutboundTag.Direct,
                DefaultInterface = string.IsNullOrWhiteSpace(defaultInterface) ? null : defaultInterface
            }
        };

        return JsonSerializer.Serialize(document, SerializerOptions);
    }
}
