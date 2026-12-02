using System.Text.Json;
using System.Text.Json.Serialization;
using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>Routing actions with wire spellings defined only at the JSON boundary.</summary>
public enum RouteAction
{
    Route, Sniff,
    [JsonStringEnumMemberName("hijack-dns")] HijackDns,
    Reject
}

/// <summary>Outbound identities used by every generated routing rule.</summary>
public enum OutboundTag
{
    [JsonStringEnumMemberName("tor-out")] Tor,
    [JsonStringEnumMemberName("direct-out")] Direct
}

/// <summary>Resolver identities shared by explicit rules and dialers.</summary>
public enum ResolverTag
{
    [JsonStringEnumMemberName("tor-dns")] Tor,
    [JsonStringEnumMemberName("onion-dns")] Onion,
    [JsonStringEnumMemberName("direct-dns")] Direct
}

/// <summary>Supported inbound, outbound and transport kinds.</summary>
public enum TransportType { Tun, Udp, Tcp, Https, Socks, Direct, System }

/// <summary>The sing-box wire document; field access is checked by the C# compiler.</summary>
public sealed class SingBoxConfiguration
{
    public LogConfiguration Log { get; init; } = new();
    public DnsConfiguration Dns { get; init; } = new();
    public TunConfiguration[] Inbounds { get; init; } = [];
    public OutboundConfiguration[] Outbounds { get; init; } = [];
    public RoutingConfiguration Route { get; init; } = new();
}

/// <summary>Child-process log options.</summary>
public sealed class LogConfiguration
{
    public string Level { get; init; } = "warn";
    public bool Timestamp { get; init; }
}

/// <summary>Tor DNS and the resolver reserved for intentionally exempt programs.</summary>
public sealed class DnsConfiguration
{
    public DnsServer[] Servers { get; init; } = [];
    public DnsRule[] Rules { get; init; } = [];
    public ResolverTag Final { get; init; } = ResolverTag.Tor;
    public string Strategy { get; init; } = "ipv4_only";
}

/// <summary>A numerically addressed DNS endpoint requiring no bootstrap lookup.</summary>
public sealed class DnsServer
{
    public TransportType Type { get; init; } = TransportType.Udp;
    public ResolverTag Tag { get; init; }
    public string Server { get; init; } = string.Empty;
    public int? ServerPort { get; init; }
    public string? Path { get; init; }
    public OutboundTag? Detour { get; init; }
}

/// <summary>A resolver selection bound to special suffixes or exact executable locations.</summary>
public sealed class DnsRule
{
    public string[]? DomainSuffix { get; init; }
    public string[]? ProcessPathRegex { get; init; }
    public RouteAction Action { get; init; } = RouteAction.Route;
    public ResolverTag Server { get; init; }
}

/// <summary>Operating-system tunnel addresses and local-route exclusions.</summary>
public sealed class TunConfiguration
{
    public TransportType Type { get; init; } = TransportType.Tun;
    public string Tag { get; init; } = SingBoxConfigBuilder.TunTag;
    public string InterfaceName { get; init; } = string.Empty;
    public string[] Address { get; init; } = [];
    public int Mtu { get; init; }
    public bool AutoRoute { get; init; } = true;
    public bool StrictRoute { get; init; }
    public TransportType Stack { get; init; } = TransportType.System;
    public string[]? RouteExcludeAddress { get; init; }
}

/// <summary>A Tor SOCKS connection or an explicitly direct connection.</summary>
public sealed class OutboundConfiguration
{
    public TransportType Type { get; init; }
    public OutboundTag Tag { get; init; }
    public string? Server { get; init; }
    public int? ServerPort { get; init; }
    public string? Version { get; init; }
    public TransportType? Network { get; init; }
    public ResolverTag? DomainResolver { get; init; }
}

/// <summary>Ordered predicates generated from the shared network policy.</summary>
public sealed class RoutingConfiguration
{
    public RouteRule[] Rules { get; init; } = [];
    public OutboundTag Final { get; init; }
    public bool AutoDetectInterface { get; init; } = true;
    public string? DefaultInterface { get; init; }
    public ResolverTag DefaultDomainResolver { get; init; } = ResolverTag.Tor;
    public bool FindProcess { get; init; } = true;
}

/// <summary>One packet predicate/action, omitting unused fields from JSON.</summary>
public sealed class RouteRule
{
    public RouteAction Action { get; init; }
    public string? Protocol { get; init; }
    public TransportType? Network { get; init; }
    public string[]? ProcessPathRegex { get; init; }
    public string[]? IpCidr { get; init; }
    public bool? IpIsPrivate { get; init; }
    public OutboundTag? Outbound { get; init; }
    public string? Method { get; init; }
    public bool? NoDrop { get; init; }
}

/// <summary>Converts the shared executable policy into sing-box's wire schema.</summary>
public static class SingBoxConfigBuilder
{
    public const string TunTag = "tun-in";
    public const string TunIpv4 = "172.19.0.1/30";
    public const string TunIpv6 = "fdfe:dcba:9876::1/126";
    static readonly string[] PrivateRanges =
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10"];
    public static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower) }
    };

    /// <summary>Builds DNS and packet routes from the same verified executable identities.</summary>
    /// <param name="settings">Network-interface preferences captured for this session.</param>
    /// <param name="endpoints">The local Tor listeners.</param>
    /// <param name="policy">Infrastructure identity and program-list precedence.</param>
    /// <param name="upstreamDnsServers">Resolvers inspected when selecting an encrypted direct resolver.</param>
    /// <param name="forceIpv4Only">Whether the platform rejected an IPv6 tunnel address.</param>
    /// <param name="defaultInterface">Physical egress adapter captured before creating the tunnel.</param>
    /// <returns>A complete sing-box JSON document.</returns>
    public static string Build(SettingsValues settings, SessionEndpoints endpoints, NetworkPolicy policy,
        IReadOnlyList<string> upstreamDnsServers, bool forceIpv4Only = false, string? defaultInterface = null)
    {
        string[] addresses = !forceIpv4Only && NetworkProbe.HasUsableIpv6() ? [TunIpv4, TunIpv6] : [TunIpv4];
        string[] infrastructure = NetworkPolicy.PathPatterns(policy.InfrastructurePaths);
        string[] direct = NetworkPolicy.PathPatterns(policy.DirectPaths);
        string[] tunneled = NetworkPolicy.PathPatterns(policy.TunnelOnlyPaths ?? []);
        var rules = new List<RouteRule>
        {
            new() { Action = RouteAction.Sniff },
            new() { Action = RouteAction.HijackDns, Protocol = "dns" }
        };
        if (infrastructure.Length > 0)
            rules.Add(new() { Action = RouteAction.Route, ProcessPathRegex = infrastructure, Outbound = OutboundTag.Direct });
        if (direct.Length > 0)
            rules.Add(new() { Action = RouteAction.Route, ProcessPathRegex = direct, Outbound = OutboundTag.Direct });
        rules.Add(new() { Action = RouteAction.Route, IpCidr = [SessionEndpoints.OnionMapRange], Outbound = OutboundTag.Tor });
        if (settings.AllowLan)
            rules.Add(new() { Action = RouteAction.Route, IpIsPrivate = true, Outbound = OutboundTag.Direct });
        if (policy.DefaultUsesTor || tunneled.Length > 0)
            rules.Add(new()
            {
                Action = RouteAction.Reject,
                Network = TransportType.Udp,
                ProcessPathRegex = policy.DefaultUsesTor ? null : tunneled,
                Method = "default",
                NoDrop = true
            });
        if (!policy.DefaultUsesTor && tunneled.Length > 0)
            rules.Add(new() { Action = RouteAction.Route, ProcessPathRegex = tunneled, Outbound = OutboundTag.Tor });

        var dnsRules = new List<DnsRule>
        {
            new() { DomainSuffix = [".onion", ".exit"], Server = ResolverTag.Onion }
        };
        if (direct.Length > 0)
            dnsRules.Add(new() { ProcessPathRegex = direct, Server = ResolverTag.Direct });

        var document = new SingBoxConfiguration
        {
            Dns = new()
            {
                Servers =
                [
                    // Standard DNS travels as RFC 8484 DNS-over-HTTPS over TCP inside Tor, avoiding
                    // Tor's limited UDP DNSPort and preventing plaintext DNS visibility on local networks.
                    new()
                    {
                        Type = TransportType.Https,
                        Tag = ResolverTag.Tor,
                        Server = EncryptedDns.ResolverAddresses[0],
                        ServerPort = 443,
                        Path = "/dns-query",
                        Detour = OutboundTag.Tor
                    },
                    // Hidden-service names stay inside Tor's local mapper so 198.18.0.0/15 synthetic
                    // addresses are handed back without leaving the machine.
                    new()
                    {
                        Type = TransportType.Udp,
                        Tag = ResolverTag.Onion,
                        Server = "127.0.0.1",
                        ServerPort = endpoints.DnsPort
                    },
                    // Explicitly excluded applications also use encrypted DNS-over-HTTPS rather than
                    // plaintext UDP 53 to a hotspot or corporate gateway.
                    new()
                    {
                        Type = TransportType.Https,
                        Tag = ResolverTag.Direct,
                        Server = SelectDirectResolverAddress(upstreamDnsServers),
                        ServerPort = 443,
                        Path = "/dns-query"
                    }
                ],
                Rules = [.. dnsRules]
            },
            Inbounds = [new() { InterfaceName = settings.TunInterfaceName, Address = addresses, Mtu = settings.Mtu,
                StrictRoute = settings.StrictRoute, RouteExcludeAddress = settings.AllowLan ? PrivateRanges : null }],
            Outbounds =
            [
                new() { Type = TransportType.Socks, Tag = OutboundTag.Tor, Server = "127.0.0.1",
                    ServerPort = endpoints.SocksPort, Version = "5", Network = TransportType.Tcp },
                new() { Type = TransportType.Direct, Tag = OutboundTag.Direct, DomainResolver = ResolverTag.Direct }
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

    private static string SelectDirectResolverAddress(IReadOnlyList<string> upstreamDnsServers)
    {
        foreach (var candidate in upstreamDnsServers)
        {
            if (string.Equals(candidate, "1.1.1.1", StringComparison.Ordinal) ||
                string.Equals(candidate, "1.0.0.1", StringComparison.Ordinal))
            {
                return candidate;
            }
        }

        return EncryptedDns.ResolverAddresses[0];
    }
}
