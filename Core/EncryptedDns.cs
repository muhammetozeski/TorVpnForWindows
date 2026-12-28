using Polly.Timeout;
using TorVpnForWindows.Config;
using ThreadingTimeout = System.Threading.Timeout;

namespace TorVpnForWindows.Core;

/// <summary>
/// Resolves bridge hostnames over RFC 8484 DNS-over-HTTPS using numeric IP resolvers so no plaintext
/// DNS query naming Tor infrastructure ever leaves the machine before Tor connects.
/// </summary>
[ShowInUISection(AdvancedSection.TunnelAndDns, Order = 21)]
public static class EncryptedDns
{
    const bool IsLogEnabled = true;
    const ushort RecordTypeA = 1;
    const ushort RecordTypeCname = 5;
    const ushort RecordTypeAaaa = 28;
    const ushort DnsClassInternet = 1;
    const int RcodeNoError = 0;
    const int RcodeNxDomain = 3;
    const int DnsHeaderLength = 12;
    const int PooledConnectionLifetimeMinutes = 2;
    const int MaxDnsLabelLength = 63;
    const int DnsCompressionMask = 0xC0;
    const int DnsCompressionPointerMask = 0x3F;
    const int MaxDnsPointerJumps = 128;
    const int Ipv4ByteLength = 4;
    const int Ipv6ByteLength = 16;
    const int NxDomainAgreementThreshold = 2;
    const int MaxDnsWireResponseBytes = 65535;
    const byte DnsFlagResponseMask = 0x80;
    const byte DnsFlagTruncatedMask = 0x02;
    const double MinConnectTimeoutMilliseconds = 500;
    const string DohMediaType = "application/dns-message";

    /// <summary>Standard HTTPS TCP port used by all configured DoH resolvers.</summary>
    public const int DefaultHttpsPort = 443;

    /// <summary>RFC 8484 HTTP request path appended to every DoH resolver endpoint.</summary>
    public const string DefaultDohPath = "/dns-query";

    /// <summary>Primary no-ECS Quad9 IPv4 DoH endpoint.</summary>
    public const string PrimaryQuad9Ipv4 = "9.9.9.9";

    /// <summary>Numeric IPv4/IPv6 DoH resolvers whose TLS certificates carry their IP in Subject Alternative Name.</summary>
    [ShowInUI(Effect = SettingsEffect.Connection | SettingsEffect.Internet, Order = 1)]
    public static string[] DefaultResolvers =
    [
        "9.9.9.9",
        "149.112.112.112",
        "9.9.9.11",
        "149.112.112.11",
        "9.9.9.10",
        "149.112.112.10",
        "1.1.1.1",
        "1.0.0.1"
    ];

    /// <summary>Per-attempt DoH HTTP query timeout.</summary>
    [ShowInUI(Min = 2, Max = 60, Order = 2)]
    public static TimeSpan Timeout = TimeSpan.FromSeconds(10);

    /// <summary>Number of additional retries per resolver for transient DoH failures.</summary>
    [ShowInUI(Min = 0, Max = 5, Order = 3)]
    public static int QueryRetryCount = 1;

    /// <summary>Total time budget across retries for one resolver query.</summary>
    [ShowInUI(Min = 3, Max = 120, Order = 4)]
    public static TimeSpan TotalTimeout = TimeSpan.FromSeconds(21);

    /// <summary>TCP connect timeout before marking a DoH resolver unreachable on the current network.</summary>
    [ShowInUI(Min = 1, Max = 30, Order = 5)]
    public static TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);

    /// <summary>Cooldown duration during which a timed-out resolver is deprioritized.</summary>
    [ShowInUI(Min = 10, Max = 1800, Order = 6)]
    public static TimeSpan UnhealthyResolverCooldown = TimeSpan.FromSeconds(120);

    /// <summary>Maximum number of CNAME hops followed for a single lookup.</summary>
    [ShowInUI(Min = 1, Max = 16, Order = 7)]
    public static int MaxCnameDepth = 4;

    static readonly ConcurrentDictionary<string, DateTimeOffset> UnhealthyResolvers =
        new(StringComparer.OrdinalIgnoreCase);

    static readonly HashSet<string> Quad9Addresses = new(StringComparer.OrdinalIgnoreCase)
    {
        "9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11", "9.9.9.10", "149.112.112.10",
        "2620:fe::fe", "2620:fe::9", "2620:fe::fe:11", "2620:fe::11", "2620:fe::fe:10", "2620:fe::10"
    };

    static readonly SocketsHttpHandler SharedHandler = new()
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.All,
        PooledConnectionLifetime = TimeSpan.FromMinutes(PooledConnectionLifetimeMinutes),
        ConnectCallback = static async (context, token) =>
        {
            double effectiveConnectMs = Math.Clamp(
                ConnectTimeout.TotalMilliseconds,
                MinConnectTimeoutMilliseconds,
                Math.Max(MinConnectTimeoutMilliseconds, Timeout.TotalMilliseconds));
            using CancellationTokenSource connectCancellation = CancellationTokenSource.CreateLinkedTokenSource(token);
            connectCancellation.CancelAfter(TimeSpan.FromMilliseconds(effectiveConnectMs));

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(context.DnsEndPoint, connectCancellation.Token)
                    .AsTask()
                    .WaitAsync(connectCancellation.Token)
                    .ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (OperationCanceledException exception) when (!token.IsCancellationRequested)
            {
                socket.Dispose();
                throw new DohConnectTimeoutException(
                    $"Connecting to DoH resolver {context.DnsEndPoint.Host}:{context.DnsEndPoint.Port} timed out after {effectiveConnectMs:0} ms.",
                    exception);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    };

    static readonly HttpClient SharedHttpClient = new(SharedHandler, disposeHandler: false)
    {
        Timeout = ThreadingTimeout.InfiniteTimeSpan
    };

    /// <summary>Represents a TCP connect timeout against a specific DoH resolver so fast failover skips same-resolver retries.</summary>
    /// <param name="message">Timeout diagnostic message.</param>
    /// <param name="inner">Underlying cancellation exception.</param>
    sealed class DohConnectTimeoutException(string message, Exception inner) : IOException(message, inner);

    /// <summary>Validated numeric resolver addresses permitted through the kill switch for pre-Tor lookups.</summary>
    public static IReadOnlyList<string> ResolverAddresses
    {
        get
        {
            List<string> valid = [];
            if (DefaultResolvers is { Length: > 0 } configured)
            {
                foreach (string item in configured)
                {
                    if (NormalizeResolverAddress(item) is string normalized &&
                        !valid.Contains(normalized, StringComparer.OrdinalIgnoreCase))
                    {
                        valid.Add(normalized);
                    }
                }
            }

            if (valid.Count == 0)
            {
                valid.Add(PrimaryQuad9Ipv4);
            }

            return valid;
        }
    }

    #region Resolver Selection And Normalization

    /// <summary>
    /// Normalizes a configured DoH endpoint into a validated public numeric IPv4/IPv6 literal,
    /// returning <c>null</c> for hostnames, loopback, link-local, or invalid addresses.
    /// </summary>
    /// <param name="raw">Raw IP literal or <c>https://IP/</c> URI string.</param>
    /// <returns>Normalized numeric IP literal, or <c>null</c> if invalid.</returns>
    public static string? NormalizeResolverAddress(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string candidate = raw.Trim();
        if (Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri) &&
            uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            candidate = uri.Host;
        }

        candidate = candidate.Trim('[', ']');
        if (candidate.Contains('%'))
        {
            return null;
        }

        if (!IPAddress.TryParse(candidate, out IPAddress? parsed) ||
            parsed.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6) ||
            IPAddress.IsLoopback(parsed) ||
            parsed.Equals(IPAddress.Any) ||
            parsed.Equals(IPAddress.IPv6Any) ||
            parsed.Equals(IPAddress.Broadcast))
        {
            return null;
        }

        if (parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] octets = parsed.GetAddressBytes();
            if (octets[0] == 0 || octets[0] >= 224 || (octets[0] == 169 && octets[1] == 254))
            {
                return null;
            }
        }
        else if (parsed.IsIPv6LinkLocal || parsed.IsIPv6SiteLocal || parsed.IsIPv6Multicast || parsed.ScopeId != 0)
        {
            return null;
        }

        return parsed.ToString();
    }

    /// <summary>Formats a numeric IPv4 or bracketed IPv6 literal for an HTTPS URI authority slot.</summary>
    /// <param name="ipLiteral">Numeric IP address string.</param>
    /// <returns>URI-safe host authority token.</returns>
    public static string FormatUriHost(string ipLiteral) =>
        IPAddress.TryParse(ipLiteral, out IPAddress? parsed) && parsed.AddressFamily == AddressFamily.InterNetworkV6
            ? $"[{parsed}]"
            : ipLiteral;

    /// <summary>
    /// Orders configured DoH resolvers, prioritizing any matching upstream server already configured
    /// on the active adapter and deprioritizing resolvers currently in failure cooldown.
    /// </summary>
    /// <param name="upstreamDnsServers">Optional upstream DNS server list from the active adapter.</param>
    /// <param name="allowIpv6">Optional override indicating whether IPv6 resolvers are usable.</param>
    /// <returns>Ordered numeric DoH resolver addresses.</returns>
    public static IReadOnlyList<string> OrderedResolvers(
        IReadOnlyList<string>? upstreamDnsServers = null,
        bool? allowIpv6 = null)
    {
        IReadOnlyList<string> configuredResolvers = ResolverAddresses;
        bool canUseIpv6 = allowIpv6 ?? NetworkProbe.HasGlobalIpv6();
        IReadOnlyList<string> upstream = upstreamDnsServers ?? NetworkProbe.GetUpstreamDnsServers();
        List<string> ordered = new(configuredResolvers.Count);

        foreach (string rawCandidate in upstream)
        {
            if (NormalizeResolverAddress(rawCandidate) is not string candidate)
            {
                continue;
            }

            string? match = configuredResolvers.FirstOrDefault(
                resolver => resolver.Equals(candidate, StringComparison.OrdinalIgnoreCase));
            if (match is not null && !ordered.Contains(match, StringComparer.OrdinalIgnoreCase))
            {
                ordered.Add(match);
            }
        }

        foreach (string fallback in configuredResolvers)
        {
            if (!ordered.Contains(fallback, StringComparer.OrdinalIgnoreCase))
            {
                ordered.Add(fallback);
            }
        }

        if (!canUseIpv6)
        {
            List<string> ipv4Only = ordered
                .Where(static resolver => IPAddress.TryParse(resolver, out IPAddress? parsed) &&
                                          parsed.AddressFamily == AddressFamily.InterNetwork)
                .ToList();
            if (ipv4Only.Count > 0)
            {
                ordered = ipv4Only;
            }
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        List<string> healthy = new(ordered.Count);
        List<(string Resolver, DateTimeOffset Until)> coolingDown = [];

        foreach (string resolver in ordered)
        {
            if (UnhealthyResolvers.TryGetValue(resolver, out DateTimeOffset until))
            {
                if (until > now)
                {
                    coolingDown.Add((resolver, until));
                    continue;
                }

                UnhealthyResolvers.TryRemove(resolver, out _);
            }

            healthy.Add(resolver);
        }

        if (healthy.Count == 0)
        {
            healthy.AddRange(coolingDown.OrderBy(static item => item.Until).Select(static item => item.Resolver));
        }
        else if (coolingDown.Count > 0)
        {
            healthy.Add(coolingDown.OrderBy(static item => item.Until).First().Resolver);
        }

        return healthy;
    }

    /// <summary>Selects the primary encrypted DoH server for direct-routed excluded applications.</summary>
    /// <param name="upstreamDnsServers">Active adapter upstream DNS servers.</param>
    /// <param name="allowIpv6">Optional IPv6 availability override.</param>
    /// <returns>Numeric IP literal of the selected DoH server.</returns>
    public static string SelectDirectResolver(IReadOnlyList<string> upstreamDnsServers, bool? allowIpv6 = null) =>
        OrderedResolvers(upstreamDnsServers, allowIpv6)[0];

    /// <summary>
    /// Selects the encrypted DoH server used inside Tor (<c>tor-dns</c>), preferring no-ECS Quad9
    /// (<c>9.9.9.9</c>) over ECS variants while respecting explicit Cloudflare adapter preferences.
    /// </summary>
    /// <param name="upstreamDnsServers">Active adapter upstream DNS servers.</param>
    /// <returns>Numeric IP literal of the DoH server routed over Tor.</returns>
    public static string SelectTorResolver(IReadOnlyList<string> upstreamDnsServers)
    {
        IReadOnlyList<string> configured = ResolverAddresses;
        foreach (string rawCandidate in upstreamDnsServers)
        {
            if (NormalizeResolverAddress(rawCandidate) is not string candidate)
            {
                continue;
            }

            if (Quad9Addresses.Contains(candidate))
            {
                if (configured.Any(static resolver => resolver.Equals(PrimaryQuad9Ipv4, StringComparison.OrdinalIgnoreCase)))
                {
                    return PrimaryQuad9Ipv4;
                }

                string? firstQuad9 = configured.FirstOrDefault(static resolver => Quad9Addresses.Contains(resolver));
                if (firstQuad9 is not null)
                {
                    return firstQuad9;
                }
            }

            if ((string.Equals(candidate, "1.1.1.1", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(candidate, "1.0.0.1", StringComparison.OrdinalIgnoreCase)) &&
                configured.Any(resolver => resolver.Equals(candidate, StringComparison.OrdinalIgnoreCase)))
            {
                return candidate;
            }
        }

        return configured.FirstOrDefault(static resolver => resolver.Equals(PrimaryQuad9Ipv4, StringComparison.OrdinalIgnoreCase))
            ?? configured.FirstOrDefault(static resolver => Quad9Addresses.Contains(resolver))
            ?? configured[0];
    }

    #endregion

    #region Encrypted Resolution And Wire Codec

    /// <summary>
    /// Resolves <paramref name="hostname"/> over HTTPS (preferring A records, then AAAA when global
    /// IPv6 exists), returning an empty list instead of throwing when all resolvers fail.
    /// </summary>
    /// <param name="hostname">Domain name to resolve.</param>
    /// <param name="cancellationToken">Cancellation token aborting active requests.</param>
    /// <param name="upstreamDnsServers">Optional upstream DNS hint list.</param>
    /// <returns>Resolved IP addresses, or an empty list on failure.</returns>
    public static async Task<IReadOnlyList<IPAddress>> ResolveAsync(
        string hostname,
        CancellationToken cancellationToken,
        IReadOnlyList<string>? upstreamDnsServers = null)
    {
        if (string.IsNullOrWhiteSpace(hostname))
        {
            return [];
        }

        try
        {
            _ = BuildWireQuery(hostname, RecordTypeA);
        }
        catch (ArgumentException exception)
        {
            Log($"Encrypted DNS: skipping malformed hostname '{hostname}' ({exception.Message})", isRun: IsLogEnabled);
            return [];
        }

        bool hasGlobalIpv6 = NetworkProbe.HasGlobalIpv6();
        ushort[] recordTypes = hasGlobalIpv6 ? [RecordTypeA, RecordTypeAaaa] : [RecordTypeA];

        foreach (ushort recordType in recordTypes)
        {
            IReadOnlyList<IPAddress> resolved = await ResolveRecordTypeAsync(
                hostname,
                recordType,
                hasGlobalIpv6,
                upstreamDnsServers,
                cancellationToken).ConfigureAwait(false);
            if (resolved.Count > 0)
            {
                return resolved;
            }
        }

        return [];
    }

    /// <summary>
    /// Resolves both IPv4 (<c>A</c>) and, when global IPv6 is active, IPv6 (<c>AAAA</c>) records so
    /// hosts-file entries cover both families without triggering plaintext <c>AAAA</c> leaks.
    /// </summary>
    /// <param name="hostname">Domain name to resolve.</param>
    /// <param name="cancellationToken">Cancellation token aborting active requests.</param>
    /// <param name="upstreamDnsServers">Optional upstream DNS hint list.</param>
    /// <returns>Up to one IPv4 and one IPv6 address.</returns>
    public static async Task<IReadOnlyList<IPAddress>> ResolveAllFamiliesAsync(
        string hostname,
        CancellationToken cancellationToken,
        IReadOnlyList<string>? upstreamDnsServers = null)
    {
        if (string.IsNullOrWhiteSpace(hostname))
        {
            return [];
        }

        try
        {
            _ = BuildWireQuery(hostname, RecordTypeA);
        }
        catch (ArgumentException exception)
        {
            Log($"Encrypted DNS: skipping malformed hostname '{hostname}' ({exception.Message})", isRun: IsLogEnabled);
            return [];
        }

        bool hasGlobalIpv6 = NetworkProbe.HasGlobalIpv6();
        List<IPAddress> results = new(2);

        IReadOnlyList<IPAddress> ipv4 = await ResolveRecordTypeAsync(
            hostname,
            RecordTypeA,
            hasGlobalIpv6,
            upstreamDnsServers,
            cancellationToken).ConfigureAwait(false);
        if (ipv4.Count > 0)
        {
            results.Add(ipv4[0]);
        }

        if (hasGlobalIpv6)
        {
            IReadOnlyList<IPAddress> ipv6 = await ResolveRecordTypeAsync(
                hostname,
                RecordTypeAaaa,
                hasGlobalIpv6,
                upstreamDnsServers,
                cancellationToken).ConfigureAwait(false);
            if (ipv6.Count > 0)
            {
                results.Add(ipv6[0]);
            }
        }

        return results;
    }

    /// <summary>Builds an RFC 1035 / RFC 8484 standard DNS wire query packet with transaction ID 0.</summary>
    /// <param name="hostname">Domain name to encode (supports IDN punycode).</param>
    /// <param name="recordType">DNS QTYPE value (defaults to <c>1</c> for <c>A</c>).</param>
    /// <returns>Encoded DNS wire packet bytes.</returns>
    public static byte[] BuildWireQuery(string hostname, ushort recordType = RecordTypeA)
    {
        string cleanName = hostname.Trim().TrimEnd('.');
        string[] labels = cleanName.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length == 0)
        {
            throw new ArgumentException("Hostname contains no DNS labels.", nameof(hostname));
        }

        using var buffer = new MemoryStream(64);
        ReadOnlySpan<byte> header = [0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        buffer.Write(header);

        var idnMapping = new IdnMapping();
        foreach (string rawLabel in labels)
        {
            string punycode = idnMapping.GetAscii(rawLabel);
            byte[] labelBytes = Encoding.ASCII.GetBytes(punycode);
            if (labelBytes.Length is 0 or > MaxDnsLabelLength)
            {
                throw new ArgumentException($"Invalid DNS label length in '{hostname}'.", nameof(hostname));
            }

            buffer.WriteByte((byte)labelBytes.Length);
            buffer.Write(labelBytes);
        }

        ReadOnlySpan<byte> tail =
        [
            0x00,
            (byte)(recordType >> 8),
            (byte)(recordType & 0xFF),
            0x00,
            (byte)DnsClassInternet
        ];
        buffer.Write(tail);
        return buffer.ToArray();
    }

    /// <summary>Extracts IPv4 <c>A</c> records from a DNS wireformat response packet.</summary>
    /// <param name="packet">Raw DNS response bytes.</param>
    /// <returns>Parsed IPv4 addresses.</returns>
    public static IReadOnlyList<IPAddress> ParseWireAnswerARecords(ReadOnlySpan<byte> packet) =>
        ParseWireAnswerRecords(packet, expectedRecordType: RecordTypeA).Addresses;

    /// <summary>Extracts answer IP records and any first CNAME target from a DNS wireformat response.</summary>
    /// <param name="packet">Raw DNS response bytes.</param>
    /// <param name="expectedRecordType">Expected DNS QTYPE (<c>1</c> for A, <c>28</c> for AAAA).</param>
    /// <returns>Matching IP addresses and optional CNAME target hostname.</returns>
    public static (IReadOnlyList<IPAddress> Addresses, string? CnameTarget) ParseWireAnswerRecords(
        ReadOnlySpan<byte> packet,
        ushort expectedRecordType = RecordTypeA)
    {
        (IReadOnlyList<IPAddress> addresses, string? cnameTarget, _) =
            ParseWireAnswerRecordsWithRcode(packet, expectedRecordType);
        return (addresses, cnameTarget);
    }

    /// <summary>Extracts answer IP records, first CNAME target, and DNS RCODE from a wireformat response.</summary>
    /// <param name="packet">Raw DNS response bytes.</param>
    /// <param name="expectedRecordType">Expected DNS QTYPE (<c>1</c> for A, <c>28</c> for AAAA).</param>
    /// <returns>Matching IP addresses, optional CNAME target, and DNS response code (<c>-1</c> if malformed).</returns>
    public static (IReadOnlyList<IPAddress> Addresses, string? CnameTarget, int Rcode) ParseWireAnswerRecordsWithRcode(
        ReadOnlySpan<byte> packet,
        ushort expectedRecordType = RecordTypeA)
    {
        if (packet.Length < DnsHeaderLength ||
            (packet[2] & DnsFlagResponseMask) == 0 ||
            (packet[2] & DnsFlagTruncatedMask) != 0)
        {
            return ([], null, -1);
        }

        int responseCode = packet[3] & 0x0F;
        if (responseCode != RcodeNoError)
        {
            return ([], null, responseCode);
        }

        int questionCount = (packet[4] << 8) | packet[5];
        int answerCount = (packet[6] << 8) | packet[7];
        int offset = DnsHeaderLength;

        for (int questionIndex = 0; questionIndex < questionCount; questionIndex++)
        {
            if (!TrySkipName(packet, ref offset) || offset + 4 > packet.Length)
            {
                return ([], null, -1);
            }

            offset += 4;
        }

        List<IPAddress> results = [];
        string? cnameTarget = null;
        for (int answerIndex = 0; answerIndex < answerCount; answerIndex++)
        {
            if (!TrySkipName(packet, ref offset) || offset + 10 > packet.Length)
            {
                return ([], null, -1);
            }

            int recordType = (packet[offset] << 8) | packet[offset + 1];
            int dnsClass = (packet[offset + 2] << 8) | packet[offset + 3];
            int dataLength = (packet[offset + 8] << 8) | packet[offset + 9];
            offset += 10;

            if (offset + dataLength > packet.Length)
            {
                return ([], null, -1);
            }

            if (dnsClass == DnsClassInternet)
            {
                if (expectedRecordType == RecordTypeA && recordType == RecordTypeA && dataLength == Ipv4ByteLength)
                {
                    results.Add(new IPAddress(packet.Slice(offset, Ipv4ByteLength)));
                }
                else if (expectedRecordType == RecordTypeAaaa && recordType == RecordTypeAaaa && dataLength == Ipv6ByteLength)
                {
                    results.Add(new IPAddress(packet.Slice(offset, Ipv6ByteLength)));
                }
                else if (recordType == RecordTypeCname && cnameTarget is null)
                {
                    int recordDataOffset = offset;
                    if (TryReadName(packet, ref recordDataOffset, out string decodedName) &&
                        !string.IsNullOrWhiteSpace(decodedName))
                    {
                        cnameTarget = decodedName;
                    }
                }
            }

            offset += dataLength;
        }

        return (results, cnameTarget, responseCode);
    }

    /// <summary>Queries ordered DoH resolvers for one DNS record type, tracking resolver health and NXDOMAIN consensus.</summary>
    /// <param name="hostname">Domain name to query.</param>
    /// <param name="recordType">DNS QTYPE (<c>A</c> or <c>AAAA</c>).</param>
    /// <param name="allowIpv6Resolvers">Whether IPv6 DoH endpoints may be contacted.</param>
    /// <param name="upstreamDnsServers">Optional adapter upstream DNS hints.</param>
    /// <param name="cancellationToken">Cancellation token aborting active requests.</param>
    /// <returns>Resolved IP addresses, or empty when no records exist or all resolvers fail.</returns>
    static async Task<IReadOnlyList<IPAddress>> ResolveRecordTypeAsync(
        string hostname,
        ushort recordType,
        bool allowIpv6Resolvers,
        IReadOnlyList<string>? upstreamDnsServers,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<string> resolvers = OrderedResolvers(upstreamDnsServers, allowIpv6: allowIpv6Resolvers);
        int nxDomainAgreements = 0;
        string recordLabel = recordType == RecordTypeAaaa ? "AAAA" : "A";

        foreach (string resolver in resolvers)
        {
            try
            {
                (IReadOnlyList<IPAddress> addresses, int responseCode) = await ExecuteResilientlyAsync(
                    token => QueryWithCnameFollowAsync(resolver, hostname, recordType, token),
                    exception => !IsDohConnectTimeout(exception) &&
                                 (exception is HttpRequestException or IOException or TimeoutRejectedException ||
                                  (exception is TaskCanceledException && !cancellationToken.IsCancellationRequested)),
                    cancellationToken,
                    retryCount: Math.Max(0, QueryRetryCount),
                    attemptTimeout: Timeout,
                    totalTimeout: TotalTimeout).ConfigureAwait(false);

                if (addresses.Count > 0)
                {
                    UnhealthyResolvers.TryRemove(resolver, out _);
                    Log($"Encrypted DNS: {hostname} ({recordLabel}) resolved via {resolver} -> {string.Join(", ", addresses)}", isRun: IsLogEnabled);
                    return addresses;
                }

                if (responseCode == RcodeNoError)
                {
                    UnhealthyResolvers.TryRemove(resolver, out _);
                    Log($"Encrypted DNS: {resolver} returned authoritative NODATA for {hostname} ({recordLabel})", isRun: IsLogEnabled);
                    break;
                }

                if (responseCode == RcodeNxDomain)
                {
                    UnhealthyResolvers.TryRemove(resolver, out _);
                    nxDomainAgreements++;
                    Log($"Encrypted DNS: {resolver} returned NXDOMAIN for {hostname} (agreement #{nxDomainAgreements})", isRun: IsLogEnabled);
                    if (nxDomainAgreements >= NxDomainAgreementThreshold)
                    {
                        break;
                    }

                    continue;
                }

                UnhealthyResolvers[resolver] = DateTimeOffset.UtcNow + UnhealthyResolverCooldown;
                Log($"Encrypted DNS: {resolver} returned non-success RCODE {responseCode} for {hostname}; trying next resolver", isRun: IsLogEnabled);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (ArgumentException exception)
            {
                Log($"Encrypted DNS: invalid query label during CNAME follow for {hostname}: {exception.Message}", isRun: IsLogEnabled);
                return [];
            }
            catch (Exception exception)
            {
                UnhealthyResolvers[resolver] = DateTimeOffset.UtcNow + UnhealthyResolverCooldown;
                Log($"Encrypted DNS: {resolver} failed for {hostname}: {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
            }
        }

        return [];
    }

    /// <summary>Checks whether <paramref name="exception"/> represents an inner DoH TCP connect timeout.</summary>
    /// <param name="exception">Candidate exception thrown by the HTTP pipeline.</param>
    /// <returns><c>true</c> when <paramref name="exception"/> or its direct inner exception is <see cref="DohConnectTimeoutException"/>.</returns>
    static bool IsDohConnectTimeout(Exception exception) =>
        exception is DohConnectTimeoutException || exception.InnerException is DohConnectTimeoutException;

    /// <summary>Queries <paramref name="resolver"/> for <paramref name="hostname"/>, following bounded CNAME chains up to <see cref="MaxCnameDepth"/>.</summary>
    /// <param name="resolver">Numeric IP literal of the target DoH server.</param>
    /// <param name="hostname">Initial domain name to query.</param>
    /// <param name="recordType">Desired terminal record type (<c>A</c> or <c>AAAA</c>).</param>
    /// <param name="cancellationToken">Cancellation token aborting the query.</param>
    /// <returns>Resolved IP addresses and authoritative DNS RCODE (<c>-1</c> if malformed or CNAME depth was exceeded).</returns>
    static async Task<(IReadOnlyList<IPAddress> Addresses, int Rcode)> QueryWithCnameFollowAsync(
        string resolver,
        string hostname,
        ushort recordType,
        CancellationToken cancellationToken)
    {
        string currentName = hostname;
        int maxDepth = Math.Clamp(MaxCnameDepth, 1, 16);

        for (int depth = 0; depth < maxDepth; depth++)
        {
            byte[] payload = await QueryRawAsync(resolver, currentName, recordType, cancellationToken).ConfigureAwait(false);
            (IReadOnlyList<IPAddress> records, string? cnameTarget, int responseCode) =
                ParseWireAnswerRecordsWithRcode(payload, recordType);

            if (records.Count > 0)
            {
                return (records, responseCode);
            }

            if (responseCode != RcodeNoError ||
                string.IsNullOrWhiteSpace(cnameTarget) ||
                cnameTarget.Equals(currentName, StringComparison.OrdinalIgnoreCase))
            {
                return ([], responseCode);
            }

            currentName = cnameTarget;
        }

        return ([], -1);
    }

    /// <summary>Sends a single RFC 8484 GET request to <paramref name="resolver"/> and validates its <c>application/dns-message</c> response.</summary>
    /// <param name="resolver">Numeric IP literal of the target DoH server.</param>
    /// <param name="hostname">Domain name to encode in the wire query.</param>
    /// <param name="recordType">DNS QTYPE value.</param>
    /// <param name="cancellationToken">Cancellation token enforced via <see cref="Task.WaitAsync(CancellationToken)"/>.</param>
    /// <returns>Validated raw DNS wireformat response bytes.</returns>
    static async Task<byte[]> QueryRawAsync(
        string resolver,
        string hostname,
        ushort recordType,
        CancellationToken cancellationToken)
    {
        byte[] wireQuery = BuildWireQuery(hostname, recordType);
        string base64Url = Convert.ToBase64String(wireQuery)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"https://{FormatUriHost(resolver)}{DefaultDohPath}?dns={base64Url}")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower
        };

        request.Headers.Accept.ParseAdd(DohMediaType);

        using HttpResponseMessage response = await SharedHttpClient
            .SendAsync(request, cancellationToken)
            .WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        return await ReadValidatedWireResponseAsync(resolver, response, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Extracts the first question's domain name, QTYPE, and end byte offset from a DNS wire packet.</summary>
    /// <param name="packet">Raw DNS wire query packet.</param>
    /// <param name="qname">Decoded lowercase domain name.</param>
    /// <param name="qtype">Numeric DNS QTYPE.</param>
    /// <param name="questionEndOffset">Byte offset immediately after the first question entry.</param>
    /// <returns><c>true</c> when a valid question was decoded; otherwise <c>false</c>.</returns>
    public static bool TryParseWireQuestion(ReadOnlySpan<byte> packet, out string qname, out ushort qtype, out int questionEndOffset)
    {
        qname = string.Empty;
        qtype = 0;
        questionEndOffset = 0;
        if (packet.Length < DnsHeaderLength || BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2)) < 1)
        {
            return false;
        }

        int offset = DnsHeaderLength;
        if (!TryReadName(packet, ref offset, out string decodedName) || offset + 4 > packet.Length)
        {
            return false;
        }

        qname = decodedName.TrimEnd('.').ToLowerInvariant();
        qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
        questionEndOffset = offset + 4;
        return qname.Length > 0;
    }

    /// <summary>Builds a DNS wire reply echoing the caller's first question with zero answers and <paramref name="rcode"/>.</summary>
    /// <param name="query">Original raw DNS wire query packet.</param>
    /// <param name="questionEndOffset">End byte offset of the first question inside <paramref name="query"/>.</param>
    /// <param name="rcode">Response code (<c>0</c> = NOERROR, <c>3</c> = NXDOMAIN).</param>
    /// <returns>Encoded DNS wire reply bytes.</returns>
    public static byte[] BuildEmptyWireReply(ReadOnlySpan<byte> query, int questionEndOffset, byte rcode)
    {
        int length = Math.Min(questionEndOffset, query.Length);
        byte[] reply = new byte[length];
        query[..length].CopyTo(reply);
        reply[2] = (byte)(0x80 | (query[2] & 0x01));
        reply[3] = (byte)(0x80 | (rcode & 0x0F));
        reply[4] = 0x00;
        reply[5] = 0x01;
        reply.AsSpan(6, Math.Min(6, reply.Length - 6)).Clear();
        return reply;
    }

    /// <summary>Forwards a raw RFC 8484 DNS wire query via DoH either directly through <see cref="SharedHttpClient"/> or over <paramref name="torClient"/>.</summary>
    /// <param name="query">Raw DNS wire query bytes.</param>
    /// <param name="viaTor"><c>true</c> to send through <paramref name="torClient"/>; <c>false</c> to use ordered direct resolvers.</param>
    /// <param name="torClient">SOCKS5-proxied Tor <see cref="HttpClient"/> required when <paramref name="viaTor"/> is <c>true</c>.</param>
    /// <param name="upstreamDnsServers">Optional adapter DNS hints for resolver ordering.</param>
    /// <param name="allowIpv6">Whether IPv6 direct resolvers may be contacted.</param>
    /// <param name="timeout">Per-attempt DoH HTTP timeout.</param>
    /// <param name="cancellationToken">Outer cancellation token.</param>
    /// <returns>Validated raw DNS wire response bytes, or <c>null</c> when every resolver fails.</returns>
    public static async Task<byte[]?> ForwardWireQueryAsync(
        byte[] query,
        bool viaTor,
        HttpClient? torClient,
        IReadOnlyList<string>? upstreamDnsServers,
        bool allowIpv6,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<string> resolvers = viaTor
            ? [SelectTorResolver(upstreamDnsServers ?? [])]
            : OrderedResolvers(upstreamDnsServers, allowIpv6);
        HttpClient client = viaTor
            ? torClient ?? throw new ArgumentNullException(nameof(torClient))
            : SharedHttpClient;
        TimeSpan effectiveTimeout = timeout > TimeSpan.Zero ? timeout : Timeout;
        TimeSpan totalTimeout = effectiveTimeout + effectiveTimeout + TimeSpan.FromSeconds(1);

        foreach (string resolver in resolvers)
        {
            try
            {
                byte[] payload = await ExecuteResilientlyAsync(
                    async token =>
                    {
                        using var request = new HttpRequestMessage(
                            HttpMethod.Post,
                            $"https://{FormatUriHost(resolver)}{DefaultDohPath}")
                        {
                            Version = HttpVersion.Version20,
                            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
                            Content = new ByteArrayContent(query)
                        };
                        request.Content.Headers.ContentType = new MediaTypeHeaderValue(DohMediaType);
                        request.Headers.Accept.ParseAdd(DohMediaType);

                        using HttpResponseMessage response = await client
                            .SendAsync(request, token)
                            .WaitAsync(token)
                            .ConfigureAwait(false);
                        response.EnsureSuccessStatusCode();
                        return await ReadValidatedWireResponseAsync(resolver, response, token).ConfigureAwait(false);
                    },
                    exception => !viaTor && !IsDohConnectTimeout(exception) &&
                                 (exception is HttpRequestException or IOException or TimeoutRejectedException ||
                                  (exception is TaskCanceledException && !cancellationToken.IsCancellationRequested)),
                    cancellationToken,
                    retryCount: viaTor ? 0 : Math.Max(0, QueryRetryCount),
                    attemptTimeout: effectiveTimeout,
                    totalTimeout: totalTimeout,
                    operationName: nameof(ForwardWireQueryAsync),
                    logRoutineAttempts: false).ConfigureAwait(false);

                UnhealthyResolvers.TryRemove(resolver, out _);
                return payload;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return null;
            }
            catch (Exception exception)
            {
                if (!viaTor)
                {
                    UnhealthyResolvers[resolver] = DateTimeOffset.UtcNow + UnhealthyResolverCooldown;
                }

                Log($"Encrypted DNS wire forward ({(viaTor ? "tor" : "direct")}:{resolver}) failed: {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
            }
        }

        return null;
    }

    /// <summary>Validates DoH <c>Content-Type</c> and maximum wire payload size before returning response bytes.</summary>
    /// <param name="resolver">Target resolver IP for diagnostic messages.</param>
    /// <param name="response">Completed HTTP response.</param>
    /// <param name="cancellationToken">Cancellation token enforced with <see cref="Task.WaitAsync(CancellationToken)"/>.</param>
    /// <returns>Validated DNS wire payload bytes.</returns>
    static async Task<byte[]> ReadValidatedWireResponseAsync(
        string resolver,
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentType?.MediaType is { Length: > 0 } mediaType &&
            !mediaType.Equals(DohMediaType, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException($"DoH resolver {resolver} returned unexpected Content-Type '{mediaType}'.");
        }

        if (response.Content.Headers.ContentLength is > MaxDnsWireResponseBytes)
        {
            throw new InvalidDataException($"DoH resolver {resolver} returned oversized payload ({response.Content.Headers.ContentLength} bytes).");
        }

        byte[] payload = await response.Content
            .ReadAsByteArrayAsync(cancellationToken)
            .WaitAsync(cancellationToken)
            .ConfigureAwait(false);
        return payload.Length > MaxDnsWireResponseBytes
            ? throw new InvalidDataException($"DoH resolver {resolver} returned oversized payload ({payload.Length} bytes).")
            : payload;
    }

    /// <summary>Decodes a potentially pointer-compressed RFC 1035 domain name starting at <paramref name="offset"/>.</summary>
    /// <param name="packet">Complete DNS wire packet.</param>
    /// <param name="offset">Byte offset updated past the name field in the outer stream.</param>
    /// <param name="name">Decoded dot-joined domain name when successful.</param>
    /// <returns><c>true</c> when the name decoded within packet and pointer-jump bounds; otherwise <c>false</c>.</returns>
    static bool TryReadName(ReadOnlySpan<byte> packet, ref int offset, out string name)
    {
        name = string.Empty;
        List<string> labels = [];
        int current = offset;
        bool hasJumped = false;
        int jumps = 0;

        while (current < packet.Length && jumps++ < MaxDnsPointerJumps)
        {
            byte length = packet[current];
            if (length == 0)
            {
                if (!hasJumped)
                {
                    offset = current + 1;
                }

                name = string.Join('.', labels);
                return true;
            }

            if ((length & DnsCompressionMask) == DnsCompressionMask)
            {
                if (current + 1 >= packet.Length)
                {
                    return false;
                }

                int pointer = ((length & DnsCompressionPointerMask) << 8) | packet[current + 1];
                if (pointer >= packet.Length)
                {
                    return false;
                }

                if (!hasJumped)
                {
                    offset = current + 2;
                    hasJumped = true;
                }

                current = pointer;
                continue;
            }

            if ((length & DnsCompressionMask) != 0 || current + 1 + length > packet.Length)
            {
                return false;
            }

            labels.Add(Encoding.ASCII.GetString(packet.Slice(current + 1, length)));
            current += 1 + length;
        }

        return false;
    }

    /// <summary>Advances <paramref name="offset"/> past an RFC 1035 domain name or compression pointer with bounded jumps.</summary>
    /// <param name="packet">Complete DNS wire packet.</param>
    /// <param name="offset">Current byte offset updated past the name field.</param>
    /// <returns><c>true</c> when the name bounds are valid; otherwise <c>false</c>.</returns>
    static bool TrySkipName(ReadOnlySpan<byte> packet, ref int offset)
    {
        int jumps = 0;
        while (offset < packet.Length && jumps++ < MaxDnsPointerJumps)
        {
            byte length = packet[offset];
            if (length == 0)
            {
                offset++;
                return true;
            }

            if ((length & DnsCompressionMask) == DnsCompressionMask)
            {
                if (offset + 1 >= packet.Length)
                {
                    return false;
                }

                offset += 2;
                return true;
            }

            if ((length & DnsCompressionMask) != 0 || offset + 1 + length > packet.Length)
            {
                return false;
            }

            offset += 1 + length;
        }

        return false;
    }

    #endregion
}
