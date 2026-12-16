using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace TorVpnForWindows.Core;

/// <summary>
/// Resolves a name without letting anyone on the network read the question.
///
/// A bridge exists to hide that Tor is in use, and the ordinary resolver undoes that before the
/// first packet of the tunnel is sent: meek has to look up the site it hides behind, snowflake has
/// to look up its broker and its helper servers, and each of those questions travels to the
/// network's own resolver in the clear, where it is answered and logged. The names in question sit
/// in a public file, so a logged query for one is as good as a signed statement.
///
/// The question is asked over HTTPS instead. What leaves the machine is one encrypted request to a
/// well known public resolver, which is what a great many programs do all day and says nothing
/// about what was asked.
///
/// The resolvers are addressed by number rather than by name. Asking the ordinary resolver where
/// the encrypted resolver lives would put the whole exercise back where it started.
/// </summary>
public static class EncryptedDns
{
    const bool IsLogEnabled = true;
    public const int DefaultHttpsPort = 443;
    public const string DefaultDohPath = "/dns-query";
    private static readonly TimeSpan UnhealthyResolverCooldown = TimeSpan.FromMinutes(2);
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> UnhealthyResolvers =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Public DNS-over-HTTPS resolvers whose TLS certificates carry their numeric IP in Subject
    /// Alternative Name, ordered with Quad9 first and Cloudflare as last-resort fallback. All of
    /// them speak standard RFC 8484 binary DNS wireformat (<c>application/dns-message</c>).
    /// </summary>
    [ShowInUI(Effect = TorVpnForWindows.Config.SettingsEffect.Connection, Order = 1)]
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

    private static readonly HashSet<string> Quad9Addresses = new(StringComparer.OrdinalIgnoreCase)
    {
        "9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11", "9.9.9.10", "149.112.112.10",
        "2620:fe::fe", "2620:fe::9", "2620:fe::fe:11", "2620:fe::11", "2620:fe::fe:10", "2620:fe::10"
    };

    /// <summary>
    /// Normalizes a configured DoH entry into a clean numeric IP literal (supporting bare IPv4,
    /// bare IPv6, bracketed IPv6, or an https://IP/ URL), returning null when invalid so a malformed
    /// override never produces an invalid URI or triggers a plaintext DNS lookup.
    /// </summary>
    public static string? NormalizeResolverAddress(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var candidate = raw.Trim();
        if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) &&
            uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            candidate = uri.Host;
        }

        candidate = candidate.Trim('[', ']');
        if (IPAddress.TryParse(candidate, out var parsed) &&
            parsed.AddressFamily is System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6 &&
            !IPAddress.IsLoopback(parsed) &&
            !parsed.Equals(IPAddress.Any) &&
            !parsed.Equals(IPAddress.IPv6Any))
        {
            return parsed.ToString();
        }

        return null;
    }

    /// <summary>
    /// Formats a numeric IPv4 or IPv6 address for the authority host slot of an HTTPS URI.
    /// </summary>
    public static string FormatUriHost(string ipLiteral) =>
        IPAddress.TryParse(ipLiteral, out var parsed) && parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{parsed}]"
            : ipLiteral;

    /// <summary>
    /// The validated numeric addresses the kill switch lets through for pre-Tor bridge hostname lookups.
    /// Exposed so that the permit and the resolver cannot drift apart.
    /// </summary>
    public static IReadOnlyList<string> ResolverAddresses
    {
        get
        {
            var valid = new List<string>();
            if (DefaultResolvers is { Length: > 0 } configured)
            {
                foreach (var item in configured)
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
                valid.Add("9.9.9.9");
            }

            return valid;
        }
    }

    /// <summary>
    /// Orders the encrypted resolvers so any verified DoH server already configured on the
    /// machine's active network adapter (for example Quad9 9.9.9.11 or Cloudflare 1.1.1.1) is
    /// queried first, followed by the remaining fallbacks, while temporarily deprioritizing
    /// resolvers that recently timed out on the current network.
    /// </summary>
    public static IReadOnlyList<string> OrderedResolvers(IReadOnlyList<string>? upstreamDnsServers = null)
    {
        var configuredResolvers = ResolverAddresses;
        var upstream = upstreamDnsServers ?? NetworkProbe.GetUpstreamDnsServers();
        var ordered = new List<string>(configuredResolvers.Count);

        foreach (var rawCandidate in upstream)
        {
            if (NormalizeResolverAddress(rawCandidate) is not string candidate)
            {
                continue;
            }

            var match = configuredResolvers.FirstOrDefault(r => r.Equals(candidate, StringComparison.OrdinalIgnoreCase));
            if (match is not null && !ordered.Contains(match, StringComparer.OrdinalIgnoreCase))
            {
                ordered.Add(match);
            }
        }

        foreach (var fallback in configuredResolvers)
        {
            if (!ordered.Contains(fallback, StringComparer.OrdinalIgnoreCase))
            {
                ordered.Add(fallback);
            }
        }

        var now = DateTimeOffset.UtcNow;
        var healthy = new List<string>(ordered.Count);
        var coolingDown = new List<string>();

        foreach (var resolver in ordered)
        {
            if (UnhealthyResolvers.TryGetValue(resolver, out var until))
            {
                if (until > now)
                {
                    coolingDown.Add(resolver);
                    continue;
                }

                UnhealthyResolvers.TryRemove(resolver, out _);
            }

            healthy.Add(resolver);
        }

        healthy.AddRange(coolingDown);
        return healthy;
    }

    /// <summary>
    /// Picks the encrypted DoH server for excluded direct traffic, honouring the machine's
    /// configured upstream DoH address (such as Quad9 9.9.9.11 or 9.9.9.9) before falling back.
    /// </summary>
    public static string SelectDirectResolver(IReadOnlyList<string> upstreamDnsServers) =>
        OrderedResolvers(upstreamDnsServers)[0];

    /// <summary>
    /// Picks the encrypted DoH server used inside Tor (<c>tor-dns</c>). When the machine is
    /// configured for Quad9 (including 9.9.9.11 ECS), 9.9.9.9 (no-ECS) is preferred inside Tor so
    /// exit subnet metadata is not attached unnecessarily; when Cloudflare is explicitly configured
    /// on the adapter and allowed by <see cref="ResolverAddresses"/>, it is honoured.
    /// </summary>
    public static string SelectTorResolver(IReadOnlyList<string> upstreamDnsServers)
    {
        var configured = ResolverAddresses;
        foreach (var rawCandidate in upstreamDnsServers)
        {
            if (NormalizeResolverAddress(rawCandidate) is not string candidate)
            {
                continue;
            }

            if (Quad9Addresses.Contains(candidate))
            {
                if (configured.Any(r => r.Equals("9.9.9.9", StringComparison.OrdinalIgnoreCase)))
                {
                    return "9.9.9.9";
                }

                var firstQuad9 = configured.FirstOrDefault(r => Quad9Addresses.Contains(r));
                if (firstQuad9 is not null)
                {
                    return firstQuad9;
                }
            }

            if ((string.Equals(candidate, "1.1.1.1", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(candidate, "1.0.0.1", StringComparison.OrdinalIgnoreCase)) &&
                configured.Any(r => r.Equals(candidate, StringComparison.OrdinalIgnoreCase)))
            {
                return candidate;
            }
        }

        return configured.FirstOrDefault(r => r.Equals("9.9.9.9", StringComparison.OrdinalIgnoreCase))
            ?? configured.FirstOrDefault(r => Quad9Addresses.Contains(r))
            ?? configured[0];
    }

    [ShowInUI(Min = 2, Max = 60, Order = 2)]
    public static TimeSpan Timeout = TimeSpan.FromSeconds(10);

    [ShowInUI(Min = 0, Max = 5, Order = 3)]
    public static int QueryRetryCount = 1;

    [ShowInUI(Min = 3, Max = 120, Order = 4)]
    public static TimeSpan TotalTimeout = TimeSpan.FromSeconds(21);

    /// <summary>
    /// Looks the name up and returns its addresses, or an empty list when every resolver failed.
    /// Never throws for a failed lookup: the caller has a fallback and a thrown exception here would
    /// take down a connection attempt over something that is allowed to fail.
    /// </summary>
    public static async Task<IReadOnlyList<IPAddress>> ResolveAsync(
        string hostname,
        CancellationToken cancellationToken,
        IReadOnlyList<string>? upstreamDnsServers = null)
    {
        if (string.IsNullOrWhiteSpace(hostname))
        {
            return [];
        }

        var resolvers = OrderedResolvers(upstreamDnsServers);
        ushort[] recordTypes = NetworkProbe.HasGlobalIpv6() ? [(ushort)1, (ushort)28] : [(ushort)1];

        foreach (var recordType in recordTypes)
        {
            foreach (var resolver in resolvers)
            {
                try
                {
                    var addresses = await ExecuteResilientlyAsync(
                        token => QueryWithCnameFollowAsync(resolver, hostname, recordType, token),
                        static exception => exception is HttpRequestException or IOException or Polly.Timeout.TimeoutRejectedException,
                        cancellationToken, retryCount: Math.Max(0, QueryRetryCount), attemptTimeout: Timeout,
                        totalTimeout: TotalTimeout).ConfigureAwait(false);

                    UnhealthyResolvers.TryRemove(resolver, out _);

                    if (addresses.Count > 0)
                    {
                        Log($"Encrypted DNS: {hostname} resolved via {resolver} -> {string.Join(", ", addresses)}", isRun: IsLogEnabled);
                        return addresses;
                    }

                    Log($"Encrypted DNS: {resolver} returned no {(recordType == 28 ? "AAAA" : "A")} record for {hostname}", isRun: IsLogEnabled);
                    break; // Authoritative empty/NXDOMAIN answer from a working resolver; no need to ask 7 other resolvers the same question.
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    UnhealthyResolvers[resolver] = DateTimeOffset.UtcNow + UnhealthyResolverCooldown;
                    Log($"Encrypted DNS: {resolver} failed for {hostname}: {ex.GetType().Name}: {ex.Message}", isRun: IsLogEnabled);
                }
            }
        }

        return [];
    }

    private static async Task<IReadOnlyList<IPAddress>> QueryWithCnameFollowAsync(
        string resolver,
        string hostname,
        ushort recordType,
        CancellationToken cancellationToken)
    {
        var currentName = hostname;
        for (var depth = 0; depth < 4; depth++)
        {
            var payload = await QueryRawAsync(resolver, currentName, recordType, cancellationToken).ConfigureAwait(false);
            var (records, cnameTarget) = ParseWireAnswerRecords(payload, recordType);
            if (records.Count > 0)
            {
                return records;
            }

            if (string.IsNullOrWhiteSpace(cnameTarget) ||
                cnameTarget.Equals(currentName, StringComparison.OrdinalIgnoreCase))
            {
                return [];
            }

            currentName = cnameTarget;
        }

        return [];
    }

    private static async Task<byte[]> QueryRawAsync(
        string resolver,
        string hostname,
        ushort recordType,
        CancellationToken cancellationToken)
    {
        var wireQuery = BuildWireQuery(hostname, recordType);
        var base64Url = Convert.ToBase64String(wireQuery)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

        var connectTimeout = TimeSpan.FromMilliseconds(Math.Clamp(Timeout.TotalMilliseconds * 0.5, 1000, 6000));
        using var handler = new SocketsHttpHandler
        {
            // Nothing here should ever consult the ordinary resolver, and a proxy would be a second
            // way for that to happen.
            UseProxy = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.All,
            ConnectTimeout = connectTimeout
        };

        // Leave per-attempt timeout strictly to ExecuteResilientlyAsync so HttpClient never races
        // Polly with an unretried TaskCanceledException.
        using var http = new HttpClient(handler) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"https://{FormatUriHost(resolver)}{DefaultDohPath}?dns={base64Url}")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower
        };

        request.Headers.Accept.ParseAdd("application/dns-message");

        using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        return await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Builds an RFC 1035 / RFC 8484 standard DNS query message (ID = 0 per RFC 8484 §4.1).</summary>
    public static byte[] BuildWireQuery(string hostname, ushort recordType = 1)
    {
        var clean = hostname.Trim().TrimEnd('.');
        var labels = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length == 0)
        {
            throw new ArgumentException("Hostname contains no DNS labels.", nameof(hostname));
        }

        using var buffer = new MemoryStream(64);
        ReadOnlySpan<byte> header = [0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        buffer.Write(header);

        var ascii = new System.Globalization.IdnMapping();
        foreach (var rawLabel in labels)
        {
            var punycode = ascii.GetAscii(rawLabel);
            var bytes = System.Text.Encoding.ASCII.GetBytes(punycode);
            if (bytes.Length is 0 or > 63)
            {
                throw new ArgumentException($"Invalid DNS label length in '{hostname}'.", nameof(hostname));
            }

            buffer.WriteByte((byte)bytes.Length);
            buffer.Write(bytes);
        }

        ReadOnlySpan<byte> tail = [0x00, (byte)(recordType >> 8), (byte)(recordType & 0xFF), 0x00, 0x01];
        buffer.Write(tail);
        return buffer.ToArray();
    }

    /// <summary>Extracts IPv4 A records (TYPE = 1, CLASS = 1, RDLENGTH = 4) from a DNS wireformat response.</summary>
    public static IReadOnlyList<IPAddress> ParseWireAnswerARecords(ReadOnlySpan<byte> packet) =>
        ParseWireAnswerRecords(packet, expectedRecordType: 1).Addresses;

    public static (IReadOnlyList<IPAddress> Addresses, string? CnameTarget) ParseWireAnswerRecords(
        ReadOnlySpan<byte> packet,
        ushort expectedRecordType = 1)
    {
        if (packet.Length < 12)
        {
            return ([], null);
        }

        var rcode = packet[3] & 0x0F;
        if (rcode != 0)
        {
            return ([], null);
        }

        var qdCount = (packet[4] << 8) | packet[5];
        var anCount = (packet[6] << 8) | packet[7];
        var offset = 12;

        for (var q = 0; q < qdCount; q++)
        {
            if (!TrySkipName(packet, ref offset) || offset + 4 > packet.Length)
            {
                return ([], null);
            }

            offset += 4;
        }

        var results = new List<IPAddress>();
        string? cnameTarget = null;
        for (var a = 0; a < anCount; a++)
        {
            if (!TrySkipName(packet, ref offset) || offset + 10 > packet.Length)
            {
                break;
            }

            var type = (packet[offset] << 8) | packet[offset + 1];
            var dnsClass = (packet[offset + 2] << 8) | packet[offset + 3];
            var rdLength = (packet[offset + 8] << 8) | packet[offset + 9];
            offset += 10;

            if (offset + rdLength > packet.Length)
            {
                break;
            }

            if (dnsClass == 1)
            {
                if (expectedRecordType == 1 && type == 1 && rdLength == 4)
                {
                    results.Add(new IPAddress(packet.Slice(offset, 4)));
                }
                else if (expectedRecordType == 28 && type == 28 && rdLength == 16)
                {
                    results.Add(new IPAddress(packet.Slice(offset, 16)));
                }
                else if (type == 5 && cnameTarget is null)
                {
                    var rdataOffset = offset;
                    if (TryReadName(packet, ref rdataOffset, out var decoded) && !string.IsNullOrWhiteSpace(decoded))
                    {
                        cnameTarget = decoded;
                    }
                }
            }

            offset += rdLength;
        }

        return (results, cnameTarget);
    }

    private static bool TryReadName(ReadOnlySpan<byte> packet, ref int offset, out string name)
    {
        name = string.Empty;
        var labels = new List<string>();
        var current = offset;
        var jumped = false;
        var jumps = 0;

        while (current < packet.Length && jumps++ < 128)
        {
            var len = packet[current];
            if (len == 0)
            {
                if (!jumped)
                {
                    offset = current + 1;
                }

                name = string.Join('.', labels);
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (current + 1 >= packet.Length)
                {
                    return false;
                }

                var pointer = ((len & 0x3F) << 8) | packet[current + 1];
                if (pointer >= packet.Length)
                {
                    return false;
                }

                if (!jumped)
                {
                    offset = current + 2;
                    jumped = true;
                }

                current = pointer;
                continue;
            }

            if ((len & 0xC0) != 0 || current + 1 + len > packet.Length)
            {
                return false;
            }

            labels.Add(System.Text.Encoding.ASCII.GetString(packet.Slice(current + 1, len)));
            current += 1 + len;
        }

        return false;
    }

    private static bool TrySkipName(ReadOnlySpan<byte> packet, ref int offset)
    {
        var jumps = 0;
        while (offset < packet.Length && jumps++ < 128)
        {
            var len = packet[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 1 >= packet.Length)
                {
                    return false;
                }

                offset += 2;
                return true;
            }

            if ((len & 0xC0) != 0 || offset + 1 + len > packet.Length)
            {
                return false;
            }

            offset += 1 + len;
        }

        return false;
    }
}
