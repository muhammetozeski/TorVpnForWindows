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

    private static readonly HashSet<string> Quad9Addresses = new(StringComparer.Ordinal)
    {
        "9.9.9.9", "149.112.112.112", "9.9.9.11", "149.112.112.11", "9.9.9.10", "149.112.112.10"
    };

    /// <summary>
    /// The addresses the kill switch has to let through for pre-Tor bridge hostname lookups.
    /// Exposed so that the permit and the resolver cannot drift apart.
    /// </summary>
    public static IReadOnlyList<string> ResolverAddresses => DefaultResolvers;

    /// <summary>
    /// Orders the encrypted resolvers so any verified DoH server already configured on the
    /// machine's active network adapter (for example Quad9 9.9.9.11 or Cloudflare 1.1.1.1) is
    /// queried first, followed by the remaining fallbacks.
    /// </summary>
    public static IReadOnlyList<string> OrderedResolvers(IReadOnlyList<string>? upstreamDnsServers = null)
    {
        var configuredResolvers = DefaultResolvers is { Length: > 0 } current ? current : ["9.9.9.9"];
        var upstream = upstreamDnsServers ?? NetworkProbe.GetUpstreamDnsServers();
        var ordered = new List<string>(configuredResolvers.Length);

        foreach (var candidate in upstream)
        {
            if (configuredResolvers.Contains(candidate, StringComparer.Ordinal) && !ordered.Contains(candidate, StringComparer.Ordinal))
            {
                ordered.Add(candidate);
            }
        }

        foreach (var fallback in configuredResolvers)
        {
            if (!ordered.Contains(fallback, StringComparer.Ordinal))
            {
                ordered.Add(fallback);
            }
        }

        return ordered;
    }

    /// <summary>
    /// Picks the encrypted DoH server for excluded direct traffic, honouring the machine's
    /// configured upstream DoH address (such as Quad9 9.9.9.11 or 9.9.9.9) before falling back.
    /// </summary>
    public static string SelectDirectResolver(IReadOnlyList<string> upstreamDnsServers) =>
        OrderedResolvers(upstreamDnsServers)[0];

    /// <summary>
    /// Picks the encrypted DoH server used inside Tor (<c>tor-dns</c>). When the machine is
    /// configured for Quad9 (including 9.9.9.11 ECS), 9.9.9.9 (no-ECS) is used inside Tor so exit
    /// subnet metadata is not attached unnecessarily; when Cloudflare is explicitly configured on
    /// the adapter, 1.1.1.1 is honoured.
    /// </summary>
    public static string SelectTorResolver(IReadOnlyList<string> upstreamDnsServers)
    {
        foreach (var candidate in upstreamDnsServers)
        {
            if (Quad9Addresses.Contains(candidate))
            {
                return "9.9.9.9";
            }

            if (string.Equals(candidate, "1.1.1.1", StringComparison.Ordinal) ||
                string.Equals(candidate, "1.0.0.1", StringComparison.Ordinal))
            {
                return candidate;
            }
        }

        return DefaultResolvers.FirstOrDefault(r => Quad9Addresses.Contains(r))
            ?? (DefaultResolvers.Length > 0 ? DefaultResolvers[0] : "9.9.9.9");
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

        foreach (var resolver in resolvers)
        {
            try
            {
                var addresses = await ExecuteResilientlyAsync(
                    token => QueryAsync(resolver, hostname, token),
                    static exception => exception is HttpRequestException or IOException or Polly.Timeout.TimeoutRejectedException,
                    cancellationToken, retryCount: Math.Max(0, QueryRetryCount), attemptTimeout: Timeout,
                    totalTimeout: TotalTimeout).ConfigureAwait(false);

                if (addresses.Count > 0)
                {
                    Log($"Encrypted DNS: {hostname} resolved via {resolver} -> {string.Join(", ", addresses)}", isRun: IsLogEnabled);
                    return addresses;
                }

                Log($"Encrypted DNS: {resolver} returned no A record for {hostname}", isRun: IsLogEnabled);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                Log($"Encrypted DNS: {resolver} failed for {hostname}: {ex.GetType().Name}: {ex.Message}", isRun: IsLogEnabled);
            }
        }

        return [];
    }

    private static async Task<IReadOnlyList<IPAddress>> QueryAsync(
        string resolver,
        string hostname,
        CancellationToken cancellationToken)
    {
        var wireQuery = BuildWireQuery(hostname);
        var base64Url = Convert.ToBase64String(wireQuery)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

        using var handler = new SocketsHttpHandler
        {
            // Nothing here should ever consult the ordinary resolver, and a proxy would be a second
            // way for that to happen.
            UseProxy = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.All
        };

        using var http = new HttpClient(handler) { Timeout = Timeout };

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"https://{resolver}/dns-query?dns={base64Url}")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower
        };

        request.Headers.Accept.ParseAdd("application/dns-message");

        using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        var payload = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        return ParseWireAnswerARecords(payload);
    }

    /// <summary>Builds an RFC 1035 / RFC 8484 standard A-record query message (ID = 0 per RFC 8484 §4.1).</summary>
    public static byte[] BuildWireQuery(string hostname)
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

        ReadOnlySpan<byte> tail = [0x00, 0x00, 0x01, 0x00, 0x01];
        buffer.Write(tail);
        return buffer.ToArray();
    }

    /// <summary>Extracts IPv4 A records (TYPE = 1, CLASS = 1, RDLENGTH = 4) from a DNS wireformat response.</summary>
    public static IReadOnlyList<IPAddress> ParseWireAnswerARecords(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 12)
        {
            return [];
        }

        var rcode = packet[3] & 0x0F;
        if (rcode != 0)
        {
            return [];
        }

        var qdCount = (packet[4] << 8) | packet[5];
        var anCount = (packet[6] << 8) | packet[7];
        var offset = 12;

        for (var q = 0; q < qdCount; q++)
        {
            if (!TrySkipName(packet, ref offset) || offset + 4 > packet.Length)
            {
                return [];
            }

            offset += 4;
        }

        var results = new List<IPAddress>();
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

            if (type == 1 && dnsClass == 1 && rdLength == 4)
            {
                results.Add(new IPAddress(packet.Slice(offset, 4)));
            }

            offset += rdLength;
        }

        return results;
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
