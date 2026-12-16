using System.Net;
using System.Text.Json;

namespace TorVpnForWindows.Core;

/// <summary>
/// The address traffic left from.
///
/// <paramref name="ConfirmedTor"/> is only meaningful when <paramref name="TorStatusReported"/> is
/// true. The Tor Project's endpoint checks the address against its own list of exit relays and
/// answers directly; the plain address services used as fallbacks cannot say anything about it, and
/// showing their silence as "not confirmed" would read as a warning where there is none.
/// </summary>
public sealed record ExitInfo(string IpAddress, string? CountryCode, bool ConfirmedTor, bool TorStatusReported);

/// <summary>
/// Asks the Tor Project's own endpoint which address the traffic came out of. Going through the
/// SOCKS port rather than the TUN means the answer is available before the tunnel is up, and the
/// reply also states whether the request really arrived over Tor.
/// </summary>
public static class ExitIpChecker
{
    const bool IsLogEnabled = true;

    [ShowInUI(Min = 3, Max = 120, Order = 1)]
    public static TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);

    [ShowInUI(Min = 5, Max = 180, Order = 2)]
    public static TimeSpan RequestTimeout = TimeSpan.FromSeconds(45);
    /// <summary>
    /// The Tor Project's endpoint is tried first because it is the only one that can confirm the
    /// request really arrived over Tor. The plain-text services after it only report an address,
    /// and exist so a blocked or unavailable first endpoint does not leave the display empty.
    /// </summary>
    private static readonly (string Url, bool ReportsTorStatus)[] Endpoints =
    [
        ("https://check.torproject.org/api/ip", true),
        ("https://icanhazip.com", false),
        ("https://api.ipify.org", false)
    ];

    public static async Task<ExitInfo?> QueryAsync(
        int socksPort,
        TorControlClient? control,
        CancellationToken cancellationToken)
    {
        foreach (var (url, reportsTorStatus) in Endpoints)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                var result = await QueryEndpointAsync(url, reportsTorStatus, socksPort, cancellationToken)
                    .ConfigureAwait(false);

                if (result is null)
                {
                    continue;
                }

                var (ip, isTor) = result.Value;

                string? country = null;
                if (control is { IsConnected: true })
                {
                    // Tor ships the same GeoIP database it uses for relay selection, so the country
                    // is resolved locally instead of asking a third-party geolocation service.
                    country = await control.LookupCountryAsync(ip, cancellationToken).ConfigureAwait(false);
                }

                Log(
                    $"Exit address {ip}{(country is null ? string.Empty : $" ({country.ToUpperInvariant()})")}" +
                    $", confirmed Tor: {(reportsTorStatus ? isTor.ToString() : "not reported by this endpoint")}", isRun: IsLogEnabled);

                return new ExitInfo(ip, country, isTor, reportsTorStatus);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                Log($"The exit check against {url} failed: {ex.GetType().Name}: {ex.Message}", isRun: IsLogEnabled);
            }
        }

        Log("Every exit address endpoint failed", isRun: IsLogEnabled);
        return null;
    }

    private static async Task<(string Ip, bool IsTor)?> QueryEndpointAsync(
        string url,
        bool reportsTorStatus,
        int socksPort,
        CancellationToken cancellationToken)
    {
        using var handler = new SocketsHttpHandler
        {
            Proxy = new WebProxy($"socks5://127.0.0.1:{socksPort}"),
            UseProxy = true,
            UseCookies = false,
            ConnectTimeout = ConnectTimeout
        };

        using var http = new HttpClient(handler) { Timeout = RequestTimeout };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(AppConstants.HttpUserAgent);

        var body = (await http.GetStringAsync(url, cancellationToken).ConfigureAwait(false)).Trim();

        if (!reportsTorStatus)
        {
            return IPAddress.TryParse(body, out var parsedIp) ? (parsedIp.ToString(), false) : null;
        }

        var reply = JsonSerializer.Deserialize<TorStatusReply>(body);
        if (!System.Net.IPAddress.TryParse(reply?.Address, out _))
        {
            Log($"{url} returned an unexpected payload: {body}", isRun: IsLogEnabled);
            return null;
        }
        return (reply!.Address!, reply.IsTor);
    }

    /// <summary>The Tor Project's response schema, mapped once at the serialization boundary.</summary>
    sealed record TorStatusReply([property: JsonPropertyName("IP")] string? Address, bool IsTor);
}
