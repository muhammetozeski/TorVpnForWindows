using Polly.Timeout;
using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>Describes the external exit IP address and Tor confirmation status observed over Tor SOCKS5.</summary>
/// <param name="IpAddress">External IPv4 or IPv6 exit address.</param>
/// <param name="CountryCode">Two-letter GeoIP country code from Tor's local database, or <c>null</c> if unknown.</param>
/// <param name="ConfirmedTor">Whether the Tor Project's check endpoint confirmed <paramref name="IpAddress"/> as a Tor exit.</param>
/// <param name="TorStatusReported">Whether the answering endpoint supports Tor-exit verification.</param>
public sealed record ExitInfo(string IpAddress, string? CountryCode, bool ConfirmedTor, bool TorStatusReported);

/// <summary>
/// Queries the external exit IP through Tor's local SOCKS5 port (trying the Tor Project's own check
/// API first and plain IP echoes as fallbacks) and resolves its country locally via Tor GeoIP.
/// </summary>
[ShowInUISection(AdvancedSection.TunnelAndDns, Order = 24)]
public static class ExitIpChecker
{
    const bool IsLogEnabled = true;
    const int EndpointRetryCount = 1;
    const int QueryTotalTimeoutPaddingSeconds = 5;

    /// <summary>SOCKS5 connect timeout for exit-check HTTP requests.</summary>
    [ShowInUI(Min = 3, Max = 120, Order = 1)]
    public static TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);

    /// <summary>Per-attempt HTTP request timeout for each exit-check endpoint.</summary>
    [ShowInUI(Min = 5, Max = 180, Order = 2)]
    public static TimeSpan RequestTimeout = TimeSpan.FromSeconds(45);

    static readonly (string Url, bool ReportsTorStatus)[] Endpoints =
    [
        ("https://check.torproject.org/api/ip", true),
        ("https://icanhazip.com", false),
        ("https://api.ipify.org", false)
    ];

    /// <summary>Queries the active Tor exit IP through <paramref name="socksPort"/> and enriches it with Tor GeoIP country.</summary>
    /// <param name="socksPort">Local Tor SOCKS5 loopback port.</param>
    /// <param name="control">Optional authenticated Tor control client used for local GeoIP lookup.</param>
    /// <param name="cancellationToken">Cancellation token aborting in-flight queries.</param>
    /// <returns>Observed <see cref="ExitInfo"/>, or <c>null</c> when every endpoint failed.</returns>
    public static async Task<ExitInfo?> QueryAsync(
        int socksPort,
        TorControlClient? control,
        CancellationToken cancellationToken)
    {
        foreach ((string url, bool reportsTorStatus) in Endpoints)
        {
            cancellationToken.ThrowIfCancellationRequested();

            try
            {
                (string Ip, bool IsTor)? result = await QueryEndpointAsync(url, reportsTorStatus, socksPort, cancellationToken)
                    .ConfigureAwait(false);
                if (result is null)
                {
                    continue;
                }

                (string ipAddress, bool isTor) = result.Value;
                string? country = null;
                if (control is { IsConnected: true })
                {
                    country = await control.LookupCountryAsync(ipAddress, cancellationToken).ConfigureAwait(false);
                }

                string? normalizedCountry = country?.ToUpperInvariant();
                Log(
                    $"Exit address {ipAddress}{(normalizedCountry is null ? string.Empty : $" ({normalizedCountry})")}" +
                    $", confirmed Tor: {(reportsTorStatus ? isTor.ToString() : "not reported by this endpoint")}",
                    isRun: IsLogEnabled);

                return new ExitInfo(ipAddress, normalizedCountry, isTor, reportsTorStatus);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                Log($"The exit check against {url} failed: {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
            }
        }

        Log("Every exit address endpoint failed", isRun: IsLogEnabled);
        return null;
    }

    /// <summary>Queries a single exit-IP check URL over Tor SOCKS5 with bounded timeout and retry protection.</summary>
    /// <param name="url">HTTPS check endpoint URL.</param>
    /// <param name="reportsTorStatus">Whether the endpoint returns Tor Project JSON (<c>true</c>) or plain text IP (<c>false</c>).</param>
    /// <param name="socksPort">Local Tor SOCKS5 loopback port.</param>
    /// <param name="cancellationToken">Cancellation token aborting the HTTP request.</param>
    /// <returns>Parsed exit IP and Tor confirmation flag, or <c>null</c> when the payload was unusable.</returns>
    static async Task<(string Ip, bool IsTor)?> QueryEndpointAsync(
        string url,
        bool reportsTorStatus,
        int socksPort,
        CancellationToken cancellationToken)
    {
        TimeSpan retryAllowance = TimeSpan.FromMilliseconds(
            Math.Max(QueryTotalTimeoutPaddingSeconds * 1000.0, Resilience.AsyncRetryDelay.TotalMilliseconds * 3));
        TimeSpan totalTimeout = RequestTimeout + RequestTimeout + retryAllowance;
        string body = await ExecuteResilientlyAsync(
            async token =>
            {
                using HttpClient client = BridgeProvider.CreateTorSocksHttpClient(
                    socksPort,
                    ConnectTimeout,
                    Timeout.InfiniteTimeSpan);
                return (await client.GetStringAsync(url, token).WaitAsync(token).ConfigureAwait(false)).Trim();
            },
            exception => exception is HttpRequestException or IOException or TimeoutRejectedException ||
                         (exception is TaskCanceledException && !cancellationToken.IsCancellationRequested),
            cancellationToken,
            retryCount: EndpointRetryCount,
            attemptTimeout: RequestTimeout,
            totalTimeout: totalTimeout,
            operationName: nameof(QueryEndpointAsync)).ConfigureAwait(false);

        if (!reportsTorStatus)
        {
            return IPAddress.TryParse(body, out IPAddress? parsedIp) ? (parsedIp.ToString(), false) : null;
        }

        TorStatusReply? reply = JsonSerializer.Deserialize<TorStatusReply>(body);
        if (reply is null || !IPAddress.TryParse(reply.Address, out IPAddress? verifiedIp))
        {
            Log($"{url} returned an unexpected payload: {body}", isRun: IsLogEnabled);
            return null;
        }

        return (verifiedIp.ToString(), reply.IsTor);
    }

    /// <summary>JSON payload returned by <c>https://check.torproject.org/api/ip</c>.</summary>
    /// <param name="Address">Observed exit IP literal.</param>
    /// <param name="IsTor">Whether the Tor Project lists <paramref name="Address"/> as an active Tor exit relay.</param>
    sealed record TorStatusReply([property: JsonPropertyName("IP")] string? Address, bool IsTor);
}
