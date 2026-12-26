using TorVpnForWindows.Core;

namespace TorVpnForWindows.Config;

/// <summary>Describes one verified CDN domain-fronting hostname usable with Tor's Meek transport.</summary>
/// <param name="Domain">Public CDN hostname presented in TLS SNI.</param>
/// <param name="Description">Short service name displayed beside the domain in the UI.</param>
public sealed record MeekFront(string Domain, string Description);

/// <summary>
/// Catalogs verified CDN77 front domains for Meek bridges and rewrites Meek bridge lines through
/// <see cref="TorBridgeLine.WithMeekFronts"/> while passing all other transports through unchanged.
/// </summary>
public static class MeekFronts
{
    const bool IsLogEnabled = true;

    /// <summary>Special selection value instructing <c>lyrebird</c> to shuffle across all verified fronts.</summary>
    public const string Mixed = "mixed";

    /// <summary>Verified CDN front domains confirmed against the live Meek backend.</summary>
    public static readonly IReadOnlyList<MeekFront> All =
    [
        new("www.phpmyadmin.net", "phpMyAdmin"),
        new("www.datapacket.com", "DataPacket"),
        new("app.datapacket.com", "DataPacket"),
        new("www.cdn77.com", "CDN77"),
        new("client.cdn77.com", "CDN77"),
        new("assets.plesk.com", "Plesk"),
        new("cdn.userway.org", "UserWay"),
        new("cdn.sendpulse.com", "SendPulse"),
        new("cdn.fluidplayer.com", "Fluid Player")
    ];

    /// <summary>Checks whether <paramref name="domain"/> is present in <see cref="All"/>.</summary>
    /// <param name="domain">Candidate front hostname.</param>
    /// <returns><c>true</c> when <paramref name="domain"/> matches a verified front ignoring case and outer whitespace.</returns>
    public static bool IsKnown(string? domain) =>
        TryGetCanonical(domain) is { } canonical && canonical != Mixed;

    /// <summary>
    /// Resolves <paramref name="domain"/> to its canonical lowercase <see cref="All"/> spelling or
    /// <see cref="Mixed"/>, returning <c>null</c> when blank or unrecognized.
    /// </summary>
    /// <param name="domain">Candidate front hostname or <c>"mixed"</c> selection.</param>
    /// <returns>Canonical front domain, <see cref="Mixed"/>, or <c>null</c>.</returns>
    public static string? TryGetCanonical(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return null;
        }

        string trimmed = domain.Trim();
        if (trimmed.Equals(Mixed, StringComparison.OrdinalIgnoreCase))
        {
            return Mixed;
        }

        foreach (MeekFront front in All)
        {
            if (front.Domain.Equals(trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return front.Domain;
            }
        }

        return null;
    }

    /// <summary>
    /// Rewrites Meek lines in <paramref name="bridgeLines"/> to use the chosen front or all verified
    /// fronts when <paramref name="selection"/> is <see cref="Mixed"/>.
    /// </summary>
    /// <param name="bridgeLines">Input bridge lines across any transport.</param>
    /// <param name="selection">Selected front domain, <see cref="Mixed"/>, or <c>null</c> to keep defaults.</param>
    /// <returns>Bridge lines with Meek entries rewritten and other transports preserved verbatim.</returns>
    public static List<string> ApplyTo(IReadOnlyList<string> bridgeLines, string? selection)
    {
        if (string.IsNullOrWhiteSpace(selection))
        {
            return [.. bridgeLines];
        }

        string? canonical = TryGetCanonical(selection);
        List<string> fronts = canonical == Mixed
            ? All.Select(static front => front.Domain).ToList()
            : canonical is not null
                ? [canonical]
                : [];

        if (fronts.Count == 0)
        {
            Log($"Unknown meek front '{selection}'; leaving the bridge line as published", isRun: IsLogEnabled);
            return [.. bridgeLines];
        }

        List<string> rewritten = new(bridgeLines.Count);
        foreach (string line in bridgeLines)
        {
            rewritten.Add(Rewrite(line, fronts));
        }

        return rewritten;
    }

    /// <summary>Rewrites a single Meek bridge line to carry <paramref name="fronts"/>, leaving non-Meek lines untouched.</summary>
    /// <param name="line">Single bridge line to inspect.</param>
    /// <param name="fronts">Ordered CDN front hostnames to apply.</param>
    /// <returns>Formatted bridge line with updated front arguments, or the original line when non-Meek.</returns>
    static string Rewrite(string line, IReadOnlyList<string> fronts)
    {
        if (!TorBridgeLine.TryParse(line, out TorBridgeLine? parsedLine) || parsedLine is null || !parsedLine.IsMeek)
        {
            return line;
        }

        TorBridgeLine updated = parsedLine.WithMeekFronts(fronts);
        if (ReferenceEquals(updated, parsedLine))
        {
            return TorBridgeLine.StripDirective(line);
        }

        Log($"meek is using {fronts.Count} front(s): {string.Join(", ", fronts)}", isRun: IsLogEnabled);
        return updated.Format();
    }
}
