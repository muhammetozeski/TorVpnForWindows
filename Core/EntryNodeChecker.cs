namespace TorVpnForWindows.Core;

/// <summary>Identifies the first Tor entry relay or pluggable-transport bridge carrying active circuits.</summary>
/// <param name="Address">
/// First-hop <c>IP:port</c> address, or the canonical transport name (<c>meek</c>, <c>snowflake</c>)
/// when the bridge line uses a placeholder address.
/// </param>
/// <param name="CountryCode">Two-letter uppercase GeoIP country code from Tor when resolvable, otherwise <c>null</c>.</param>
public sealed record EntryInfo(string Address, string? CountryCode);

/// <summary>
/// Queries Tor's active circuits through <see cref="TorControlClient"/> and maps the first-hop
/// fingerprint back to configured <see cref="TorBridgeLine"/> entries, consensus network status, or
/// cached descriptors.
/// </summary>
public static class EntryNodeChecker
{
    const bool IsLogEnabled = true;
    const string BuiltCircuitState = "BUILT";
    const string PurposePrefix = "PURPOSE=";
    const string PurposeGeneral = "PURPOSE=GENERAL";
    const string PurposeConfluxLinked = "PURPOSE=CONFLUX_LINKED";

    /// <summary>Queries the first hop of an established general-purpose circuit and resolves its GeoIP country.</summary>
    /// <param name="control">Authenticated Tor control client.</param>
    /// <param name="bridgeLines">Active bridge lines configured for this session.</param>
    /// <param name="cancellationToken">Cancellation token aborting control queries.</param>
    /// <returns>Resolved <see cref="EntryInfo"/>, or <c>null</c> when no built circuit or address is available.</returns>
    public static async Task<EntryInfo?> QueryAsync(
        TorControlClient control,
        IReadOnlyList<string> bridgeLines,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<string> circuits = await control.GetCircuitStatusLinesAsync(cancellationToken).ConfigureAwait(false);
        string? fingerprint = FirstHopOf(circuits);
        if (fingerprint is null)
        {
            return null;
        }

        string? address = FromBridgeLines(fingerprint, bridgeLines);
        if (address is null)
        {
            IReadOnlyList<string> statusLines = await control
                .GetNetworkStatusLinesAsync(fingerprint, cancellationToken)
                .ConfigureAwait(false);
            address = FromNetworkStatus(statusLines);
        }

        if (address is null)
        {
            IReadOnlyList<string> descriptorLines = await control
                .GetDescriptorLinesAsync(fingerprint, cancellationToken)
                .ConfigureAwait(false);
            address = FromDescriptor(descriptorLines);
        }

        if (address is null)
        {
            Log($"The first hop ${fingerprint} has no address Tor could report", isRun: IsLogEnabled);
            return null;
        }

        string? country = null;
        if (TryHostOf(address, out string host))
        {
            country = await control.LookupCountryAsync(host, cancellationToken).ConfigureAwait(false);
        }

        return new EntryInfo(address, country?.ToUpperInvariant());
    }

    /// <summary>Extracts the 40-hex identity fingerprint of the first hop from <c>GETINFO circuit-status</c> lines.</summary>
    /// <param name="circuitLines">Raw circuit status lines.</param>
    /// <returns>Uppercase 40-hex fingerprint, or <c>null</c> if no built general circuit is present.</returns>
    public static string? FirstHopOf(IEnumerable<string> circuitLines)
    {
        foreach (string line in circuitLines)
        {
            string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 3 || fields[1] != BuiltCircuitState || (!fields[2].StartsWith('$') && fields[2].Contains('=')))
            {
                continue;
            }

            string? purpose = fields.FirstOrDefault(static field => field.StartsWith(PurposePrefix, StringComparison.Ordinal));
            if (purpose is not null && purpose != PurposeGeneral && purpose != PurposeConfluxLinked)
            {
                continue;
            }

            string firstHop = fields[2].Split(',')[0].TrimStart('$');
            int separatorIndex = firstHop.IndexOfAny(['~', '=']);
            string fingerprint = separatorIndex < 0 ? firstHop : firstHop[..separatorIndex];

            if (TorBridgeLine.IsRelayFingerprint(fingerprint))
            {
                return fingerprint.ToUpperInvariant();
            }
        }

        return null;
    }

    /// <summary>
    /// Matches <paramref name="fingerprint"/> against parsed <see cref="TorBridgeLine"/> entries,
    /// returning the bridge's <c>IP:port</c> or its canonical transport name for placeholder transports.
    /// </summary>
    /// <param name="fingerprint">40-character hexadecimal relay fingerprint.</param>
    /// <param name="bridgeLines">Configured bridge lines.</param>
    /// <returns>Matched endpoint or canonical transport name, or <c>null</c> when unmatched.</returns>
    public static string? FromBridgeLines(string fingerprint, IEnumerable<string> bridgeLines)
    {
        string? unkeyedPlaceholder = null;

        foreach (string rawLine in bridgeLines)
        {
            if (!TorBridgeLine.TryParse(rawLine, out TorBridgeLine? parsedLine) || parsedLine is null)
            {
                continue;
            }

            bool matchesFingerprint =
                string.Equals(parsedLine.Fingerprint, fingerprint, StringComparison.OrdinalIgnoreCase);

            if (!matchesFingerprint)
            {
                if (parsedLine.Fingerprint is null && parsedLine.UsesPlaceholderAddress)
                {
                    unkeyedPlaceholder ??= parsedLine.CanonicalTransport;
                }

                continue;
            }

            return parsedLine.UsesPlaceholderAddress
                ? parsedLine.CanonicalTransport
                : parsedLine.Endpoint;
        }

        return unkeyedPlaceholder;
    }

    /// <summary>Extracts <c>IP:ORPort</c> from the <c>r</c> line of a Tor network-status block.</summary>
    /// <param name="lines">Network-status lines returned by <c>GETINFO ns/id/...</c>.</param>
    /// <returns>Formatted <c>IP:port</c>, or <c>null</c> if absent.</returns>
    public static string? FromNetworkStatus(IEnumerable<string> lines)
    {
        foreach (string line in lines)
        {
            string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length >= 8 && fields[0] == "r" && IPAddress.TryParse(fields[6], out _))
            {
                return $"{fields[6]}:{fields[7]}";
            }
        }

        return null;
    }

    /// <summary>Extracts <c>IP:ORPort</c> from the <c>router</c> line of a Tor server descriptor.</summary>
    /// <param name="lines">Descriptor lines returned by <c>GETINFO desc/id/...</c>.</param>
    /// <returns>Formatted <c>IP:port</c>, or <c>null</c> if absent.</returns>
    public static string? FromDescriptor(IEnumerable<string> lines)
    {
        foreach (string line in lines)
        {
            string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length >= 4 && fields[0] == "router" && IPAddress.TryParse(fields[2], out _))
            {
                return $"{fields[2]}:{fields[3]}";
            }
        }

        return null;
    }

    /// <summary>Extracts the numeric IP host portion of <paramref name="address"/> when it represents a valid IP literal.</summary>
    /// <param name="address">Endpoint string (<c>IP:port</c> or bare IP) to inspect.</param>
    /// <param name="host">Unbracketed numeric IP literal when <paramref name="address"/> contains an IP.</param>
    /// <returns><c>true</c> when <paramref name="host"/> is a valid IPv4 or IPv6 address; otherwise <c>false</c>.</returns>
    static bool TryHostOf(string address, out string host)
    {
        if (NetworkProbe.TrySplitHostPort(address, out host, out _))
        {
            return IPAddress.TryParse(host, out _);
        }

        host = address.Trim().Trim('[', ']');
        return IPAddress.TryParse(host, out _);
    }
}
