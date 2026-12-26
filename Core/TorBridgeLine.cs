namespace TorVpnForWindows.Core;

/// <summary>
/// Parsed failure-correlation signature of one configured Tor bridge line, used by <see cref="TorRunner"/>
/// to attribute <c>lyrebird</c> dial errors and Tor OR proxy failures to distinct 0-based bridge indices.
/// </summary>
/// <param name="Index">Zero-based position of the bridge line in the session's active bridge list.</param>
/// <param name="HasMultiFronts">Whether the line rotates across multiple CDN fronts internally inside <c>lyrebird</c>.</param>
/// <param name="Endpoint">Formatted positional <c>host:port</c> or <c>[ipv6]:port</c> token.</param>
/// <param name="Fingerprint">Optional 40-character hexadecimal relay identity fingerprint.</param>
/// <param name="UrlEndpoints">Normalized <c>host:port</c> endpoints extracted from <c>url=</c> and single-front <c>targets=</c>.</param>
/// <param name="UrlHosts">Unbracketed host literals extracted from <c>url=</c> and single-front <c>targets=</c>.</param>
internal sealed record BridgeFailureDescriptor(
    int Index,
    bool HasMultiFronts,
    string Endpoint,
    string? Fingerprint,
    HashSet<string> UrlEndpoints,
    HashSet<string> UrlHosts);

/// <summary>
/// Immutable domain representation of a single Tor bridge line (<c>[Bridge] [transport] &lt;host:port&gt; [fingerprint] [key=value ...]</c>),
/// centralizing directive stripping, transport normalization, hostname discovery, encrypted-DNS IP rewriting,
/// Meek front substitution, failure descriptor extraction, and canonical <c>torrc</c> formatting.
/// </summary>
public sealed class TorBridgeLine
{
    const string BridgeDirectiveToken = "bridge";
    const string LiteSuffix = "_lite";
    const int FingerprintHexLength = 40;
    const int DefaultHttpPort = 80;
    const int DefaultHttpsPort = 443;

    /// <summary>Transport token for obfs4 pluggable-transport bridges.</summary>
    public const string TransportObfs4 = "obfs4";

    /// <summary>Transport token for Snowflake WebRTC bridges.</summary>
    public const string TransportSnowflake = "snowflake";

    /// <summary>Canonical transport prefix for Meek domain-fronted bridges.</summary>
    public const string TransportMeek = "meek";

    /// <summary>Transport token emitted in Tor's built-in Meek bridge lines.</summary>
    public const string TransportMeekLite = "meek_lite";

    /// <summary>Moat JSON transport dictionary key used by the Tor Project for Meek bridges.</summary>
    public const string TransportMeekAzure = "meek-azure";

    /// <summary>Transport token for WebTunnel HTTPS bridges.</summary>
    public const string TransportWebTunnel = "webtunnel";

    /// <summary>Transport token for Conjure refraction bridges.</summary>
    public const string TransportConjure = "conjure";

    static readonly HashSet<string> PlaceholderTransportNames = new(StringComparer.OrdinalIgnoreCase)
    {
        TransportMeek,
        TransportMeekLite,
        TransportSnowflake,
        TransportWebTunnel,
        TransportConjure
    };

    static readonly string[] IceSchemePrefixes = ["stun:", "stuns:", "turn:", "turns:"];
    static readonly char[] TokenSeparators = [' ', '\t'];

    /// <summary>Optional pluggable-transport identifier (<c>obfs4</c>, <c>meek_lite</c>, <c>snowflake</c>, <c>webtunnel</c>), or <c>null</c> for vanilla relays.</summary>
    public readonly string? Transport;

    /// <summary>Positional bridge host or unbracketed IPv4/IPv6 literal.</summary>
    public readonly string Host;

    /// <summary>Positional TCP port in the range <c>1..65535</c>.</summary>
    public readonly int Port;

    /// <summary>Optional 40-hex relay fingerprint occupying the positional slot right after <c>host:port</c>.</summary>
    public readonly string? PositionalFingerprint;

    /// <summary>Effective 40-hex relay fingerprint read from the positional slot or a <c>fingerprint=</c> key-value argument.</summary>
    public readonly string? Fingerprint;

    /// <summary>Ordered <c>key=value</c> transport arguments following the positional tokens.</summary>
    public readonly IReadOnlyList<string> Arguments;

    /// <summary>Formatted positional endpoint (<c>[ipv6]:port</c> for IPv6 literals, otherwise <c>host:port</c>).</summary>
    public readonly string Endpoint;

    /// <summary>Normalized display transport name (<c>meek_lite</c> collapsed to <c>meek</c>), or empty string when untyped.</summary>
    public readonly string CanonicalTransport;

    /// <summary>Whether <see cref="Transport"/> uses a RFC 5737 dummy positional address rather than a direct relay IP.</summary>
    public readonly bool UsesPlaceholderAddress;

    /// <summary>Whether <see cref="Transport"/> belongs to the Meek transport family (<c>meek</c> or <c>meek_lite</c>).</summary>
    public readonly bool IsMeek;

    /// <summary>Whether <see cref="Transport"/> is <c>snowflake</c>.</summary>
    public readonly bool IsSnowflake;

    /// <summary>Initializes an immutable parsed bridge line specification.</summary>
    /// <param name="transport">Optional pluggable-transport name.</param>
    /// <param name="host">Positional host or IP literal.</param>
    /// <param name="port">Positional TCP port.</param>
    /// <param name="positionalFingerprint">Optional 40-hex positional fingerprint.</param>
    /// <param name="fingerprint">Effective 40-hex fingerprint from positional slot or <c>fingerprint=</c> argument.</param>
    /// <param name="arguments">Ordered <c>key=value</c> arguments.</param>
    TorBridgeLine(
        string? transport,
        string host,
        int port,
        string? positionalFingerprint,
        string? fingerprint,
        IReadOnlyList<string> arguments)
    {
        Transport = transport;
        Host = host;
        Port = port;
        PositionalFingerprint = positionalFingerprint;
        Fingerprint = fingerprint;
        Arguments = arguments;
        Endpoint = IPAddress.TryParse(host, out IPAddress? parsedIp) && parsedIp.AddressFamily == AddressFamily.InterNetworkV6
            ? $"[{parsedIp}]:{port}"
            : $"{host}:{port}";
        CanonicalTransport = transport is null
            ? string.Empty
            : transport.Replace(LiteSuffix, string.Empty, StringComparison.OrdinalIgnoreCase);
        UsesPlaceholderAddress = transport is not null && PlaceholderTransportNames.Contains(transport);
        IsMeek = transport is not null && transport.StartsWith(TransportMeek, StringComparison.OrdinalIgnoreCase);
        IsSnowflake = transport is not null && transport.Equals(TransportSnowflake, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Trims surrounding whitespace and removes an optional leading <c>Bridge </c> directive pasted
    /// from <c>torrc</c> or Tor Browser so generated configurations never emit <c>Bridge Bridge ...</c>.
    /// </summary>
    /// <param name="rawLine">Raw user or cache bridge line.</param>
    /// <returns>Trimmed bridge body without a leading <c>Bridge</c> keyword, or empty string when blank.</returns>
    public static string StripDirective(string? rawLine)
    {
        if (string.IsNullOrWhiteSpace(rawLine))
        {
            return string.Empty;
        }

        string trimmed = rawLine.Replace('\r', ' ').Replace('\n', ' ').Trim();
        if (trimmed.Equals(BridgeDirectiveToken, StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        if (trimmed.Length > BridgeDirectiveToken.Length + 1 &&
            trimmed.StartsWith(BridgeDirectiveToken, StringComparison.OrdinalIgnoreCase) &&
            char.IsWhiteSpace(trimmed[BridgeDirectiveToken.Length]))
        {
            return trimmed[(BridgeDirectiveToken.Length + 1)..].TrimStart();
        }

        return trimmed;
    }

    /// <summary>Checks whether <paramref name="candidate"/> is a 40-character hexadecimal Tor relay identity fingerprint.</summary>
    /// <param name="candidate">Token to inspect.</param>
    /// <returns><c>true</c> when <paramref name="candidate"/> consists of exactly 40 hexadecimal characters.</returns>
    public static bool IsRelayFingerprint(string? candidate) =>
        candidate is { Length: FingerprintHexLength } && candidate.All(Uri.IsHexDigit);

    /// <summary>Parses a raw bridge configuration line into a structured <see cref="TorBridgeLine"/>.</summary>
    /// <param name="rawLine">Bridge line with or without a leading <c>Bridge </c> keyword.</param>
    /// <param name="bridgeLine">Parsed bridge object when successful; otherwise <c>null</c>.</param>
    /// <returns><c>true</c> when <paramref name="rawLine"/> carries a valid positional <c>host:port</c> endpoint.</returns>
    public static bool TryParse(string? rawLine, out TorBridgeLine? bridgeLine)
    {
        bridgeLine = null;
        string cleaned = StripDirective(rawLine);
        if (cleaned.Length == 0 || cleaned.StartsWith('#'))
        {
            return false;
        }

        string[] tokens = cleaned.Split(TokenSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (tokens.Length == 0)
        {
            return false;
        }

        string? transport = null;
        string host;
        int port;
        int nextIndex;

        if (NetworkProbe.TrySplitHostPort(tokens[0], out host, out port))
        {
            nextIndex = 1;
        }
        else if (tokens.Length >= 2 &&
                 !tokens[0].Contains('=') &&
                 NetworkProbe.TrySplitHostPort(tokens[1], out host, out port))
        {
            transport = tokens[0];
            nextIndex = 2;
        }
        else
        {
            return false;
        }

        string? positionalFingerprint = null;
        if (nextIndex < tokens.Length && IsRelayFingerprint(tokens[nextIndex]))
        {
            positionalFingerprint = tokens[nextIndex].ToUpperInvariant();
            nextIndex++;
        }

        List<string> arguments = [];
        string? effectiveFingerprint = positionalFingerprint;
        for (int index = nextIndex; index < tokens.Length; index++)
        {
            string argument = tokens[index];
            arguments.Add(argument);

            if (effectiveFingerprint is null &&
                TrySplitKeyValue(argument, out string key, out string value) &&
                key.Equals("fingerprint", StringComparison.OrdinalIgnoreCase) &&
                IsRelayFingerprint(value))
            {
                effectiveFingerprint = value.ToUpperInvariant();
            }
        }

        bridgeLine = new TorBridgeLine(transport, host, port, positionalFingerprint, effectiveFingerprint, arguments);
        return true;
    }

    /// <summary>
    /// Extracts every distinct non-IP domain name referenced by this bridge line across its positional
    /// endpoint, <c>front=</c>/<c>fronts=</c>, <c>targets=</c>, <c>url=</c>/<c>ampcache=</c>/<c>sqsqueue=</c>, and <c>ice=</c> arguments.
    /// </summary>
    /// <returns>Case-insensitive distinct domain names that require encrypted DNS resolution before Tor starts.</returns>
    public IReadOnlyList<string> ExtractHostnames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        AddHostnameIfDomain(names, Host);

        foreach (string argument in Arguments)
        {
            CollectArgumentHostnames(argument, names);
        }

        return [.. names];
    }

    /// <summary>
    /// Rewrites a Meek bridge line to connect via <paramref name="fronts"/> using lyrebird's
    /// <c>targets=url|front1+front2</c> argument while preserving non-Meek lines untouched.
    /// </summary>
    /// <param name="fronts">Verified CDN front domains to place in front of the Meek endpoint URL.</param>
    /// <returns>Rewritten <see cref="TorBridgeLine"/> when Meek endpoint metadata exists; otherwise this instance.</returns>
    public TorBridgeLine WithMeekFronts(IReadOnlyList<string> fronts)
    {
        if (!IsMeek || fronts.Count == 0)
        {
            return this;
        }

        string? endpointUrl = TryFindMeekEndpointUrl();
        if (string.IsNullOrWhiteSpace(endpointUrl))
        {
            return this;
        }

        List<string> updatedArguments = [$"targets={endpointUrl}|{string.Join('+', fronts)}"];
        foreach (string argument in Arguments)
        {
            if (TrySplitKeyValue(argument, out string key, out _) &&
                (IsFrontKey(key) ||
                 key.Equals("url", StringComparison.OrdinalIgnoreCase) ||
                 key.Equals("targets", StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            updatedArguments.Add(argument);
        }

        return new TorBridgeLine(Transport, Host, Port, PositionalFingerprint, Fingerprint, updatedArguments);
    }

    /// <summary>
    /// Rewrites positional domain names to numeric IP literals and filters out unresolvable optional
    /// fronts or STUN servers using <paramref name="resolveHost"/>, returning <c>null</c> if any
    /// required bridge hostname lacks a resolved IP address.
    /// </summary>
    /// <param name="resolveHost">Lookup returning resolved IP addresses for a hostname, or empty/null when unresolvable.</param>
    /// <returns>Sanitized bridge line guaranteed to contain zero unresolved hostnames, or <c>null</c> if unusable.</returns>
    public TorBridgeLine? ResolveAndFilterHosts(Func<string, IReadOnlyList<IPAddress>?> resolveHost)
    {
        ArgumentNullException.ThrowIfNull(resolveHost);

        bool IsHostUsable(string? candidate)
        {
            string? trimmed = candidate?.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.Contains('/'))
            {
                return false;
            }

            if (IPAddress.TryParse(trimmed.Trim('[', ']'), out _))
            {
                return true;
            }

            return resolveHost(trimmed) is { Count: > 0 };
        }

        string resolvedHost = Host;
        if (!IPAddress.TryParse(Host, out _))
        {
            IReadOnlyList<IPAddress>? positionalAddresses = resolveHost(Host);
            if (positionalAddresses is not { Count: > 0 })
            {
                return null;
            }

            resolvedHost = positionalAddresses[0].ToString();
        }

        List<string> sanitizedArguments = new(Arguments.Count);
        foreach (string argument in Arguments)
        {
            if (!TrySplitKeyValue(argument, out string key, out string value))
            {
                sanitizedArguments.Add(argument);
                continue;
            }

            if (IsFrontKey(key))
            {
                string[] keptFronts = value
                    .Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .Where(IsHostUsable)
                    .ToArray();
                if (keptFronts.Length == 0)
                {
                    return null;
                }

                sanitizedArguments.Add($"{key}={string.Join(',', keptFronts)}");
            }
            else if (key.Equals("targets", StringComparison.OrdinalIgnoreCase))
            {
                List<string> keptTargets = [];
                foreach (string target in value.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    int pipeIndex = target.IndexOf('|');
                    if (pipeIndex < 0)
                    {
                        string? directUrlHost = TryGetUrlHost(target);
                        if (directUrlHost is null || IsHostUsable(directUrlHost))
                        {
                            keptTargets.Add(target);
                        }

                        continue;
                    }

                    string urlPart = target[..pipeIndex];
                    string? urlHost = TryGetUrlHost(urlPart);
                    if (urlHost is not null && !IsHostUsable(urlHost))
                    {
                        continue;
                    }

                    string[] keptFronts = target[(pipeIndex + 1)..]
                        .Split('+', StringSplitOptions.RemoveEmptyEntries)
                        .Where(IsHostUsable)
                        .ToArray();
                    if (keptFronts.Length == 0)
                    {
                        continue;
                    }

                    keptTargets.Add($"{urlPart}|{string.Join('+', keptFronts)}");
                }

                if (keptTargets.Count == 0)
                {
                    return null;
                }

                sanitizedArguments.Add($"targets={string.Join(',', keptTargets)}");
            }
            else if (IsUrlCarrierKey(key))
            {
                string? urlHost = TryGetUrlHost(value);
                if (urlHost is not null && !IsHostUsable(urlHost))
                {
                    return null;
                }

                sanitizedArguments.Add(argument);
            }
            else if (key.Equals("ice", StringComparison.OrdinalIgnoreCase))
            {
                List<string> keptServers = [];
                foreach (string server in value.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (TryExtractIceHost(server, out string iceHost) && !IsHostUsable(iceHost))
                    {
                        continue;
                    }

                    keptServers.Add(server);
                }

                if (keptServers.Count == 0)
                {
                    return null;
                }

                sanitizedArguments.Add($"ice={string.Join(',', keptServers)}");
            }
            else
            {
                sanitizedArguments.Add(argument);
            }
        }

        var candidateLine = new TorBridgeLine(
            Transport,
            resolvedHost,
            Port,
            PositionalFingerprint,
            Fingerprint,
            sanitizedArguments);

        return candidateLine.ExtractHostnames().All(name => resolveHost(name) is { Count: > 0 })
            ? candidateLine
            : null;
    }

    /// <summary>Builds the log-failure correlation signature for this bridge line at <paramref name="index"/>.</summary>
    /// <param name="index">Zero-based index of this bridge line in the active configuration.</param>
    /// <returns>Descriptor matching <c>lyrebird</c> dial targets and Tor OR proxy identity reports.</returns>
    internal BridgeFailureDescriptor BuildFailureDescriptor(int index)
    {
        bool hasMultiFronts = false;
        var urlEndpoints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var urlHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string argument in Arguments)
        {
            if (!TrySplitKeyValue(argument, out string key, out string value))
            {
                continue;
            }

            if (key.Equals("url", StringComparison.OrdinalIgnoreCase))
            {
                RecordUrlEndpoint(value, urlEndpoints, urlHosts);
            }
            else if (key.Equals("targets", StringComparison.OrdinalIgnoreCase))
            {
                if (value.Contains('+') || value.Contains(','))
                {
                    hasMultiFronts = true;
                }
                else
                {
                    int pipeIndex = value.IndexOf('|');
                    string targetUrlText = pipeIndex >= 0 ? value[..pipeIndex] : value;
                    RecordUrlEndpoint(targetUrlText, urlEndpoints, urlHosts);

                    if (pipeIndex >= 0 && pipeIndex + 1 < value.Length)
                    {
                        string singleFront = value[(pipeIndex + 1)..].Trim().Trim('[', ']');
                        if (singleFront.Length > 0)
                        {
                            urlEndpoints.Add($"{singleFront}:{DefaultHttpsPort}");
                            urlHosts.Add(singleFront);
                        }
                    }
                }
            }
            else if (IsFrontKey(key) && value.Contains(','))
            {
                hasMultiFronts = true;
            }
        }

        return new BridgeFailureDescriptor(index, hasMultiFronts, Endpoint, Fingerprint, urlEndpoints, urlHosts);
    }

    /// <summary>Formats the canonical bridge specification without a leading <c>Bridge </c> keyword.</summary>
    /// <returns>Whitespace-normalized bridge specification suitable for storage or <c>torrc</c> emission.</returns>
    public string Format()
    {
        List<string> tokens = new(Arguments.Count + 3);
        if (!string.IsNullOrEmpty(Transport))
        {
            tokens.Add(Transport);
        }

        tokens.Add(Endpoint);
        if (!string.IsNullOrEmpty(PositionalFingerprint))
        {
            tokens.Add(PositionalFingerprint);
        }

        tokens.AddRange(Arguments);
        return string.Join(' ', tokens);
    }

    /// <summary>Returns the canonical bridge specification produced by <see cref="Format"/>.</summary>
    /// <returns>Canonical bridge line string.</returns>
    public override string ToString() => Format();

    /// <summary>Extracts non-IP domain names from raw lines even when an exotic custom line omits a standard port token.</summary>
    /// <param name="rawLine">Unparsed raw bridge line.</param>
    /// <param name="destination">Set receiving discovered non-IP domain names.</param>
    internal static void CollectFallbackHostnamesFromRawLine(string rawLine, HashSet<string> destination)
    {
        string cleaned = StripDirective(rawLine);
        if (cleaned.Length == 0 || cleaned.StartsWith('#'))
        {
            return;
        }

        foreach (string token in cleaned.Split(TokenSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            CollectArgumentHostnames(token, destination);
        }
    }

    /// <summary>Extracts any non-IP domain names referenced by a single <c>key=value</c> transport argument.</summary>
    /// <param name="argument">Single bridge transport token to inspect.</param>
    /// <param name="destination">Set receiving discovered non-IP domain names.</param>
    static void CollectArgumentHostnames(string argument, HashSet<string> destination)
    {
        if (!TrySplitKeyValue(argument, out string key, out string value))
        {
            return;
        }

        if (IsFrontKey(key))
        {
            foreach (string front in value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                AddHostnameIfDomain(destination, front);
            }
        }
        else if (key.Equals("targets", StringComparison.OrdinalIgnoreCase))
        {
            foreach (string target in value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                int pipeIndex = target.IndexOf('|');
                if (pipeIndex < 0)
                {
                    AddHostnameIfDomain(destination, TryGetUrlHost(target));
                    continue;
                }

                AddHostnameIfDomain(destination, TryGetUrlHost(target[..pipeIndex]));
                foreach (string front in target[(pipeIndex + 1)..].Split('+', StringSplitOptions.RemoveEmptyEntries))
                {
                    AddHostnameIfDomain(destination, front);
                }
            }
        }
        else if (IsUrlCarrierKey(key))
        {
            AddHostnameIfDomain(destination, TryGetUrlHost(value));
        }
        else if (key.Equals("ice", StringComparison.OrdinalIgnoreCase))
        {
            foreach (string server in value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                if (TryExtractIceHost(server, out string iceHost))
                {
                    AddHostnameIfDomain(destination, iceHost);
                }
            }
        }
    }

    /// <summary>Extracts the host component of a STUN or TURN server token such as <c>stun:host:3478?transport=udp</c>.</summary>
    /// <param name="rawServer">Raw <c>ice=</c> server entry.</param>
    /// <param name="host">Extracted hostname or IP literal without port, credentials, or query string.</param>
    /// <returns><c>true</c> when a non-empty host component was extracted; otherwise <c>false</c>.</returns>
    internal static bool TryExtractIceHost(string rawServer, out string host)
    {
        host = string.Empty;
        string candidate = rawServer.Trim();
        if (candidate.Length == 0)
        {
            return false;
        }

        foreach (string prefix in IceSchemePrefixes)
        {
            if (candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                candidate = candidate[prefix.Length..];
                break;
            }
        }

        int queryIndex = candidate.IndexOf('?');
        if (queryIndex >= 0)
        {
            candidate = candidate[..queryIndex];
        }

        int atIndex = candidate.LastIndexOf('@');
        if (atIndex >= 0)
        {
            candidate = candidate[(atIndex + 1)..];
        }

        if (NetworkProbe.TrySplitHostPort(candidate, out host, out _))
        {
            return true;
        }

        if (candidate.StartsWith('['))
        {
            int closeBracket = candidate.IndexOf(']');
            if (closeBracket > 1)
            {
                host = candidate[1..closeBracket];
                return true;
            }

            return false;
        }

        host = candidate;
        return host.Length > 0;
    }

    /// <summary>Finds the primary Meek endpoint URL from <c>url=</c> or the first <c>targets=</c> entry.</summary>
    /// <returns>Meek endpoint URL string, or <c>null</c> if absent.</returns>
    string? TryFindMeekEndpointUrl()
    {
        foreach (string argument in Arguments)
        {
            if (!TrySplitKeyValue(argument, out string key, out string value))
            {
                continue;
            }

            if (key.Equals("url", StringComparison.OrdinalIgnoreCase) && value.Length > 0)
            {
                return value;
            }

            if (key.Equals("targets", StringComparison.OrdinalIgnoreCase))
            {
                string? firstTarget = value.Split(',', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                if (firstTarget is not null)
                {
                    int pipeIndex = firstTarget.IndexOf('|');
                    string urlPart = pipeIndex >= 0 ? firstTarget[..pipeIndex] : firstTarget;
                    if (urlPart.Length > 0)
                    {
                        return urlPart;
                    }
                }
            }
        }

        return null;
    }

    /// <summary>Splits a <c>key=value</c> transport argument on its first equals sign.</summary>
    /// <param name="token">Candidate argument token.</param>
    /// <param name="key">Argument key before <c>=</c>.</param>
    /// <param name="value">Argument value after <c>=</c>.</param>
    /// <returns><c>true</c> when <paramref name="token"/> contains a non-empty key before <c>=</c>.</returns>
    static bool TrySplitKeyValue(string token, out string key, out string value)
    {
        int separatorIndex = token.IndexOf('=');
        if (separatorIndex <= 0)
        {
            key = string.Empty;
            value = string.Empty;
            return false;
        }

        key = token[..separatorIndex];
        value = token[(separatorIndex + 1)..];
        return true;
    }

    /// <summary>Checks whether <paramref name="key"/> is <c>front</c> or <c>fronts</c>.</summary>
    /// <param name="key">Transport argument key.</param>
    /// <returns><c>true</c> for CDN front argument keys.</returns>
    static bool IsFrontKey(string key) =>
        key.Equals("front", StringComparison.OrdinalIgnoreCase) ||
        key.Equals("fronts", StringComparison.OrdinalIgnoreCase);

    /// <summary>Checks whether <paramref name="key"/> carries an HTTP/HTTPS endpoint URL (<c>url</c>, <c>ampcache</c>, <c>sqsqueue</c>).</summary>
    /// <param name="key">Transport argument key.</param>
    /// <returns><c>true</c> when the argument value is an absolute URL.</returns>
    static bool IsUrlCarrierKey(string key) =>
        key.Equals("url", StringComparison.OrdinalIgnoreCase) ||
        key.Equals("ampcache", StringComparison.OrdinalIgnoreCase) ||
        key.Equals("sqsqueue", StringComparison.OrdinalIgnoreCase);

    /// <summary>Extracts the host component of an absolute URI, or <c>null</c> when invalid.</summary>
    /// <param name="urlText">Candidate absolute URI text.</param>
    /// <returns>URI host string, or <c>null</c>.</returns>
    static string? TryGetUrlHost(string urlText) =>
        Uri.TryCreate(urlText, UriKind.Absolute, out Uri? parsedUri) ? parsedUri.Host : null;

    /// <summary>Records normalized <c>host:port</c> and unbracketed host literals for <paramref name="urlText"/>.</summary>
    /// <param name="urlText">Absolute URL from <c>url=</c> or <c>targets=</c>.</param>
    /// <param name="urlEndpoints">Set receiving normalized <c>host:port</c> strings.</param>
    /// <param name="urlHosts">Set receiving unbracketed host strings.</param>
    static void RecordUrlEndpoint(string urlText, HashSet<string> urlEndpoints, HashSet<string> urlHosts)
    {
        if (!Uri.TryCreate(urlText, UriKind.Absolute, out Uri? parsedUrl) ||
            string.IsNullOrWhiteSpace(parsedUrl.Host))
        {
            return;
        }

        int defaultPort = parsedUrl.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase)
            ? DefaultHttpPort
            : DefaultHttpsPort;
        int port = parsedUrl.IsDefaultPort ? defaultPort : parsedUrl.Port;
        string formattedHost = parsedUrl.HostNameType == UriHostNameType.IPv6 && !parsedUrl.Host.StartsWith('[')
            ? $"[{parsedUrl.Host}]"
            : parsedUrl.Host;
        urlEndpoints.Add($"{formattedHost}:{port}");
        urlHosts.Add(parsedUrl.Host.Trim('[', ']'));
    }

    /// <summary>Adds <paramref name="candidate"/> to <paramref name="names"/> when it is a non-numeric domain name.</summary>
    /// <param name="names">Target hostname set.</param>
    /// <param name="candidate">Host token to classify.</param>
    static void AddHostnameIfDomain(HashSet<string> names, string? candidate)
    {
        string? trimmed = candidate?.Trim().Trim('[', ']');
        if (string.IsNullOrEmpty(trimmed) ||
            trimmed.Contains('/') ||
            IPAddress.TryParse(trimmed, out _) ||
            trimmed.All(char.IsAsciiDigit))
        {
            return;
        }

        names.Add(trimmed);
    }
}
