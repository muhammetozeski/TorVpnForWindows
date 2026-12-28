namespace TorVpnForWindows.Config;

/// <summary>Identifies one of the four user-editable filter lists across Internet Access and Tunnel.</summary>
public enum FilterListKind
{
    /// <summary>Internet access whitelist (only listed programs and websites may reach the internet).</summary>
    InternetWhitelist,

    /// <summary>Internet access blacklist (listed programs and websites are blocked from reaching the internet).</summary>
    InternetBlacklist,

    /// <summary>Tunnel whitelist (listed programs and websites route through Tor).</summary>
    TunnelWhitelist,

    /// <summary>Tunnel blacklist (listed programs and websites bypass Tor directly as VPN exceptions).</summary>
    TunnelBlacklist
}

/// <summary>Effective routing decision produced by <see cref="UnifiedWebsitePolicy"/> for a connection or DNS query.</summary>
public enum WebsiteAction
{
    /// <summary>Bypass Tor and egress directly over the physical network interface.</summary>
    Direct,

    /// <summary>Route traffic through Tor.</summary>
    Tor,

    /// <summary>Reject TCP connections and answer DNS queries with <c>NXDOMAIN</c>.</summary>
    Block
}

/// <summary>One domain or numeric IP rule stored inside an Internet or Tunnel whitelist/blacklist.</summary>
/// <param name="Domain">Normalized lowercase ASCII hostname (punycode) or canonical IP literal.</param>
/// <param name="IncludeSubdomains">Whether subdomains beneath <paramref name="Domain"/> also match.</param>
public sealed record WebsiteRule(string Domain, bool IncludeSubdomains = true)
{
    /// <summary>Validates and normalizes this rule, returning <c>null</c> for invalid or loopback inputs.</summary>
    /// <param name="forbidTorOnly">When <c>true</c>, drops <c>.onion</c> and <c>.exit</c> entries (used on tunnel direct bypass lists).</param>
    /// <returns>Normalized <see cref="WebsiteRule"/>, or <c>null</c> when invalid.</returns>
    internal WebsiteRule? Normalized(bool forbidTorOnly = false)
    {
        if (!DomainRules.TryNormalizeDomain(Domain, out string normalizedDomain, out bool explicitWildcard, out bool isIpLiteral))
        {
            return null;
        }

        if (forbidTorOnly && DomainRules.IsTorOnlyDomain(normalizedDomain))
        {
            return null;
        }

        bool includeSubdomains = !isIpLiteral && (IncludeSubdomains || explicitWildcard);
        return new WebsiteRule(normalizedDomain, includeSubdomains);
    }
}

/// <summary>
/// Normalizes domain names, URLs, and IP literals into canonical <see cref="WebsiteRule"/> values
/// and deduplicates website rule arrays.
/// </summary>
public static class DomainRules
{
    static readonly string[] TorOnlySuffixes = [".onion", ".exit"];

    /// <summary>Checks whether <paramref name="normalizedDomain"/> belongs to Tor-only suffixes (<c>.onion</c> or <c>.exit</c>).</summary>
    /// <param name="normalizedDomain">Lowercase normalized hostname.</param>
    /// <returns><c>true</c> when the domain can only resolve inside Tor.</returns>
    public static bool IsTorOnlyDomain(string? normalizedDomain)
    {
        if (string.IsNullOrWhiteSpace(normalizedDomain))
        {
            return false;
        }

        string trimmed = normalizedDomain.Trim().TrimEnd('.');
        foreach (string suffix in TorOnlySuffixes)
        {
            if (trimmed.Equals(suffix[1..], StringComparison.OrdinalIgnoreCase) ||
                trimmed.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Normalizes a domain pattern, hostname, IP literal, or HTTP/HTTPS URL into lowercase ASCII punycode
    /// or canonical IP notation while rejecting loopback addresses and malformed labels.
    /// </summary>
    /// <param name="rawInput">User-entered hostname, wildcard pattern, IP literal, or URL.</param>
    /// <param name="normalizedDomain">Normalized domain or IP literal when valid.</param>
    /// <param name="explicitWildcardSubdomains"><c>true</c> when input started with <c>*.</c> or <c>.</c>.</param>
    /// <param name="isIpLiteral"><c>true</c> when <paramref name="normalizedDomain"/> is an IPv4/IPv6 literal.</param>
    /// <returns><c>true</c> when <paramref name="rawInput"/> represents a valid filter target; otherwise <c>false</c>.</returns>
    public static bool TryNormalizeDomain(
        string? rawInput,
        out string normalizedDomain,
        out bool explicitWildcardSubdomains,
        out bool isIpLiteral)
    {
        normalizedDomain = string.Empty;
        explicitWildcardSubdomains = false;
        isIpLiteral = false;

        if (string.IsNullOrWhiteSpace(rawInput))
        {
            return false;
        }

        string candidate = rawInput.Trim();
        if (candidate.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri) ||
                (!uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) &&
                 !uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            candidate = uri.Host;
        }
        else
        {
            int slashIndex = candidate.IndexOfAny(['/', '?', '#']);
            if (slashIndex >= 0)
            {
                candidate = candidate[..slashIndex];
            }

            if (candidate.StartsWith('['))
            {
                int closingBracket = candidate.IndexOf(']');
                if (closingBracket > 0)
                {
                    string trailing = candidate[(closingBracket + 1)..];
                    if (trailing.Length == 0 ||
                        (trailing.StartsWith(':') &&
                         int.TryParse(trailing[1..], NumberStyles.None, CultureInfo.InvariantCulture, out _)))
                    {
                        candidate = candidate[1..closingBracket];
                    }
                }
            }
            else if (candidate.Count(static character => character == ':') == 1)
            {
                int colonIndex = candidate.IndexOf(':');
                string portPart = candidate[(colonIndex + 1)..];
                if (int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out _))
                {
                    candidate = candidate[..colonIndex];
                }
            }
        }

        candidate = candidate.Trim().Trim('[', ']');
        if (candidate.StartsWith("*.", StringComparison.Ordinal))
        {
            explicitWildcardSubdomains = true;
            candidate = candidate[2..];
        }
        else if (candidate.StartsWith('.'))
        {
            explicitWildcardSubdomains = true;
            candidate = candidate[1..];
        }

        candidate = candidate.TrimEnd('.').ToLowerInvariant();
        if (candidate.Length == 0 ||
            candidate.Equals("localhost", StringComparison.Ordinal) ||
            candidate.EndsWith(".localhost", StringComparison.Ordinal))
        {
            return false;
        }

        if (IPAddress.TryParse(candidate, out IPAddress? parsedIp))
        {
            if (IPAddress.IsLoopback(parsedIp) ||
                parsedIp.Equals(IPAddress.Any) ||
                parsedIp.Equals(IPAddress.IPv6Any) ||
                parsedIp.Equals(IPAddress.Broadcast))
            {
                return false;
            }

            normalizedDomain = parsedIp.ToString().ToLowerInvariant();
            explicitWildcardSubdomains = false;
            isIpLiteral = true;
            return true;
        }

        string asciiHost;
        try
        {
            var idn = new IdnMapping();
            asciiHost = idn.GetAscii(candidate).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (asciiHost.Length is 0 or > 253)
        {
            return false;
        }

        string[] labels = asciiHost.Split('.');
        if (labels.Length < 1)
        {
            return false;
        }

        foreach (string label in labels)
        {
            if (label.Length is 0 or > 63 || label.StartsWith('-') || label.EndsWith('-'))
            {
                return false;
            }

            foreach (char character in label)
            {
                bool valid = char.IsAsciiLetterOrDigit(character) || character is '-' or '_';
                if (!valid)
                {
                    return false;
                }
            }
        }

        normalizedDomain = asciiHost;
        return true;
    }

    /// <summary>Extracts a clean site host (stripping leading <c>www.</c> when safe) and subdomain flag for quick tab toggles.</summary>
    /// <param name="rawUrlOrHost">Browser tab URL or hostname.</param>
    /// <returns>Normalized rule target, or <c>null</c> when invalid.</returns>
    public static WebsiteRule? ExtractQuickSiteRule(string? rawUrlOrHost)
    {
        if (!TryNormalizeDomain(rawUrlOrHost, out string cleanHost, out _, out bool isIpLiteral))
        {
            return null;
        }

        if (isIpLiteral)
        {
            return new WebsiteRule(cleanHost, IncludeSubdomains: false);
        }

        string domain = cleanHost;
        if (domain.StartsWith("www.", StringComparison.Ordinal))
        {
            string remainder = domain[4..];
            if (remainder.Contains('.', StringComparison.Ordinal))
            {
                domain = remainder;
            }
        }

        return new WebsiteRule(domain, IncludeSubdomains: true);
    }

    /// <summary>Normalizes and deduplicates an array of <see cref="WebsiteRule"/> entries by domain.</summary>
    /// <param name="rules">Raw website rules.</param>
    /// <param name="forbidTorOnly">When <c>true</c>, strips <c>.onion</c>/<c>.exit</c> entries.</param>
    /// <returns>Normalized immutable rule array.</returns>
    internal static ImmutableArray<WebsiteRule> Clean(ImmutableArray<WebsiteRule> rules, bool forbidTorOnly = false)
    {
        if (rules.IsDefaultOrEmpty)
        {
            return [];
        }

        List<WebsiteRule> cleaned = [];
        foreach (WebsiteRule? rawRule in rules)
        {
            WebsiteRule? normalized = rawRule?.Normalized(forbidTorOnly);
            if (normalized is null)
            {
                continue;
            }

            int existingIndex = cleaned.FindIndex(existing =>
                existing.Domain.Equals(normalized.Domain, StringComparison.OrdinalIgnoreCase));
            if (existingIndex >= 0)
            {
                cleaned[existingIndex] = new WebsiteRule(
                    normalized.Domain,
                    cleaned[existingIndex].IncludeSubdomains || normalized.IncludeSubdomains);
            }
            else
            {
                cleaned.Add(normalized);
            }
        }

        return [.. cleaned];
    }
}

/// <summary>Compiled exact and longest-suffix matcher over one list's <see cref="WebsiteRule"/> collection.</summary>
public sealed class WebsiteRuleSet
{
    /// <summary>Shared empty rule set matching nothing.</summary>
    public static readonly WebsiteRuleSet Empty = new([]);

    readonly WebsiteRule[] ExactRules;
    readonly WebsiteRule[] SuffixRules;

    /// <summary>Number of compiled rules in this set.</summary>
    public readonly int Count;

    /// <summary>Compiles normalized <paramref name="rules"/> into exact and longest-first suffix tables.</summary>
    /// <param name="rules">Normalized website rules.</param>
    public WebsiteRuleSet(ImmutableArray<WebsiteRule> rules)
    {
        if (rules.IsDefaultOrEmpty)
        {
            ExactRules = [];
            SuffixRules = [];
            Count = 0;
            return;
        }

        List<WebsiteRule> exact = [];
        List<WebsiteRule> suffix = [];
        foreach (WebsiteRule rule in rules)
        {
            if (rule.IncludeSubdomains)
            {
                suffix.Add(rule);
            }
            else
            {
                exact.Add(rule);
            }
        }

        ExactRules = [.. exact];
        SuffixRules = [.. suffix.OrderByDescending(static rule => rule.Domain.Length)];
        Count = ExactRules.Length + SuffixRules.Length;
    }

    /// <summary>Finds the most specific matching <see cref="WebsiteRule"/> for <paramref name="normalizedHostOrIp"/>.</summary>
    /// <param name="normalizedHostOrIp">Lowercase normalized hostname or canonical IP literal.</param>
    /// <returns>Matching <see cref="WebsiteRule"/>, or <c>null</c> when unmatched.</returns>
    public WebsiteRule? FindMatch(string? normalizedHostOrIp)
    {
        if (Count == 0 || string.IsNullOrEmpty(normalizedHostOrIp))
        {
            return null;
        }

        foreach (WebsiteRule exact in ExactRules)
        {
            if (exact.Domain.Equals(normalizedHostOrIp, StringComparison.Ordinal))
            {
                return exact;
            }
        }

        foreach (WebsiteRule suffix in SuffixRules)
        {
            if (normalizedHostOrIp.Equals(suffix.Domain, StringComparison.Ordinal) ||
                (normalizedHostOrIp.Length > suffix.Domain.Length &&
                 normalizedHostOrIp[normalizedHostOrIp.Length - suffix.Domain.Length - 1] == '.' &&
                 normalizedHostOrIp.EndsWith(suffix.Domain, StringComparison.Ordinal)))
            {
                return suffix;
            }
        }

        return null;
    }

    /// <summary>Checks whether <paramref name="normalizedHost"/> or <paramref name="fallbackIp"/> matches any rule in this set.</summary>
    /// <param name="normalizedHost">Primary normalized hostname, or <c>null</c>.</param>
    /// <param name="fallbackIp">Fallback normalized IP literal, or <c>null</c>.</param>
    /// <returns>Matched <see cref="WebsiteRule"/>, or <c>null</c>.</returns>
    public WebsiteRule? FindMatchWithFallback(string? normalizedHost, string? fallbackIp) =>
        FindMatch(normalizedHost) ?? FindMatch(fallbackIp);
}

/// <summary>
/// Evaluates website routing and blocking decisions across the unified <see cref="SettingsValues.InternetLists"/>
/// and <see cref="SettingsValues.TunnelLists"/> hierarchy (<c>Internet Access &gt; Tunnel</c>, <c>Website &gt; Program</c>).
/// </summary>
public sealed class UnifiedWebsitePolicy
{
    /// <summary>Whether website rules inside Internet and Tunnel lists are currently active.</summary>
    public readonly bool Enabled;

    /// <summary>Whether the Internet whitelist is active and contains at least one website rule.</summary>
    public readonly bool HasActiveInternetWebsiteWhitelist;

    /// <summary>Whether the Internet whitelist also contains at least one executable path.</summary>
    public readonly bool HasActiveInternetProgramWhitelist;

    /// <summary>Active Internet whitelist website matcher.</summary>
    public readonly WebsiteRuleSet InternetWhitelist;

    /// <summary>Active Internet blacklist website matcher.</summary>
    public readonly WebsiteRuleSet InternetBlacklist;

    /// <summary>Active Tunnel whitelist website matcher.</summary>
    public readonly WebsiteRuleSet TunnelWhitelist;

    /// <summary>Active Tunnel blacklist (VPN exception) website matcher.</summary>
    public readonly WebsiteRuleSet TunnelBlacklist;

    /// <summary>Compiles all active website rules from <paramref name="settings"/>.</summary>
    /// <param name="settings">Profile settings snapshot.</param>
    public UnifiedWebsitePolicy(SettingsValues settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        Enabled = settings.WebsiteFilteringEnabled;

        ProgramLists internet = settings.InternetLists;
        ProgramLists tunnel = settings.TunnelLists;

        InternetWhitelist = Enabled && internet.WhitelistEnabled
            ? new WebsiteRuleSet(internet.WebsiteWhitelist)
            : WebsiteRuleSet.Empty;
        InternetBlacklist = Enabled && internet.BlacklistEnabled
            ? new WebsiteRuleSet(internet.WebsiteBlacklist)
            : WebsiteRuleSet.Empty;
        TunnelWhitelist = Enabled && tunnel.WhitelistEnabled
            ? new WebsiteRuleSet(tunnel.WebsiteWhitelist)
            : WebsiteRuleSet.Empty;
        TunnelBlacklist = Enabled && tunnel.BlacklistEnabled
            ? new WebsiteRuleSet(tunnel.WebsiteBlacklist)
            : WebsiteRuleSet.Empty;

        HasActiveInternetWebsiteWhitelist = InternetWhitelist.Count > 0;
        HasActiveInternetProgramWhitelist = internet.WhitelistEnabled && !internet.Whitelist.IsDefaultOrEmpty;
    }

    /// <summary>Whether any Internet website rule (whitelist or blacklist) is currently active.</summary>
    public bool HasActiveInternetWebsiteRules => InternetWhitelist.Count > 0 || InternetBlacklist.Count > 0;

    /// <summary>Checks whether <paramref name="normalizedHost"/> matches any user-configured rule so non-listed browsing domains are never cached in memory.</summary>
    /// <param name="normalizedHost">Lowercase normalized hostname.</param>
    /// <returns><c>true</c> only when <paramref name="normalizedHost"/> matches an active Internet or Tunnel website rule.</returns>
    public bool HasExplicitRuleFor(string? normalizedHost) =>
        Enabled &&
        !string.IsNullOrEmpty(normalizedHost) &&
        (InternetBlacklist.FindMatch(normalizedHost) is not null ||
         InternetWhitelist.FindMatch(normalizedHost) is not null ||
         TunnelBlacklist.FindMatch(normalizedHost) is not null ||
         TunnelWhitelist.FindMatch(normalizedHost) is not null);

    /// <summary>
    /// Computes the effective <see cref="WebsiteAction"/> for a target hostname/IP arriving from a
    /// process whose program-level tunnel default is <paramref name="programUsesTorByDefault"/>.
    /// </summary>
    /// <param name="rawHost">Sniffed or queried hostname, or <c>null</c>.</param>
    /// <param name="fallbackIp">Destination IP literal checked when <paramref name="rawHost"/> is absent or unmatched.</param>
    /// <param name="programUsesTorByDefault">Whether the originating executable routes through Tor when no website rule matches.</param>
    /// <param name="programInInternetWhitelist">Whether the originating executable is explicitly listed in <c>InternetLists.Whitelist</c>.</param>
    /// <returns>Deterministic <see cref="WebsiteAction"/> (<c>Block</c>, <c>Direct</c>, or <c>Tor</c>).</returns>
    public WebsiteAction Decide(
        string? rawHost,
        string? fallbackIp = null,
        bool programUsesTorByDefault = true,
        bool programInInternetWhitelist = false)
    {
        string? host = DomainRules.TryNormalizeDomain(rawHost, out string parsedHost, out _, out _)
            ? parsedHost
            : null;
        string? ip = DomainRules.TryNormalizeDomain(fallbackIp, out string parsedIp, out _, out _)
            ? parsedIp
            : null;

        if (Enabled)
        {
            if (InternetBlacklist.FindMatchWithFallback(host, ip) is not null)
            {
                return WebsiteAction.Block;
            }

            if (HasActiveInternetWebsiteWhitelist &&
                !programInInternetWhitelist &&
                InternetWhitelist.FindMatchWithFallback(host, ip) is null)
            {
                return WebsiteAction.Block;
            }
        }

        if (DomainRules.IsTorOnlyDomain(host))
        {
            return WebsiteAction.Tor;
        }

        if (Enabled)
        {
            if (TunnelBlacklist.FindMatchWithFallback(host, ip) is not null)
            {
                return WebsiteAction.Direct;
            }

            if (TunnelWhitelist.FindMatchWithFallback(host, ip) is not null)
            {
                return WebsiteAction.Tor;
            }
        }

        return programUsesTorByDefault ? WebsiteAction.Tor : WebsiteAction.Direct;
    }

    /// <summary>
    /// Toggles <paramref name="urlOrHost"/> inside <c>TunnelLists.WebsiteBlacklist</c> (VPN exception list),
    /// automatically enabling the tunnel blacklist flag when adding a new exception rule.
    /// </summary>
    /// <param name="current">Current profile settings snapshot.</param>
    /// <param name="urlOrHost">Active Chrome tab URL or hostname.</param>
    /// <returns>Updated <see cref="ProgramLists"/>, whether a rule was added, and the affected domain.</returns>
    public static (ProgramLists UpdatedTunnelLists, bool Added, string? AffectedDomain) ToggleTunnelException(
        SettingsValues current,
        string? urlOrHost)
    {
        ArgumentNullException.ThrowIfNull(current);
        ProgramLists tunnel = current.TunnelLists.Normalized();
        if (!DomainRules.TryNormalizeDomain(urlOrHost, out string host, out _, out _) ||
            DomainRules.IsTorOnlyDomain(host))
        {
            return (tunnel, false, null);
        }

        var existingMatcher = new WebsiteRuleSet(tunnel.WebsiteBlacklist);
        WebsiteRule? matched = existingMatcher.FindMatch(host);
        if (matched is not null && tunnel.BlacklistEnabled)
        {
            ImmutableArray<WebsiteRule> remaining = [.. tunnel.WebsiteBlacklist.Where(rule =>
                !rule.Domain.Equals(matched.Domain, StringComparison.OrdinalIgnoreCase))];
            return (tunnel with { WebsiteBlacklist = remaining }, false, matched.Domain);
        }

        WebsiteRule? quickRule = DomainRules.ExtractQuickSiteRule(host);
        if (quickRule is null)
        {
            return (tunnel, false, null);
        }

        ImmutableArray<WebsiteRule> updatedBlacklist = matched is not null
            ? tunnel.WebsiteBlacklist
            : DomainRules.Clean(tunnel.WebsiteBlacklist.Add(quickRule), forbidTorOnly: true);

        ProgramListMode nextMode = ProgramLists.ComposeMode(tunnel.WhitelistEnabled, blacklistEnabled: true);
        return (tunnel with { Mode = nextMode, WebsiteBlacklist = updatedBlacklist }, true, quickRule.Domain);
    }
}
