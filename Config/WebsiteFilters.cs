using System.Globalization;

namespace TorVpnForWindows.Config;

/// <summary>Routing action applied to matching website domains or IP literals.</summary>
public enum WebsiteAction
{
    /// <summary>Bypass Tor and egress directly through <c>sing-box</c>'s physical direct outbound.</summary>
    Direct,

    /// <summary>Route traffic through Tor.</summary>
    Tor,

    /// <summary>Reject TCP connections and answer DNS queries with <c>NXDOMAIN</c>.</summary>
    Block
}

/// <summary>Domain scope generated when adding the active Chrome tab with one click.</summary>
public enum WebsiteAddScope
{
    /// <summary>Strip a leading <c>www.</c> label and include subdomains (for example <c>gemini.google.com</c>).</summary>
    SiteHost,

    /// <summary>Use the registrable root domain and include all subdomains (for example <c>google.com</c> or <c>site.com.tr</c>).</summary>
    RegistrableDomain,

    /// <summary>Match only the exact hostname without subdomains.</summary>
    ExactHost
}

/// <summary>One domain or IP routing rule owned by <see cref="WebsiteFilters"/>.</summary>
/// <param name="Domain">Normalized lowercase hostname (ASCII punycode) or numeric IP literal.</param>
/// <param name="IncludeSubdomains">Whether subdomains beneath <paramref name="Domain"/> also match.</param>
/// <param name="Action">Routing action applied to matching requests.</param>
public sealed record WebsiteRule(
    string Domain,
    bool IncludeSubdomains = true,
    WebsiteAction Action = WebsiteAction.Direct)
{
    /// <summary>Returns a normalized copy when <see cref="Domain"/> is valid; otherwise <c>null</c>.</summary>
    /// <returns>Normalized <see cref="WebsiteRule"/> or <c>null</c> for invalid/loopback entries.</returns>
    internal WebsiteRule? Normalized()
    {
        if (!WebsiteFilters.TryNormalizeDomain(Domain, out string normalizedDomain, out bool explicitWildcard, out bool isIpLiteral))
        {
            return null;
        }

        WebsiteAction action = Enum.IsDefined(Action) ? Action : WebsiteAction.Direct;
        if (WebsiteFilters.IsTorOnlyDomain(normalizedDomain) && action == WebsiteAction.Direct)
        {
            action = WebsiteAction.Tor;
        }

        bool includeSubdomains = !isIpLiteral && (IncludeSubdomains || explicitWildcard);
        return new WebsiteRule(normalizedDomain, includeSubdomains, action);
    }
}

/// <summary>Per-profile website filtering settings and Chrome quick-toggle defaults.</summary>
public sealed record WebsiteFilters
{
    static readonly HashSet<string> MultiLabelPublicSuffixes = new(StringComparer.Ordinal)
    {
        "com.tr", "org.tr", "gov.tr", "edu.tr", "net.tr", "bel.tr", "k12.tr", "gen.tr", "av.tr", "dr.tr", "pol.tr",
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "com.au", "net.au", "org.au",
        "co.jp", "ne.jp", "or.jp",
        "com.br", "com.cn", "co.kr", "co.in", "co.nz", "co.za",
        "com.mx", "com.ar", "com.sg", "com.hk", "com.tw", "com.ua", "com.pl",
        "eu.org"
    };

    static readonly string[] TorOnlySuffixes = [".onion", ".exit"];

    /// <summary>Compiled default website filtering snapshot (enabled, unmatched traffic uses Tor, Chrome adds Direct SiteHost).</summary>
    public static readonly WebsiteFilters Default = new();

    /// <summary>Whether website filter rules are actively enforced.</summary>
    public bool Enabled { get; init; } = true;

    /// <summary>Default route for unmatched websites (<see cref="WebsiteAction.Tor"/> or <see cref="WebsiteAction.Direct"/>).</summary>
    public WebsiteAction DefaultAction { get; init; } = WebsiteAction.Tor;

    /// <summary>Action assigned when the Chrome extension adds a new website.</summary>
    public WebsiteAction ChromeAddAction { get; init; } = WebsiteAction.Direct;

    /// <summary>Domain scope applied when the Chrome extension adds a new website.</summary>
    public WebsiteAddScope ChromeAddScope { get; init; } = WebsiteAddScope.SiteHost;

    /// <summary>Ordered domain/IP filtering rules.</summary>
    public ImmutableArray<WebsiteRule> Rules { get; init; } = [];

    /// <summary>Normalizes enum values, domains, and rule deduplication.</summary>
    /// <returns>Normalized <see cref="WebsiteFilters"/> instance.</returns>
    internal WebsiteFilters Normalized()
    {
        WebsiteAction defaultAction = DefaultAction == WebsiteAction.Direct ? WebsiteAction.Direct : WebsiteAction.Tor;
        WebsiteAction chromeAddAction = Enum.IsDefined(ChromeAddAction) ? ChromeAddAction : WebsiteAction.Direct;
        WebsiteAddScope chromeAddScope = Enum.IsDefined(ChromeAddScope) ? ChromeAddScope : WebsiteAddScope.SiteHost;

        List<WebsiteRule> cleaned = [];
        if (!Rules.IsDefault)
        {
            foreach (WebsiteRule? rawRule in Rules)
            {
                WebsiteRule? normalized = rawRule?.Normalized();
                if (normalized is null)
                {
                    continue;
                }

                int existingIndex = cleaned.FindIndex(rule =>
                    rule.IncludeSubdomains == normalized.IncludeSubdomains &&
                    rule.Domain.Equals(normalized.Domain, StringComparison.OrdinalIgnoreCase));
                if (existingIndex >= 0)
                {
                    cleaned[existingIndex] = normalized;
                }
                else
                {
                    cleaned.Add(normalized);
                }
            }
        }

        return new WebsiteFilters
        {
            Enabled = Enabled,
            DefaultAction = defaultAction,
            ChromeAddAction = chromeAddAction,
            ChromeAddScope = chromeAddScope,
            Rules = [.. cleaned]
        };
    }

    /// <summary>Checks whether <paramref name="normalizedDomain"/> belongs to Tor-only suffixes (<c>.onion</c> or <c>.exit</c>).</summary>
    /// <param name="normalizedDomain">Lowercase normalized hostname.</param>
    /// <returns><c>true</c> when direct egress must never be allowed for this domain.</returns>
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

            if (candidate.StartsWith('[') && candidate.EndsWith(']'))
            {
                candidate = candidate[1..^1];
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

    /// <summary>Extracts the target domain and subdomain flag for a normalized host under <paramref name="scope"/>.</summary>
    /// <param name="normalizedHost">Normalized hostname or IP literal.</param>
    /// <param name="scope">Desired scope strategy.</param>
    /// <returns>Target rule domain and whether subdomains should be included.</returns>
    public static (string Domain, bool IncludeSubdomains) ExtractTargetForScope(string normalizedHost, WebsiteAddScope scope)
    {
        if (!TryNormalizeDomain(normalizedHost, out string cleanHost, out _, out bool isIpLiteral))
        {
            return (string.Empty, false);
        }

        if (isIpLiteral)
        {
            return (cleanHost, false);
        }

        return scope switch
        {
            WebsiteAddScope.ExactHost => (cleanHost, false),
            WebsiteAddScope.RegistrableDomain => (ExtractRegistrableDomain(cleanHost), true),
            _ => (StripLeadingWww(cleanHost), true)
        };
    }

    /// <summary>Removes a leading <c>www.</c> label when at least one dot remains.</summary>
    /// <param name="host">Lowercase normalized hostname.</param>
    /// <returns>Host without leading <c>www.</c> when safe.</returns>
    static string StripLeadingWww(string host)
    {
        if (host.StartsWith("www.", StringComparison.Ordinal))
        {
            string remainder = host[4..];
            if (remainder.Contains('.', StringComparison.Ordinal))
            {
                return remainder;
            }
        }

        return host;
    }

    /// <summary>Extracts the registrable root domain honoring common multi-label public suffixes such as <c>.com.tr</c> and <c>.co.uk</c>.</summary>
    /// <param name="host">Lowercase normalized hostname.</param>
    /// <returns>Registrable domain name.</returns>
    static string ExtractRegistrableDomain(string host)
    {
        string[] labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length <= 2)
        {
            return host;
        }

        string lastTwo = $"{labels[^2]}.{labels[^1]}";
        if (MultiLabelPublicSuffixes.Contains(lastTwo))
        {
            return labels.Length >= 3 ? $"{labels[^3]}.{lastTwo}" : host;
        }

        return lastTwo;
    }

    /// <inheritdoc/>
    public bool Equals(WebsiteFilters? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        if (other is null)
        {
            return false;
        }

        ImmutableArray<WebsiteRule> leftRules = Rules.IsDefault ? [] : Rules;
        ImmutableArray<WebsiteRule> rightRules = other.Rules.IsDefault ? [] : other.Rules;
        return Enabled == other.Enabled &&
               DefaultAction == other.DefaultAction &&
               ChromeAddAction == other.ChromeAddAction &&
               ChromeAddScope == other.ChromeAddScope &&
               leftRules.SequenceEqual(rightRules);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Enabled);
        hash.Add(DefaultAction);
        hash.Add(ChromeAddAction);
        hash.Add(ChromeAddScope);
        if (!Rules.IsDefault)
        {
            foreach (WebsiteRule rule in Rules)
            {
                hash.Add(rule);
            }
        }

        return hash.ToHashCode();
    }
}

/// <summary>
/// Immutable compiled domain/IP matcher enforcing most-specific-rule precedence and safe
/// <c>.onion</c>/<c>.exit</c> routing for both live traffic and the Chrome extension toggle API.
/// </summary>
public sealed class WebsitePolicy
{
    readonly WebsiteRule[] ExactRules;
    readonly WebsiteRule[] SuffixRules;

    /// <summary>Snapshot of normalized <see cref="WebsiteFilters"/> backing this policy.</summary>
    public readonly WebsiteFilters Filters;

    /// <summary>Compiles <paramref name="filters"/> into exact and longest-first suffix rule tables.</summary>
    /// <param name="filters">Profile website filtering settings.</param>
    public WebsitePolicy(WebsiteFilters? filters)
    {
        Filters = (filters ?? WebsiteFilters.Default).Normalized();
        List<WebsiteRule> exact = [];
        List<WebsiteRule> suffix = [];

        foreach (WebsiteRule rule in Filters.Rules)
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
    }

    /// <summary>Finds the most specific matching <see cref="WebsiteRule"/> for <paramref name="rawHost"/>.</summary>
    /// <param name="rawHost">Hostname, URL, or numeric IP literal.</param>
    /// <returns>Matching <see cref="WebsiteRule"/>, or <c>null</c> when unmatched.</returns>
    public WebsiteRule? FindMatchingRule(string? rawHost)
    {
        if (!WebsiteFilters.TryNormalizeDomain(rawHost, out string host, out _, out _))
        {
            return null;
        }

        foreach (WebsiteRule exactRule in ExactRules)
        {
            if (exactRule.Domain.Equals(host, StringComparison.Ordinal))
            {
                return exactRule;
            }
        }

        foreach (WebsiteRule suffixRule in SuffixRules)
        {
            if (host.Equals(suffixRule.Domain, StringComparison.Ordinal) ||
                (host.Length > suffixRule.Domain.Length &&
                 host[host.Length - suffixRule.Domain.Length - 1] == '.' &&
                 host.EndsWith(suffixRule.Domain, StringComparison.Ordinal)))
            {
                return suffixRule;
            }
        }

        return null;
    }

    /// <summary>Determines the effective routing action for <paramref name="rawHost"/> (or optional <paramref name="fallbackIp"/>).</summary>
    /// <param name="rawHost">Primary sniffed or queried hostname.</param>
    /// <param name="fallbackIp">Optional destination IP literal checked only when <paramref name="rawHost"/> has no rule match.</param>
    /// <returns>Effective <see cref="WebsiteAction"/>.</returns>
    public WebsiteAction Decide(string? rawHost, string? fallbackIp = null)
    {
        string? normalizedHost = null;
        if (WebsiteFilters.TryNormalizeDomain(rawHost, out string parsedHost, out _, out _))
        {
            normalizedHost = parsedHost;
        }

        bool isTorOnly = WebsiteFilters.IsTorOnlyDomain(normalizedHost);
        if (!Filters.Enabled)
        {
            return WebsiteAction.Tor;
        }

        WebsiteRule? matched = normalizedHost is not null ? FindMatchingRule(normalizedHost) : null;
        if (matched is null && !string.IsNullOrWhiteSpace(fallbackIp))
        {
            matched = FindMatchingRule(fallbackIp);
        }

        if (matched is not null)
        {
            return isTorOnly && matched.Action == WebsiteAction.Direct ? WebsiteAction.Tor : matched.Action;
        }

        if (isTorOnly)
        {
            return WebsiteAction.Tor;
        }

        return Filters.DefaultAction == WebsiteAction.Direct ? WebsiteAction.Direct : WebsiteAction.Tor;
    }

    /// <summary>
    /// Toggles the website identified by <paramref name="urlOrHost"/> in <paramref name="current"/>:
    /// removes an existing matching rule or appends a new rule using <see cref="WebsiteFilters.ChromeAddScope"/>
    /// and <see cref="WebsiteFilters.ChromeAddAction"/>.
    /// </summary>
    /// <param name="current">Current profile website filter settings.</param>
    /// <param name="urlOrHost">Active browser tab URL or bare hostname.</param>
    /// <returns>Updated filters, whether a rule was added, and the affected domain string.</returns>
    public static (WebsiteFilters Updated, bool Added, string? AffectedDomain) ToggleUrlOrHost(
        WebsiteFilters current,
        string? urlOrHost)
    {
        WebsiteFilters normalized = current.Normalized();
        if (!WebsiteFilters.TryNormalizeDomain(urlOrHost, out string host, out _, out _))
        {
            return (normalized, false, null);
        }

        var policy = new WebsitePolicy(normalized);
        WebsiteRule? existing = policy.FindMatchingRule(host);
        if (existing is not null)
        {
            ImmutableArray<WebsiteRule> remaining = [.. normalized.Rules.Where(rule => !ReferenceEquals(rule, existing) && rule != existing)];
            return (normalized with { Rules = remaining }, false, existing.Domain);
        }

        (string targetDomain, bool includeSubdomains) = WebsiteFilters.ExtractTargetForScope(host, normalized.ChromeAddScope);
        if (targetDomain.Length == 0)
        {
            return (normalized, false, null);
        }

        WebsiteAction action = normalized.ChromeAddAction;
        if (WebsiteFilters.IsTorOnlyDomain(targetDomain) && action == WebsiteAction.Direct)
        {
            action = WebsiteAction.Tor;
        }

        var newRule = new WebsiteRule(targetDomain, includeSubdomains, action);
        return (normalized with { Rules = normalized.Rules.Add(newRule) }, true, targetDomain);
    }
}
