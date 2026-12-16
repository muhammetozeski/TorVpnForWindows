using System.Text.Json;
using System.Text.Json.Serialization;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Config;

public enum BridgeOrigin
{
    /// <summary>Fetched from the Tor Project during this session.</summary>
    Live,

    /// <summary>Read from a previous fetch stored on disk.</summary>
    Cached,

    /// <summary>The list compiled into this build, used when the Tor Project cannot be reached.</summary>
    Embedded,

    /// <summary>Lines the user pasted in themselves.</summary>
    User
}

public sealed record BridgeStage(BridgeMode Mode, TimeSpan Timeout, bool IsPrimary, int StepNumber, int TotalSteps);

public sealed record BridgePlan(IReadOnlyList<BridgeStage> Stages, BridgeFallbackEndAction EndAction, BridgeMode? TerminalStayMode);

public sealed record BridgeSet(
    IReadOnlyList<string> Lines,
    BridgeOrigin Origin,
    DateTimeOffset? FetchedAt,
    BridgeMode EffectiveMode = BridgeMode.None);

/// <summary>
/// Supplies the bridge lines Tor should use.
///
/// The Tor Project publishes its built-in bridges at a stable endpoint, and those bridges are
/// retired and replaced over time. Shipping a copy compiled into the application would mean the
/// list ages with the release rather than with the network, so the current list is fetched and
/// cached instead. The compiled-in copy is only the last resort, for the case where the endpoint
/// itself is unreachable, which is exactly when someone needs bridges most.
/// </summary>
/// <summary>
/// Thrown when <see cref="BridgeMode.Custom"/> is requested while the custom bridge list contains
/// no bridge lines, allowing the supervisor to advance immediately to configured fallback stages.
/// </summary>
public sealed class EmptyCustomBridgesException(string message) : InvalidOperationException(message);

public static class BridgeProvider
{
    const bool IsLogEnabled = true;
    private const string BuiltinUrl = "https://bridges.torproject.org/moat/circumvention/builtin";

    [ShowInUI(nameof(TimeSpan.FromDays), Min = 0.1, Max = 90, Order = 1)]
    public static TimeSpan CacheLifetime = TimeSpan.FromDays(3);

    [ShowInUI(Min = 10, Max = 600, Order = 2)]
    public static TimeSpan DirectPlanTimeout = TimeSpan.FromSeconds(45);

    [ShowInUI(Min = 3, Max = 120, Order = 3)]
    public static TimeSpan RefreshConnectTimeout = TimeSpan.FromSeconds(15);

    [ShowInUI(Min = 5, Max = 300, Order = 4)]
    public static TimeSpan RefreshRequestTimeout = TimeSpan.FromSeconds(60);

    private static string CacheFile => AppPaths.BridgesCacheFile;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    /// <summary>
    /// Resolves the bridge lines for the configured mode, without touching the network.
    ///
    /// This runs before Tor exists, so it must not make a connection of any kind. Asking
    /// bridges.torproject.org for the list at this point would put that name into a plaintext DNS
    /// query and into the SNI field of a TLS handshake, telling anyone watching the network that
    /// Tor is about to be used. Hiding exactly that is the only reason to be using a bridge.
    ///
    /// The list is instead refreshed by <see cref="RefreshThroughTorAsync"/> once a connection
    /// exists, and read from the cache here on the next run. A first run with no cache uses the
    /// compiled-in list, which is what it is for.
    /// </summary>
    /// <summary>
    /// Builds the selection-specific timed execution plan (primary stage, ordered enabled fallback
    /// stages, and terminal action). When bridges are enabled, <see cref="BridgeMode.None"/> is
    /// never produced at any stage or terminal action.
    /// </summary>
    public static BridgePlan BuildPlan(SettingsValues settings)
    {
        if (settings.BridgeMode == BridgeMode.None)
        {
            return new BridgePlan(
                [new BridgeStage(BridgeMode.None, DirectPlanTimeout, IsPrimary: true, StepNumber: 1, TotalSteps: 1)],
                BridgeFallbackEndAction.RestartChain,
                TerminalStayMode: null);
        }

        var hasCustomLines = HasCustomLines(settings);
        var rule = (settings.BridgeFallbacks ?? BridgeFallbacks.Default).RuleFor(settings.BridgeMode);
        var raw = new List<(BridgeMode Mode, TimeSpan Timeout, bool IsPrimary)>
        {
            (settings.BridgeMode, TimeSpan.FromSeconds(rule.PrimaryTimeoutSeconds), true)
        };

        foreach (var step in rule.Steps)
        {
            if (!step.Enabled || step.Mode == BridgeMode.None)
            {
                continue;
            }

            if (step.Mode == BridgeMode.Custom && !hasCustomLines)
            {
                continue;
            }

            raw.Add((step.Mode, TimeSpan.FromSeconds(step.TimeoutSeconds), false));
        }

        var stages = new List<BridgeStage>(raw.Count);
        for (var i = 0; i < raw.Count; i++)
        {
            stages.Add(new BridgeStage(raw[i].Mode, raw[i].Timeout, raw[i].IsPrimary, i + 1, raw.Count));
        }

        BridgeMode? terminal = rule.EndAction switch
        {
            BridgeFallbackEndAction.StayObfs4 => BridgeMode.Obfs4,
            BridgeFallbackEndAction.StayMeek => BridgeMode.Meek,
            BridgeFallbackEndAction.StaySnowflake => BridgeMode.Snowflake,
            BridgeFallbackEndAction.StayCustom => hasCustomLines
                ? BridgeMode.Custom
                : stages.FirstOrDefault(s => s.Mode != BridgeMode.Custom)?.Mode ?? BridgeMode.Obfs4,
            _ => null
        };

        return new BridgePlan(stages, rule.EndAction, terminal);
    }

    /// <summary>
    /// Trims whitespace and strips an optional leading <c>Bridge </c> directive pasted from
    /// <c>torrc</c>, Tor Browser, or <c>bridges.torproject.org</c> so generated configurations
    /// never emit <c>Bridge Bridge ...</c> and parsers always inspect the transport token first.
    /// </summary>
    public static string StripBridgeDirective(string? rawLine)
    {
        if (string.IsNullOrWhiteSpace(rawLine))
        {
            return string.Empty;
        }

        var trimmed = rawLine.Trim();

        // A bare "Bridge" directive with nothing after it carries no bridge; passing it through
        // would emit an invalid "Bridge Bridge" torrc line and make tor.exe refuse to start.
        if (trimmed.Equals("bridge", StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        if (trimmed.Length > 7 &&
            trimmed.StartsWith("bridge", StringComparison.OrdinalIgnoreCase) &&
            char.IsWhiteSpace(trimmed[6]))
        {
            return trimmed[6..].TrimStart();
        }

        return trimmed;
    }

    public static List<string> CleanBridgeLines(IEnumerable<string?>? lines)
    {
        if (lines is null)
        {
            return [];
        }

        var cleaned = new List<string>();
        foreach (var raw in lines)
        {
            var clean = StripBridgeDirective(raw);
            if (clean.Length > 0 && !clean.StartsWith('#'))
            {
                cleaned.Add(clean);
            }
        }

        return cleaned;
    }

    public static List<string> ParseCustomBridgeLines(string? rawText) =>
        string.IsNullOrWhiteSpace(rawText)
            ? []
            : CleanBridgeLines(rawText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));

    public static HttpClient CreateTorSocksHttpClient(int socksPort, TimeSpan connectTimeout, TimeSpan requestTimeout)
    {
        var handler = new SocketsHttpHandler
        {
            Proxy = new System.Net.WebProxy($"socks5://{AppConstants.LoopbackIpv4}:{socksPort}"),
            UseProxy = true,
            UseCookies = false,
            ConnectTimeout = connectTimeout
        };

        var http = new HttpClient(handler, disposeHandler: true) { Timeout = requestTimeout };
        http.DefaultRequestHeaders.UserAgent.ParseAdd(AppConstants.NeutralHttpUserAgent);
        return http;
    }

    public static bool HasCustomLines(SettingsValues settings) =>
        !settings.CustomBridges.IsDefault &&
        CleanBridgeLines(settings.CustomBridges).Count > 0;

    public static IReadOnlyList<BridgeMode> CandidateModes(SettingsValues settings) =>
        BuildPlan(settings).Stages.Select(stage => stage.Mode).ToArray();

    public static Task<BridgeSet> ResolveAsync(
        SettingsValues settings,
        CancellationToken cancellationToken,
        int fallbackAttempt = 0,
        BridgeMode? explicitMode = null)
    {
        if (settings.BridgeMode == BridgeMode.None)
        {
            return Task.FromResult(new BridgeSet([], BridgeOrigin.User, null, BridgeMode.None));
        }

        BridgeMode selectedMode;
        if (explicitMode is { } forced && forced != BridgeMode.None)
        {
            selectedMode = forced;
        }
        else
        {
            var candidates = CandidateModes(settings);
            var index = fallbackAttempt <= 0 ? 0 : fallbackAttempt % candidates.Count;
            selectedMode = candidates[index];
        }

        var isFallback = selectedMode != settings.BridgeMode;

        if (selectedMode == BridgeMode.Custom)
        {
            var customSource = settings.CustomBridges.IsDefault
                ? System.Collections.Immutable.ImmutableArray<string>.Empty
                : settings.CustomBridges;
            var lines = CleanBridgeLines(customSource);

            if (lines.Count == 0) throw new EmptyCustomBridgesException("Custom bridge mode requires at least one bridge; no direct Tor connection will be started.");

            return Task.FromResult(new BridgeSet(lines, BridgeOrigin.User, null, BridgeMode.Custom));
        }

        if (isFallback)
        {
            Log(
                $"Primary {settings.BridgeMode} bridge(s) did not connect; falling back to {selectedMode} bridges",
                isRun: IsLogEnabled);
        }

        // When falling back to meek from another mode (or retrying meek after a single front failed),
        // hand lyrebird all verified fronts so a single blocked front does not stall the fallback.
        var meekFront = isFallback || fallbackAttempt > 0 ? MeekFronts.Mixed : settings.MeekFront;
        var cache = ReadCache();

        if (cache is not null)
        {
            var cached = Select(cache, selectedMode);
            if (cached.Count > 0)
            {
                var age = DateTimeOffset.UtcNow - cache.FetchedAt;
                var effectiveLines = cached;
                if (fallbackAttempt > 0 || age < TimeSpan.Zero || age > CacheLifetime * 3)
                {
                    // Merge embedded bridges behind cached ones on retry or when the cache is very old,
                    // so a stale cache of retired relays can never permanently shadow newer built-in bridges.
                    var combined = new List<string>(cached);
                    foreach (var builtin in BuiltInBridges.For(selectedMode))
                    {
                        if (!combined.Contains(builtin, StringComparer.Ordinal))
                        {
                            combined.Add(builtin);
                        }
                    }

                    effectiveLines = combined;
                }

                Log(
                    $"Using cached {selectedMode} bridges from {cache.FetchedAt:yyyy-MM-dd HH:mm} UTC " +
                    $"({age.TotalDays:0.#} day(s) old, {effectiveLines.Count} line(s))", isRun: IsLogEnabled);

                return Task.FromResult(
                    new BridgeSet(WithChosenFront(effectiveLines, selectedMode, meekFront), BridgeOrigin.Cached, cache.FetchedAt, selectedMode));
            }
        }

        Log($"No cached {selectedMode} bridge list yet; using the built-in one until a connection can refresh it", isRun: IsLogEnabled);

        var embedded = BuiltInBridges.For(selectedMode).ToList();
        return Task.FromResult(new BridgeSet(WithChosenFront(embedded, selectedMode, meekFront), BridgeOrigin.Embedded, null, selectedMode));
    }

    /// <summary>
    /// Refreshes the cached bridge list over an existing Tor connection.
    ///
    /// Called after the tunnel is up and routed through Tor's SOCKS port, so the request to the Tor
    /// Project is inside Tor: the network sees a connection to whatever the bridge is disguised as,
    /// and nothing more. The result is only used by the next run, which is the trade for never
    /// naming the Tor Project on an unprotected connection.
    /// </summary>
    public static async Task RefreshThroughTorAsync(
        SettingsValues settings,
        int socksPort,
        CancellationToken cancellationToken)
    {
        if (settings.BridgeMode == BridgeMode.None)
        {
            return;
        }

        var cache = ReadCache();
        if (cache is not null && cache.Transports.Count > 0)
        {
            var age = DateTimeOffset.UtcNow - cache.FetchedAt;
            if (age >= TimeSpan.Zero && age < CacheLifetime)
            {
                return;
            }
        }

        var fetched = await FetchThroughTorAsync(socksPort, cancellationToken).ConfigureAwait(false);
        if (fetched is null)
        {
            return;
        }

        WriteCache(fetched);

        var total = fetched.Transports.Sum(t => t.Value.Count);
        Log($"Refreshed the bridge list through Tor: {total} line(s) across {fetched.Transports.Count} transport(s)", isRun: IsLogEnabled);
    }

    private static async Task<BridgeCache?> FetchThroughTorAsync(int socksPort, CancellationToken cancellationToken)
    {
        try
        {
            using var http = CreateTorSocksHttpClient(socksPort, RefreshConnectTimeout, RefreshRequestTimeout);

            var json = await http.GetStringAsync(BuiltinUrl, cancellationToken).ConfigureAwait(false);

            using var document = JsonDocument.Parse(json);
            var cache = new BridgeCache { FetchedAt = DateTimeOffset.UtcNow };

            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (property.Value.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                var lines = CleanBridgeLines(
                    property.Value.EnumerateArray()
                        .Where(static item => item.ValueKind == JsonValueKind.String)
                        .Select(static item => item.GetString()));

                if (lines.Count > 0)
                {
                    cache.Transports[property.Name] = lines;
                }
            }

            return cache.Transports.Count > 0 ? cache : null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Log($"Refreshing the bridge list through Tor failed: {ex.GetType().Name}: {ex.Message}", isRun: IsLogEnabled);
            return null;
        }
    }

    /// <summary>
    /// Puts the user's chosen front into the meek lines. Only meek has a front, so every other mode
    /// passes through and the call costs nothing.
    /// </summary>
    private static List<string> WithChosenFront(IReadOnlyList<string> lines, BridgeMode mode, string? meekFront) =>
        mode == BridgeMode.Meek
            ? MeekFronts.ApplyTo(lines, meekFront)
            : [.. lines];

    private static List<string> Select(BridgeCache cache, BridgeMode mode)
    {
        // The endpoint keys its lists by transport name; meek is published under "meek-azure" as
        // well as "meek", so more than one key is accepted per mode.
        string[] keys = mode switch
        {
            BridgeMode.Obfs4 => ["obfs4"],
            BridgeMode.Snowflake => ["snowflake"],
            BridgeMode.Meek => ["meek-azure", "meek"],
            _ => []
        };

        foreach (var key in keys)
        {
            if (cache.Transports.TryGetValue(key, out var lines) && lines.Count > 0)
            {
                return lines;
            }
        }

        return [];
    }

    private static BridgeCache? ReadCache()
    {
        try
        {
            if (!File.Exists(CacheFile))
            {
                return null;
            }

            var json = ExecuteResiliently(
                () => File.ReadAllText(CacheFile),
                static error => error is IOException && (error.HResult & 0xFFFF) is 32 or 33);
            var raw = JsonSerializer.Deserialize<BridgeCache>(json, SerializerOptions);
            if (raw?.Transports is not { Count: > 0 })
            {
                return null;
            }

            var cleanTransports = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var (key, value) in raw.Transports)
            {
                if (string.IsNullOrWhiteSpace(key) || value is null)
                {
                    continue;
                }

                var cleanLines = CleanBridgeLines(value);
                if (cleanLines.Count > 0)
                {
                    cleanTransports[key.Trim()] = cleanLines;
                }
            }

            return cleanTransports.Count == 0
                ? null
                : new BridgeCache { FetchedAt = raw.FetchedAt, Transports = cleanTransports };
        }
        catch (Exception ex)
        {
            Log("Could not read the bridge cache", ex, isRun: IsLogEnabled);
            return null;
        }
    }

    private static void WriteCache(BridgeCache cache)
    {
        try
        {
            AtomicFile.WriteAllText(CacheFile, JsonSerializer.Serialize(cache, SerializerOptions));
        }
        catch (Exception ex)
        {
            Log("Could not write the bridge cache", ex, isRun: IsLogEnabled);
        }
    }

    private sealed class BridgeCache
    {
        public DateTimeOffset FetchedAt { get; set; }

        public Dictionary<string, List<string>> Transports { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
