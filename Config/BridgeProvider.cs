using Polly.Timeout;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Config;

/// <summary>Identifies where a resolved set of Tor bridge lines originated.</summary>
public enum BridgeOrigin
{
    /// <summary>Fetched from the Tor Project Moat endpoint during this session.</summary>
    Live,

    /// <summary>Loaded from the portable Moat bridge cache on disk.</summary>
    Cached,

    /// <summary>Loaded from the compiled-in <see cref="BuiltInBridges"/> snapshot.</summary>
    Embedded,

    /// <summary>Supplied explicitly by the user in custom bridge lines.</summary>
    User
}

/// <summary>Describes one timed stage inside a profile's bridge execution plan.</summary>
/// <param name="Mode">Bridge transport mode attempted in this stage.</param>
/// <param name="Timeout">Active connection time budget before advancing.</param>
/// <param name="IsPrimary">Whether this stage represents the user's primary selection.</param>
/// <param name="StepNumber">One-based index of this stage in the plan.</param>
/// <param name="TotalSteps">Total number of stages in the plan.</param>
public sealed record BridgeStage(BridgeMode Mode, TimeSpan Timeout, bool IsPrimary, int StepNumber, int TotalSteps);

/// <summary>Ordered execution plan and terminal action computed for a profile's bridge configuration.</summary>
/// <param name="Stages">Ordered stages attempted sequentially.</param>
/// <param name="EndAction">Action taken once every stage expires.</param>
/// <param name="TerminalStayMode">Bridge mode held indefinitely for stay end-actions, or <c>null</c> for restarts.</param>
public sealed record BridgePlan(
    IReadOnlyList<BridgeStage> Stages,
    BridgeFallbackEndAction EndAction,
    BridgeMode? TerminalStayMode);

/// <summary>Resolved bridge lines together with their provenance and effective transport mode.</summary>
/// <param name="Lines">Normalized bridge lines ready for DNS preparation and <c>torrc</c> output.</param>
/// <param name="Origin">Provenance of <paramref name="Lines"/>.</param>
/// <param name="FetchedAt">UTC timestamp of cached/live Moat data, or <c>null</c> for embedded/user lists.</param>
/// <param name="EffectiveMode">Effective transport mode represented by <paramref name="Lines"/>.</param>
public sealed record BridgeSet(
    IReadOnlyList<string> Lines,
    BridgeOrigin Origin,
    DateTimeOffset? FetchedAt,
    BridgeMode EffectiveMode = BridgeMode.None);

/// <summary>
/// Thrown when <see cref="BridgeMode.Custom"/> is requested while the custom bridge list contains
/// no usable bridge lines, allowing the supervisor to advance immediately to configured fallback stages.
/// </summary>
/// <param name="message">Diagnostic description of the missing custom bridge configuration.</param>
public sealed class EmptyCustomBridgesException(string message) : InvalidOperationException(message);

/// <summary>
/// Builds conditional bridge fallback plans, resolves offline/cached/embedded bridge lines without
/// touching the clearnet before Tor connects, and refreshes the Moat bridge cache exclusively over Tor SOCKS5.
/// </summary>
[ShowInUISection(AdvancedSection.TorAndBridges, Order = 12)]
public static class BridgeProvider
{
    const bool IsLogEnabled = true;
    const string BuiltinUrl = "https://bridges.torproject.org/moat/circumvention/builtin";
    const int CacheStaleMergeMultiplier = 3;
    const int RefreshRetryCount = 1;
    const int RefreshTotalTimeoutPaddingSeconds = 5;

    /// <summary>How long a cached Moat bridge list remains fresh before refreshing through Tor.</summary>
    [ShowInUI(nameof(TimeSpan.FromDays), Min = 0.1, Max = 90, Order = 1)]
    public static TimeSpan CacheLifetime = TimeSpan.FromDays(3);

    /// <summary>Stage timeout applied when connecting directly without bridges.</summary>
    [ShowInUI(Min = 10, Max = 600, Order = 2)]
    public static TimeSpan DirectPlanTimeout = TimeSpan.FromSeconds(45);

    /// <summary>SOCKS5 connect timeout when fetching built-in bridges through Tor.</summary>
    [ShowInUI(Min = 3, Max = 120, Order = 3)]
    public static TimeSpan RefreshConnectTimeout = TimeSpan.FromSeconds(15);

    /// <summary>Per-attempt HTTP request timeout when fetching built-in bridges through Tor.</summary>
    [ShowInUI(Min = 5, Max = 300, Order = 4)]
    public static TimeSpan RefreshRequestTimeout = TimeSpan.FromSeconds(60);

    static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    /// <summary>
    /// Builds the selection-specific timed execution plan (primary stage, ordered enabled fallback
    /// stages, and terminal action). When bridges are enabled, <see cref="BridgeMode.None"/> is never emitted.
    /// </summary>
    /// <param name="settings">Effective profile preferences.</param>
    /// <returns>Complete <see cref="BridgePlan"/>.</returns>
    public static BridgePlan BuildPlan(SettingsValues settings)
    {
        if (settings.BridgeMode == BridgeMode.None)
        {
            return new BridgePlan(
                [new BridgeStage(BridgeMode.None, DirectPlanTimeout, IsPrimary: true, StepNumber: 1, TotalSteps: 1)],
                BridgeFallbackEndAction.RestartChain,
                TerminalStayMode: null);
        }

        bool hasCustomLines = HasCustomLines(settings);
        BridgeFallbackRule rule = (settings.BridgeFallbacks ?? BridgeFallbacks.Default).RuleFor(settings.BridgeMode);
        List<(BridgeMode Mode, TimeSpan Timeout, bool IsPrimary)> rawStages =
        [
            (settings.BridgeMode, TimeSpan.FromSeconds(rule.PrimaryTimeoutSeconds), true)
        ];

        foreach (BridgeFallbackStep step in rule.Steps)
        {
            if (!step.Enabled || step.Mode == BridgeMode.None)
            {
                continue;
            }

            if (step.Mode == BridgeMode.Custom && !hasCustomLines)
            {
                continue;
            }

            rawStages.Add((step.Mode, TimeSpan.FromSeconds(step.TimeoutSeconds), false));
        }

        List<BridgeStage> stages = new(rawStages.Count);
        for (int index = 0; index < rawStages.Count; index++)
        {
            stages.Add(new BridgeStage(
                rawStages[index].Mode,
                rawStages[index].Timeout,
                rawStages[index].IsPrimary,
                index + 1,
                rawStages.Count));
        }

        BridgeMode? terminalStayMode = rule.EndAction switch
        {
            BridgeFallbackEndAction.StayObfs4 => BridgeMode.Obfs4,
            BridgeFallbackEndAction.StayMeek => BridgeMode.Meek,
            BridgeFallbackEndAction.StaySnowflake => BridgeMode.Snowflake,
            BridgeFallbackEndAction.StayCustom => hasCustomLines
                ? BridgeMode.Custom
                : stages.FirstOrDefault(static stage => stage.Mode != BridgeMode.Custom)?.Mode ?? BridgeMode.Obfs4,
            _ => null
        };

        return new BridgePlan(stages, rule.EndAction, terminalStayMode);
    }

    /// <summary>Normalizes raw bridge lines by stripping directives, empty lines, and <c>#</c> comments.</summary>
    /// <param name="lines">Raw candidate lines.</param>
    /// <returns>Cleaned non-comment bridge lines.</returns>
    public static List<string> CleanBridgeLines(IEnumerable<string?>? lines)
    {
        if (lines is null)
        {
            return [];
        }

        List<string> cleaned = [];
        foreach (string? rawLine in lines)
        {
            string stripped = TorBridgeLine.StripDirective(rawLine);
            if (stripped.Length > 0 && !stripped.StartsWith('#'))
            {
                cleaned.Add(stripped);
            }
        }

        return cleaned;
    }

    /// <summary>Splits multiline custom bridge editor text into cleaned bridge lines.</summary>
    /// <param name="rawText">Multiline text entered or pasted by the user.</param>
    /// <returns>Cleaned custom bridge lines.</returns>
    public static List<string> ParseCustomBridgeLines(string? rawText) =>
        string.IsNullOrWhiteSpace(rawText)
            ? []
            : CleanBridgeLines(rawText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));

    /// <summary>Creates an <see cref="HttpClient"/> routed strictly through Tor's local SOCKS5 listener.</summary>
    /// <param name="socksPort">Local Tor SOCKS5 port on <see cref="AppConstants.LoopbackIpv4"/>.</param>
    /// <param name="connectTimeout">TCP/SOCKS connection timeout.</param>
    /// <param name="requestTimeout">HTTP request timeout (use <see cref="Timeout.InfiniteTimeSpan"/> when managed by Polly).</param>
    /// <returns>Configured <see cref="HttpClient"/> using <see cref="AppConstants.NeutralHttpUserAgent"/>.</returns>
    public static HttpClient CreateTorSocksHttpClient(int socksPort, TimeSpan connectTimeout, TimeSpan requestTimeout)
    {
        var handler = new SocketsHttpHandler
        {
            Proxy = new WebProxy($"socks5://{AppConstants.LoopbackIpv4}:{socksPort}"),
            UseProxy = true,
            UseCookies = false,
            ConnectTimeout = connectTimeout
        };

        var client = new HttpClient(handler, disposeHandler: true) { Timeout = requestTimeout };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(AppConstants.NeutralHttpUserAgent);
        return client;
    }

    /// <summary>Checks whether <paramref name="settings"/> contains at least one usable custom bridge line.</summary>
    /// <param name="settings">Profile preferences to inspect.</param>
    /// <returns><c>true</c> when at least one non-comment custom bridge line is present.</returns>
    public static bool HasCustomLines(SettingsValues settings) =>
        !settings.CustomBridges.IsDefault &&
        CleanBridgeLines(settings.CustomBridges).Count > 0;

    /// <summary>Returns the ordered sequence of bridge modes in the execution plan for <paramref name="settings"/>.</summary>
    /// <param name="settings">Profile preferences to evaluate.</param>
    /// <returns>Ordered bridge modes.</returns>
    public static IReadOnlyList<BridgeMode> CandidateModes(SettingsValues settings) =>
        BuildPlan(settings).Stages.Select(static stage => stage.Mode).ToArray();

    /// <summary>
    /// Resolves bridge lines offline from custom lines, the portable Moat cache, or embedded defaults
    /// without making any clearnet connection before Tor is running.
    /// </summary>
    /// <param name="settings">Effective profile preferences.</param>
    /// <param name="cancellationToken">Cancellation token for caller compatibility.</param>
    /// <param name="fallbackAttempt">Zero-based retry index within the current stage.</param>
    /// <param name="explicitMode">Optional explicit stage mode overriding candidate indexing.</param>
    /// <returns>Resolved <see cref="BridgeSet"/>.</returns>
    public static Task<BridgeSet> ResolveAsync(
        SettingsValues settings,
        CancellationToken cancellationToken,
        int fallbackAttempt = 0,
        BridgeMode? explicitMode = null)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<BridgeSet>(cancellationToken);
        }

        try
        {
            return Task.FromResult(ResolveCore(settings, fallbackAttempt, explicitMode));
        }
        catch (Exception exception)
        {
            return Task.FromException<BridgeSet>(exception);
        }
    }

    /// <summary>Synchronously resolves bridge lines for <paramref name="settings"/> from user input, cache, or compiled defaults.</summary>
    /// <param name="settings">Effective profile preferences.</param>
    /// <param name="fallbackAttempt">Zero-based retry index within the current stage.</param>
    /// <param name="explicitMode">Optional explicit stage mode overriding candidate indexing.</param>
    /// <returns>Resolved <see cref="BridgeSet"/>.</returns>
    static BridgeSet ResolveCore(
        SettingsValues settings,
        int fallbackAttempt,
        BridgeMode? explicitMode)
    {
        if (settings.BridgeMode == BridgeMode.None)
        {
            return new BridgeSet([], BridgeOrigin.User, null, BridgeMode.None);
        }

        BridgeMode selectedMode;
        if (explicitMode is { } forcedMode && forcedMode != BridgeMode.None)
        {
            selectedMode = forcedMode;
        }
        else
        {
            IReadOnlyList<BridgeMode> candidates = CandidateModes(settings);
            int index = fallbackAttempt <= 0 ? 0 : fallbackAttempt % candidates.Count;
            selectedMode = candidates[index];
        }

        bool isFallback = selectedMode != settings.BridgeMode;

        if (selectedMode == BridgeMode.Custom)
        {
            ImmutableArray<string> customSource = settings.CustomBridges.IsDefault ? [] : settings.CustomBridges;
            List<string> lines = CleanBridgeLines(customSource);
            if (lines.Count == 0)
            {
                throw new EmptyCustomBridgesException(
                    "Custom bridge mode requires at least one bridge; no direct Tor connection will be started.");
            }

            return new BridgeSet(lines, BridgeOrigin.User, null, BridgeMode.Custom);
        }

        if (isFallback)
        {
            Log(
                $"Primary {settings.BridgeMode} bridge(s) did not connect; falling back to {selectedMode} bridges",
                isRun: IsLogEnabled);
        }

        // On fallback or retry, hand lyrebird all verified fronts so one blocked front cannot stall meek.
        string? meekFront = isFallback || fallbackAttempt > 0 ? MeekFronts.Mixed : settings.MeekFront;
        BridgeCache? cache = ReadCache();

        if (cache is not null)
        {
            List<string> cachedLines = Select(cache, selectedMode);
            if (cachedLines.Count > 0)
            {
                TimeSpan age = DateTimeOffset.UtcNow - cache.FetchedAt;
                List<string> effectiveLines = cachedLines;
                if (fallbackAttempt > 0 || age < TimeSpan.Zero || age > CacheLifetime * CacheStaleMergeMultiplier)
                {
                    List<string> combined = [.. cachedLines];
                    foreach (string builtInLine in BuiltInBridges.For(selectedMode))
                    {
                        if (!combined.Contains(builtInLine, StringComparer.Ordinal))
                        {
                            combined.Add(builtInLine);
                        }
                    }

                    effectiveLines = combined;
                }

                Log(
                    $"Using cached {selectedMode} bridges from {cache.FetchedAt:yyyy-MM-dd HH:mm} UTC " +
                    $"({age.TotalDays:0.#} day(s) old, {effectiveLines.Count} line(s))",
                    isRun: IsLogEnabled);

                return new BridgeSet(
                    WithChosenFront(effectiveLines, selectedMode, meekFront),
                    BridgeOrigin.Cached,
                    cache.FetchedAt,
                    selectedMode);
            }
        }

        Log($"No cached {selectedMode} bridge list yet; using the built-in one until a connection can refresh it", isRun: IsLogEnabled);

        List<string> embeddedLines = [.. BuiltInBridges.For(selectedMode)];
        return new BridgeSet(
            WithChosenFront(embeddedLines, selectedMode, meekFront),
            BridgeOrigin.Embedded,
            null,
            selectedMode);
    }

    /// <summary>
    /// Refreshes the cached built-in bridge list exclusively through Tor's active SOCKS5 port whenever
    /// bridges are enabled and the existing cache is missing or older than <see cref="CacheLifetime"/>.
    /// </summary>
    /// <param name="settings">Active profile preferences.</param>
    /// <param name="socksPort">Local Tor SOCKS5 port.</param>
    /// <param name="cancellationToken">Cancellation token tied to the active VPN session.</param>
    public static async Task RefreshThroughTorAsync(
        SettingsValues settings,
        int socksPort,
        CancellationToken cancellationToken)
    {
        if (settings.BridgeMode == BridgeMode.None)
        {
            return;
        }

        BridgeCache? existingCache = ReadCache();
        if (existingCache is not null && existingCache.Transports.Count > 0)
        {
            TimeSpan age = DateTimeOffset.UtcNow - existingCache.FetchedAt;
            if (age >= TimeSpan.Zero && age < CacheLifetime)
            {
                return;
            }
        }

        Stopwatch stopwatch = Stopwatch.StartNew();
        try
        {
            BridgeCache? fetched = await FetchThroughTorAsync(socksPort, cancellationToken).ConfigureAwait(false);
            if (fetched is null)
            {
                return;
            }

            WriteCache(fetched);
            int totalLines = fetched.Transports.Sum(static entry => entry.Value.Count);
            Log(
                $"Refreshed the bridge list through Tor: {totalLines} line(s) across {fetched.Transports.Count} transport(s)",
                isRun: IsLogEnabled);
        }
        finally
        {
            stopwatch.Stop();
            Log(
                $"BridgeProvider.RefreshThroughTorAsync finished; elapsedMs={stopwatch.Elapsed.TotalMilliseconds:F1}",
                isRun: IsLogEnabled);
        }
    }

    /// <summary>Downloads and parses the Tor Project Moat built-in bridge JSON document over Tor SOCKS5.</summary>
    /// <param name="socksPort">Local Tor SOCKS5 port.</param>
    /// <param name="cancellationToken">Cancellation token aborting the fetch.</param>
    /// <returns>Parsed <see cref="BridgeCache"/> when non-empty; otherwise <c>null</c>.</returns>
    static async Task<BridgeCache?> FetchThroughTorAsync(int socksPort, CancellationToken cancellationToken)
    {
        try
        {
            TimeSpan totalTimeout =
                (RefreshRequestTimeout * (RefreshRetryCount + 1)) +
                Resilience.AsyncRetryDelay +
                TimeSpan.FromSeconds(RefreshTotalTimeoutPaddingSeconds);
            string json = await ExecuteResilientlyAsync(
                async token =>
                {
                    using HttpClient client = CreateTorSocksHttpClient(
                        socksPort,
                        RefreshConnectTimeout,
                        Timeout.InfiniteTimeSpan);
                    return await client.GetStringAsync(BuiltinUrl, token).WaitAsync(token).ConfigureAwait(false);
                },
                exception => exception is HttpRequestException or IOException or TimeoutRejectedException ||
                             (exception is TaskCanceledException && !cancellationToken.IsCancellationRequested),
                cancellationToken,
                retryCount: RefreshRetryCount,
                attemptTimeout: RefreshRequestTimeout,
                totalTimeout: totalTimeout,
                operationName: nameof(FetchThroughTorAsync)).ConfigureAwait(false);

            using JsonDocument document = JsonDocument.Parse(json);
            var cache = new BridgeCache { FetchedAt = DateTimeOffset.UtcNow };

            foreach (JsonProperty property in document.RootElement.EnumerateObject())
            {
                if (property.Value.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                List<string> lines = CleanBridgeLines(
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
        catch (Exception exception)
        {
            Log($"Refreshing the bridge list through Tor failed: {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
            return null;
        }
    }

    /// <summary>Applies <paramref name="meekFront"/> when <paramref name="mode"/> is <see cref="BridgeMode.Meek"/>; otherwise copies <paramref name="lines"/>.</summary>
    /// <param name="lines">Candidate bridge lines.</param>
    /// <param name="mode">Selected bridge transport mode.</param>
    /// <param name="meekFront">Chosen Meek front domain or <see cref="MeekFronts.Mixed"/>.</param>
    /// <returns>Bridge lines ready for <c>torrc</c> emission.</returns>
    static List<string> WithChosenFront(IReadOnlyList<string> lines, BridgeMode mode, string? meekFront) =>
        mode == BridgeMode.Meek ? MeekFronts.ApplyTo(lines, meekFront) : [.. lines];

    /// <summary>Extracts cached bridge lines matching <paramref name="mode"/> from <paramref name="cache"/>.</summary>
    /// <param name="cache">Deserialized Moat bridge cache.</param>
    /// <param name="mode">Target bridge transport mode.</param>
    /// <returns>Matching bridge lines, or an empty list when absent.</returns>
    static List<string> Select(BridgeCache cache, BridgeMode mode)
    {
        string[] transportKeys = mode switch
        {
            BridgeMode.Obfs4 => [TorBridgeLine.TransportObfs4],
            BridgeMode.Snowflake => [TorBridgeLine.TransportSnowflake],
            BridgeMode.Meek => [TorBridgeLine.TransportMeekAzure, TorBridgeLine.TransportMeek],
            _ => []
        };

        foreach (string key in transportKeys)
        {
            if (cache.Transports.TryGetValue(key, out List<string>? lines) && lines.Count > 0)
            {
                return lines;
            }
        }

        return [];
    }

    /// <summary>Loads and sanitizes <see cref="AppPaths.BridgesCacheFile"/> from disk, returning <c>null</c> if missing or invalid.</summary>
    /// <returns>Validated <see cref="BridgeCache"/> or <c>null</c>.</returns>
    static BridgeCache? ReadCache()
    {
        try
        {
            if (!File.Exists(AppPaths.BridgesCacheFile))
            {
                return null;
            }

            string json = ExecuteResiliently(
                static () => File.ReadAllText(AppPaths.BridgesCacheFile),
                AtomicFile.IsSharingViolation);
            BridgeCache? rawCache = JsonSerializer.Deserialize<BridgeCache>(json, SerializerOptions);
            if (rawCache?.Transports is not { Count: > 0 })
            {
                return null;
            }

            var cleanTransports = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach ((string key, List<string> value) in rawCache.Transports)
            {
                if (string.IsNullOrWhiteSpace(key) || value is null)
                {
                    continue;
                }

                List<string> cleanLines = CleanBridgeLines(value);
                if (cleanLines.Count > 0)
                {
                    cleanTransports[key.Trim()] = cleanLines;
                }
            }

            return cleanTransports.Count == 0
                ? null
                : new BridgeCache { FetchedAt = rawCache.FetchedAt, Transports = cleanTransports };
        }
        catch (Exception exception)
        {
            Log("Could not read the bridge cache", exception, isRun: IsLogEnabled);
            return null;
        }
    }

    /// <summary>Atomically writes <paramref name="cache"/> to <see cref="AppPaths.BridgesCacheFile"/>.</summary>
    /// <param name="cache">Populated bridge cache snapshot to persist.</param>
    static void WriteCache(BridgeCache cache)
    {
        try
        {
            AtomicFile.WriteAllText(AppPaths.BridgesCacheFile, JsonSerializer.Serialize(cache, SerializerOptions));
        }
        catch (Exception exception)
        {
            Log("Could not write the bridge cache", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>JSON serialization model for <c>UserCache\tor\bridges.json</c>.</summary>
    sealed class BridgeCache
    {
        /// <summary>UTC timestamp when the Moat bridge payload was fetched.</summary>
        public DateTimeOffset FetchedAt { get; set; }

        /// <summary>Case-insensitive map from Moat transport key to cleaned bridge lines.</summary>
        public Dictionary<string, List<string>> Transports { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
