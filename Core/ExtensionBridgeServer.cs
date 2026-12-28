using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Core;

/// <summary>
/// Loopback-only authenticated HTTP/JSON server pairing the companion Chrome MV3 extension with
/// <see cref="SettingsValues.TunnelLists"/> (left-click VPN exception toggle), master website-rule
/// active/passive toggling, and opening any of the four desktop filter windows on right-click.
/// Uses a per-installation random loopback port by default so local web pages cannot fingerprint a fixed port.
/// </summary>
[ShowInUISection(AdvancedSection.ProcessesAndLogging, Order = 35)]
public sealed class ExtensionBridgeServer : IAsyncDisposable
{
    const bool IsLogEnabled = true;
    const int PortProbeCount = 10;
    const int RandomPortMin = 20000;
    const int RandomPortMaxExclusive = 60000;
    const int MaxRequestHeaderBytes = 16384;
    const int MaxRequestBodyBytes = 8192;
    const string TokenHeaderName = "x-torvpn-token";
    const string AllowedOriginPrefix = "chrome-extension://";

    /// <summary>Explicit loopback port override (<c>0</c> = per-installation random port stored alongside the token).</summary>
    [ShowInUI(Min = 0, Max = 65535, Order = 1)]
    public static int PreferredPort = 0;

    static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    /// <summary>Persistent 256-bit API token required in <c>X-TorVpn-Token</c>.</summary>
    public readonly string Token;

    readonly AppSettings Settings;
    readonly Func<VpnState> VpnStateProvider;
    readonly CancellationTokenSource ShutdownCancellation = new();
    readonly byte[] ExpectedTokenBytes;
    readonly string AllowedOrigin;
    readonly int SavedRandomPort;

    TcpListener? Listener;
    Task? AcceptLoopTask;
    int Disposed;

    /// <summary>Creates a loopback extension bridge backed by <paramref name="settings"/>.</summary>
    /// <param name="settings">Shared profile settings store mutated by extension commands.</param>
    /// <param name="vpnStateProvider">Callback returning the live <see cref="VpnState"/>.</param>
    /// <param name="tokenOverride">Optional fixed token used by automated tests.</param>
    /// <param name="expectedExtensionId">Optional extension ID override for <c>Origin</c> validation.</param>
    public ExtensionBridgeServer(
        AppSettings settings,
        Func<VpnState> vpnStateProvider,
        string? tokenOverride = null,
        string? expectedExtensionId = null)
    {
        Settings = settings;
        VpnStateProvider = vpnStateProvider;
        if (!string.IsNullOrWhiteSpace(tokenOverride))
        {
            Token = tokenOverride.Trim();
            SavedRandomPort = 0;
        }
        else
        {
            (SavedRandomPort, Token) = LoadOrCreateEndpointCredentials();
        }

        ExpectedTokenBytes = Encoding.UTF8.GetBytes(Token);
        AllowedOrigin = AllowedOriginPrefix + (string.IsNullOrWhiteSpace(expectedExtensionId)
            ? AppConstants.ChromeExtensionId
            : expectedExtensionId.Trim());
    }

    /// <summary>Raised when the Chrome extension requests opening one of the four desktop filter windows for an active tab domain.</summary>
    public event Action<FilterListKind, string?>? OpenFilterSelectorRequested;

    /// <summary>Actual loopback TCP port bound by this server instance.</summary>
    public int ActivePort { get; private set; }

    /// <summary>Starts the loopback HTTP listener and optionally unpacks/pairs <c>AppData\ChromeExtension</c>.</summary>
    /// <param name="portOverride">Optional explicit port (<c>0</c> = ephemeral; <c>null</c> = configured or per-install random port).</param>
    /// <param name="syncExtensionFiles">Whether to extract and write <c>config.js</c>.</param>
    public void Start(int? portOverride = null, bool syncExtensionFiles = true)
    {
        if (Listener is not null)
        {
            return;
        }

        TcpListener bound = BindListener(portOverride, SavedRandomPort);
        ActivePort = ((IPEndPoint)bound.LocalEndpoint).Port;
        Listener = bound;
        if (syncExtensionFiles)
        {
            EnsureExtensionFilesExtracted(ActivePort, Token);
        }

        AcceptLoopTask = Task.Run(() => AcceptLoopAsync(bound, ShutdownCancellation.Token));
        Log($"ExtensionBridgeServer listening on 127.0.0.1:{ActivePort}", isRun: IsLogEnabled);
    }

    /// <summary>Extracts the embedded Chrome extension archive using <see cref="Binaries.ExtractEmbeddedArchive"/> and writes <c>config.js</c>.</summary>
    /// <param name="port">Live loopback API port written into <c>config.js</c>.</param>
    /// <param name="token">256-bit API token written into <c>config.js</c>.</param>
    public static void EnsureExtensionFilesExtracted(int port, string token)
    {
        try
        {
            using Stream? archiveStream = typeof(ExtensionBridgeServer).Assembly
                .GetManifestResourceStream(AppConstants.ChromeExtensionResourceName);
            if (archiveStream is not null)
            {
                Binaries.ExtractEmbeddedArchive(
                    archiveStream,
                    AppPaths.ChromeExtensionDir,
                    static name => name.Equals("config.js", StringComparison.OrdinalIgnoreCase));
            }

            string configPath = Path.Combine(AppPaths.ChromeExtensionDir, "config.js");
            string configContent = $"export const API_PORT = {port};{Environment.NewLine}export const API_TOKEN = {JsonSerializer.Serialize(token)};{Environment.NewLine}";
            if (!File.Exists(configPath) || !string.Equals(File.ReadAllText(configPath), configContent, StringComparison.Ordinal))
            {
                AtomicFile.WriteAllText(configPath, configContent);
            }
        }
        catch (Exception exception)
        {
            Log("Extracting or pairing Chrome extension files failed", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Stops the loopback listener and releases managed resources.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref Disposed, 1) == 1)
        {
            return;
        }

        try { await ShutdownCancellation.CancelAsync().ConfigureAwait(false); } catch { }
        try { Listener?.Stop(); } catch { }
        if (AcceptLoopTask is not null)
        {
            try { await AcceptLoopTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }

        ShutdownCancellation.Dispose();
        Log("ExtensionBridgeServer stopped", isRun: IsLogEnabled);
    }

    static TcpListener BindListener(int? portOverride, int savedRandomPort)
    {
        if (portOverride is int explicitPort)
        {
            var listener = new TcpListener(IPAddress.Loopback, explicitPort);
            listener.Start();
            return listener;
        }

        int preferred = PreferredPort >= 1024 ? PreferredPort : savedRandomPort;
        if (preferred >= 1024)
        {
            int startPort = Math.Clamp(preferred, 1024, 65535 - PortProbeCount);
            for (int offset = 0; offset < PortProbeCount; offset++)
            {
                try
                {
                    var attempt = new TcpListener(IPAddress.Loopback, startPort + offset);
                    attempt.Start();
                    return attempt;
                }
                catch (SocketException) { }
            }
        }

        var fallback = new TcpListener(IPAddress.Loopback, 0);
        fallback.Start();
        return fallback;
    }

    static (int Port, string Token) LoadOrCreateEndpointCredentials()
    {
        string? existingToken = null;
        int existingPort = 0;
        try
        {
            if (File.Exists(AppPaths.ExtensionTokenFile))
            {
                string raw = File.ReadAllText(AppPaths.ExtensionTokenFile).Trim();
                int separator = raw.IndexOf(':');
                if (separator > 0 &&
                    int.TryParse(raw[..separator], NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPort) &&
                    parsedPort is >= 1024 and <= 65535 &&
                    raw[(separator + 1)..].Trim() is { Length: >= 32 } parsedToken)
                {
                    return (parsedPort, parsedToken);
                }

                if (separator < 0 && raw.Length >= 32)
                {
                    existingToken = raw;
                }
            }
        }
        catch { }

        int port = existingPort >= 1024 ? existingPort : RandomNumberGenerator.GetInt32(RandomPortMin, RandomPortMaxExclusive);
        string token = existingToken ?? Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        AtomicFile.WriteAllText(AppPaths.ExtensionTokenFile, $"{port}:{token}", writeThrough: true);
        return (port, token);
    }

    async Task AcceptLoopAsync(TcpListener listener, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(token).ConfigureAwait(false); }
            catch (Exception exception) when (token.IsCancellationRequested || exception is ObjectDisposedException or SocketException) { break; }
            catch (Exception exception) { Log("ExtensionBridgeServer accept error", exception, isRun: IsLogEnabled); continue; }
            _ = Task.Run(() => HandleClientAsync(client, token), token);
        }
    }

    async Task HandleClientAsync(TcpClient client, CancellationToken shutdownToken)
    {
        try
        {
            using (client)
            using (NetworkStream stream = client.GetStream())
            using (var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken))
            {
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
                HttpRequestData? request = await ReadHttpRequestAsync(stream, timeoutCts.Token).ConfigureAwait(false);
                if (request is null) return;

                string expectedHost = $"{AppConstants.LoopbackIpv4}:{ActivePort}";
                if (!request.Headers.TryGetValue("host", out string? host) || !host.Equals(expectedHost, StringComparison.OrdinalIgnoreCase))
                {
                    await WriteResponseAsync(stream, 403, "Forbidden", null, null, timeoutCts.Token).ConfigureAwait(false);
                    return;
                }

                string? origin = request.Headers.GetValueOrDefault("origin");
                if (!string.IsNullOrWhiteSpace(origin) && !origin.Equals(AllowedOrigin, StringComparison.OrdinalIgnoreCase))
                {
                    await WriteResponseAsync(stream, 403, "Forbidden", null, null, timeoutCts.Token).ConfigureAwait(false);
                    return;
                }

                string? corsOrigin = string.IsNullOrWhiteSpace(origin) ? null : origin;
                if (request.Method.Equals("OPTIONS", StringComparison.OrdinalIgnoreCase))
                {
                    await WriteResponseAsync(stream, corsOrigin is null ? 403 : 204, corsOrigin is null ? "Forbidden" : "No Content", null, corsOrigin, timeoutCts.Token).ConfigureAwait(false);
                    return;
                }

                if (!request.Headers.TryGetValue(TokenHeaderName, out string? tokenHeader) ||
                    !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(tokenHeader), ExpectedTokenBytes))
                {
                    await WriteResponseAsync(stream, 403, "Forbidden", null, corsOrigin, timeoutCts.Token).ConfigureAwait(false);
                    return;
                }

                (int statusCode, string reason, string jsonBody) = DispatchRequest(request);
                await WriteResponseAsync(stream, statusCode, reason, jsonBody, corsOrigin, timeoutCts.Token).ConfigureAwait(false);
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or IOException) { }
        catch (Exception exception) { Log($"ExtensionBridgeServer request failed: {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled); }
    }

    (int StatusCode, string Reason, string JsonBody) DispatchRequest(HttpRequestData request)
    {
        if (request.Method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
            request.Path.Equals("/api/websites/status", StringComparison.OrdinalIgnoreCase))
        {
            return (200, "OK", BuildStatusJson(request.Query.GetValueOrDefault("url")));
        }

        if (request.Method.Equals("POST", StringComparison.OrdinalIgnoreCase) &&
            request.Path.Equals("/api/websites/toggle", StringComparison.OrdinalIgnoreCase))
        {
            if (Settings.IsDefaultProfile)
                return (409, "Conflict", JsonSerializer.Serialize(new { error = Strings.ExtensionReadOnlyProfile }, JsonOptions));

            string? targetUrl = TryDeserialize<UrlPayload>(request.Body)?.Url;
            (ProgramLists updatedTunnel, bool added, string? affectedDomain) = UnifiedWebsitePolicy.ToggleTunnelException(Settings.Values, targetUrl);
            if (affectedDomain is null)
                return (400, "Bad Request", JsonSerializer.Serialize(new { error = "Invalid or Tor-only hostname." }, JsonOptions));

            Settings.Set(SettingDefinitions.TunnelLists, updatedTunnel);
            Log($"Chrome extension {(added ? "added" : "removed")} tunnel blacklist exception", isRun: IsLogEnabled);
            return (200, "OK", BuildStatusJson(targetUrl, added, affectedDomain));
        }

        if (request.Method.Equals("POST", StringComparison.OrdinalIgnoreCase) &&
            request.Path.Equals("/api/websites/enabled", StringComparison.OrdinalIgnoreCase))
        {
            if (Settings.IsDefaultProfile)
                return (409, "Conflict", JsonSerializer.Serialize(new { error = Strings.ExtensionReadOnlyProfile }, JsonOptions));

            EnabledPayload? payload = TryDeserialize<EnabledPayload>(request.Body);
            if (payload is null)
                return (400, "Bad Request", JsonSerializer.Serialize(new { error = "Missing enabled flag." }, JsonOptions));

            Settings.Set(SettingDefinitions.WebsiteFilteringEnabled, payload.Enabled);
            Log($"Chrome extension set WebsiteFilteringEnabled={payload.Enabled}", isRun: IsLogEnabled);
            return (200, "OK", BuildStatusJson(null));
        }

        if (request.Method.Equals("POST", StringComparison.OrdinalIgnoreCase) &&
            request.Path.Equals("/api/websites/open-selector", StringComparison.OrdinalIgnoreCase))
        {
            SelectorPayload? payload = TryDeserialize<SelectorPayload>(request.Body);
            FilterListKind targetKind = Enum.TryParse(payload?.List, ignoreCase: true, out FilterListKind parsedKind) && Enum.IsDefined(parsedKind)
                ? parsedKind
                : FilterListKind.TunnelBlacklist;
            string? cleanDomain = DomainRules.ExtractQuickSiteRule(payload?.Url)?.Domain;
            OpenFilterSelectorRequested?.Invoke(targetKind, cleanDomain);
            Log($"Chrome extension requested filter editor ({targetKind})", isRun: IsLogEnabled);
            return (200, "OK", BuildStatusJson(payload?.Url));
        }

        return (404, "Not Found", JsonSerializer.Serialize(new { error = "Endpoint not found." }, JsonOptions));
    }

    string BuildStatusJson(string? url, bool? added = null, string? affectedDomain = null)
    {
        SettingsValues values = Settings.Values;
        var policy = new UnifiedWebsitePolicy(values);
        string? host = DomainRules.TryNormalizeDomain(url, out string parsedHost, out _, out _) ? parsedHost : null;

        WebsiteRule? internetBlackMatch = host is null ? null : policy.InternetBlacklist.FindMatch(host);
        WebsiteRule? internetWhiteMatch = host is null ? null : policy.InternetWhitelist.FindMatch(host);
        WebsiteRule? tunnelBlackMatch = host is null ? null : policy.TunnelBlacklist.FindMatch(host);
        WebsiteRule? tunnelWhiteMatch = host is null ? null : policy.TunnelWhitelist.FindMatch(host);

        bool blockedByInternet = values.WebsiteFilteringEnabled && host is not null &&
            (internetBlackMatch is not null || (policy.HasActiveInternetWebsiteWhitelist && internetWhiteMatch is null));
        bool inTunnelBlacklist = values.WebsiteFilteringEnabled && tunnelBlackMatch is not null;

        string? matchedDomain = internetBlackMatch?.Domain ?? tunnelBlackMatch?.Domain ?? tunnelWhiteMatch?.Domain ?? internetWhiteMatch?.Domain;
        string? matchedAction = !values.WebsiteFilteringEnabled || host is null
            ? null
            : blockedByInternet
                ? nameof(WebsiteAction.Block)
                : inTunnelBlacklist && !DomainRules.IsTorOnlyDomain(host)
                    ? nameof(WebsiteAction.Direct)
                    : tunnelWhiteMatch is not null
                        ? nameof(WebsiteAction.Tor)
                        : null;

        string effectiveAction = host is null
            ? (values.TunnelLists.WhitelistEnabled ? nameof(WebsiteAction.Direct) : nameof(WebsiteAction.Tor))
            : policy.Decide(host, programUsesTorByDefault: !values.TunnelLists.WhitelistEnabled).ToString();

        return JsonSerializer.Serialize(new StatusResponse(
            values.WebsiteFilteringEnabled,
            inTunnelBlacklist && !blockedByInternet,
            VpnStateProvider().ToString(),
            LocManager.Current,
            matchedDomain,
            matchedAction,
            effectiveAction,
            added,
            affectedDomain,
            new StatusLabels(
                Strings.ExtensionMenuEnabled,
                Strings.ExtensionMenuOpenSelector,
                Strings.ListWindowTunnelBlack,
                Strings.ListWindowTunnelWhite,
                Strings.ListWindowInternetBlack,
                Strings.ListWindowInternetWhite,
                Strings.ExtensionTooltipDefault,
                Strings.ExtensionTooltipDisabled,
                Strings.ExtensionTooltipDirect,
                Strings.ExtensionTooltipTorRule,
                Strings.ExtensionTooltipBlock)), JsonOptions);
    }

    static async Task<HttpRequestData?> ReadHttpRequestAsync(NetworkStream stream, CancellationToken token)
    {
        using var buffer = new MemoryStream(1024);
        byte[] chunk = new byte[1024];
        int headerEnd = -1;
        while (buffer.Length < MaxRequestHeaderBytes)
        {
            int read = await stream.ReadAsync(chunk, token).ConfigureAwait(false);
            if (read <= 0) return null;
            buffer.Write(chunk, 0, read);
            headerEnd = buffer.GetBuffer().AsSpan(0, (int)buffer.Length).IndexOf("\r\n\r\n"u8);
            if (headerEnd >= 0) break;
        }

        if (headerEnd < 0) return null;
        byte[] raw = buffer.ToArray();
        string[] lines = Encoding.ASCII.GetString(raw, 0, headerEnd).Split("\r\n", StringSplitOptions.None);
        string[] requestLine = lines.Length > 0 ? lines[0].Split(' ') : [];
        if (requestLine.Length < 2) return null;

        string rawTarget = requestLine[1];
        int queryIndex = rawTarget.IndexOf('?');
        string path = queryIndex >= 0 ? rawTarget[..queryIndex] : rawTarget;
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (queryIndex >= 0)
        {
            foreach (string pair in rawTarget[(queryIndex + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = pair.IndexOf('=');
                if (eq >= 0)
                    query[Uri.UnescapeDataString(pair[..eq].Replace('+', ' '))] = Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
            }
        }

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int index = 1; index < lines.Length; index++)
        {
            int colon = lines[index].IndexOf(':');
            if (colon > 0) headers[lines[index][..colon].Trim()] = lines[index][(colon + 1)..].Trim();
        }

        int contentLength = 0;
        if (headers.TryGetValue("content-length", out string? lengthText) &&
            int.TryParse(lengthText, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed) &&
            parsed > 0)
        {
            if (parsed > MaxRequestBodyBytes) return null;
            contentLength = parsed;
        }

        byte[] bodyBytes = new byte[contentLength];
        if (contentLength > 0)
        {
            int copied = Math.Min(contentLength, Math.Max(0, raw.Length - (headerEnd + 4)));
            if (copied > 0) Buffer.BlockCopy(raw, headerEnd + 4, bodyBytes, 0, copied);
            while (copied < contentLength)
            {
                int read = await stream.ReadAsync(bodyBytes.AsMemory(copied, contentLength - copied), token).ConfigureAwait(false);
                if (read <= 0) break;
                copied += read;
            }
        }

        return new HttpRequestData(requestLine[0], path, query, headers, contentLength > 0 ? Encoding.UTF8.GetString(bodyBytes) : string.Empty);
    }

    static async Task WriteResponseAsync(NetworkStream stream, int statusCode, string reason, string? jsonBody, string? corsOrigin, CancellationToken token)
    {
        byte[] bodyBytes = jsonBody is null ? [] : Encoding.UTF8.GetBytes(jsonBody);
        var builder = new StringBuilder($"HTTP/1.1 {statusCode} {reason}\r\nCache-Control: no-store\r\nConnection: close\r\n");
        if (corsOrigin is not null)
        {
            builder.Append($"Access-Control-Allow-Origin: {corsOrigin}\r\nAccess-Control-Allow-Headers: Content-Type, X-TorVpn-Token\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nVary: Origin\r\n");
        }

        if (bodyBytes.Length > 0) builder.Append("Content-Type: application/json; charset=utf-8\r\n");
        builder.Append($"Content-Length: {bodyBytes.Length}\r\n\r\n");
        await stream.WriteAsync(Encoding.ASCII.GetBytes(builder.ToString()), token).ConfigureAwait(false);
        if (bodyBytes.Length > 0) await stream.WriteAsync(bodyBytes, token).ConfigureAwait(false);
        await stream.FlushAsync(token).ConfigureAwait(false);
    }

    static T? TryDeserialize<T>(string json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<T>(json, JsonOptions); } catch (JsonException) { return null; }
    }

    sealed record HttpRequestData(string Method, string Path, Dictionary<string, string> Query, Dictionary<string, string> Headers, string Body);
    sealed record UrlPayload(string? Url);
    sealed record SelectorPayload(string? Url, string? List);
    sealed record EnabledPayload(bool Enabled);
    sealed record StatusLabels(
        string MenuEnabled,
        string MenuOpenSelector,
        string MenuTunnelBlack,
        string MenuTunnelWhite,
        string MenuInternetBlack,
        string MenuInternetWhite,
        string TooltipDefault,
        string TooltipDisabled,
        string TooltipDirect,
        string TooltipTorRule,
        string TooltipBlock);
    sealed record StatusResponse(
        bool Enabled,
        bool InTunnelBlacklist,
        string VpnState,
        string Language,
        string? MatchedDomain,
        string? MatchedAction,
        string EffectiveAction,
        bool? Added,
        string? AffectedDomain,
        StatusLabels Labels);
}
