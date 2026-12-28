using TorVpnForWindows.Config;

namespace TorVpnForWindows.Core;

/// <summary>Loopback TCP/UDP endpoints and ephemeral RFC 1929 credentials shared between <c>sing-box</c> and <see cref="DomainRouter"/>.</summary>
/// <param name="TcpRouterPort">Loopback port accepting SOCKS5 traffic from <c>sing-box</c>.</param>
/// <param name="DirectBridgePort">Loopback port of <c>sing-box</c>'s <c>direct-bridge-in</c> inbound.</param>
/// <param name="DnsRouterPort">Loopback UDP port handling policy-aware DNS queries.</param>
/// <param name="RouterUsername">Ephemeral username required on <paramref name="TcpRouterPort"/>.</param>
/// <param name="RouterPassword">Ephemeral 256-bit password required on <paramref name="TcpRouterPort"/>.</param>
/// <param name="DirectBridgeUsername">Ephemeral username required on <paramref name="DirectBridgePort"/>.</param>
/// <param name="DirectBridgePassword">Ephemeral 256-bit password required on <paramref name="DirectBridgePort"/>.</param>
public sealed record DomainRouterEndpoints(
    int TcpRouterPort,
    int DirectBridgePort,
    int DnsRouterPort,
    string RouterUsername,
    string RouterPassword,
    string DirectBridgeUsername,
    string DirectBridgePassword);

/// <summary>In-memory record of a recently queried or connected hostname for live UI discovery.</summary>
/// <param name="Domain">Normalized lowercase hostname.</param>
/// <param name="LastAction">Routing action applied when last observed.</param>
/// <param name="LastSeenUtc">UTC timestamp of the latest observation.</param>
public sealed record RecentDomainObservation(string Domain, WebsiteAction LastAction, DateTimeOffset LastSeenUtc);

/// <summary>
/// Live loopback TCP/DNS router between <c>sing-box</c> and Tor. Sniffs TLS ClientHello SNI and HTTP
/// <c>Host</c> headers (including fragmented post-quantum TLS 1.3 records), swaps <see cref="WebsiteFilters"/>
/// without restarting Tor or Wintun, closes only affected keep-alive sockets, and routes direct
/// bypass flows back into <c>sing-box</c>'s authenticated <c>direct-bridge-in</c> listener.
/// </summary>
[ShowInUISection(AdvancedSection.TunnelAndDns, Order = 25)]
public sealed class DomainRouter : IAsyncDisposable
{
    const bool IsLogEnabled = true;
    const string DefaultRouterUsername = "sb";
    const string DefaultDirectBridgeUsername = "dr";
    const int MaxInitialBufferBytes = 16384;
    const int MaxHttpSniffBytes = 8192;
    const int DnsHeaderLength = 12;
    const ushort RecordTypeSvcb = 64;
    const ushort RecordTypeHttps = 65;
    const byte DnsRcodeNoError = 0;
    const byte DnsRcodeNxDomain = 3;
    const int IpHintTtlMinutes = 2;
    const int MaxIpHints = 4096;
    const int RelayBufferSize = 32768;

    /// <summary>Maximum wait for the client's first TCP payload byte before routing without sniffing.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 20, Max = 2000, Order = 1)]
    public static TimeSpan SniffFirstByteTimeout = TimeSpan.FromMilliseconds(100);

    /// <summary>Maximum wait to complete a fragmented TLS ClientHello or HTTP header block.</summary>
    [ShowInUI(nameof(TimeSpan.FromMilliseconds), Min = 50, Max = 5000, Order = 2)]
    public static TimeSpan SniffRecordCompletionTimeout = TimeSpan.FromMilliseconds(250);

    /// <summary>Per-attempt DoH query timeout for DNS packets forwarded by <see cref="DomainRouter"/>.</summary>
    [ShowInUI(Min = 2, Max = 60, Order = 3)]
    public static TimeSpan DnsQueryTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Maximum number of recent hostnames retained strictly in memory.</summary>
    [ShowInUI(Min = 20, Max = 1000, Order = 4)]
    public static int RecentDomainsCapacity = 200;

    static readonly Lock RecentGate = new();
    static readonly Dictionary<string, RecentDomainObservation> RecentDomainsMap = new(StringComparer.Ordinal);

    readonly int TorSocksPort;
    readonly IReadOnlyList<string> UpstreamDnsServers;
    readonly bool AllowDirectIpv6;
    readonly byte[] ExpectedRouterUserBytes;
    readonly byte[] ExpectedRouterPassBytes;
    readonly SocketsHttpHandler TorDohHandler;
    readonly HttpClient TorDohClient;
    readonly ConcurrentDictionary<long, ActiveRelayConnection> ActiveConnections = new();
    readonly ConcurrentDictionary<string, IpHintEntry> IpHintCache = new(StringComparer.OrdinalIgnoreCase);
    readonly CancellationTokenSource ShutdownCancellation = new();
    readonly Lock StateGate = new();

    TcpListener? TcpListener;
    UdpClient? DnsListener;
    Task? TcpAcceptTask;
    Task? DnsReceiveTask;
    long NextConnectionId;
    volatile WebsitePolicy ActivePolicy;
    volatile DomainRouterEndpoints ActiveEndpoints;
    int Disposed;

    /// <summary>Initializes a loopback router bound to Tor's SOCKS5 port and initial website policy.</summary>
    /// <param name="initialFilters">Initial profile website filtering settings.</param>
    /// <param name="torSocksPort">Local Tor SOCKS5 listener port.</param>
    /// <param name="upstreamDnsServers">Active adapter DNS servers used for DoH resolver ordering.</param>
    /// <param name="allowDirectIpv6">Whether direct DoH forwarding may contact IPv6 resolvers.</param>
    public DomainRouter(
        WebsiteFilters initialFilters,
        int torSocksPort,
        IReadOnlyList<string> upstreamDnsServers,
        bool allowDirectIpv6 = false)
    {
        TorSocksPort = torSocksPort;
        UpstreamDnsServers = [.. upstreamDnsServers];
        AllowDirectIpv6 = allowDirectIpv6;
        ActivePolicy = new WebsitePolicy(initialFilters);

        string routerPassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        string directBridgePassword = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        ExpectedRouterUserBytes = Encoding.UTF8.GetBytes(DefaultRouterUsername);
        ExpectedRouterPassBytes = Encoding.UTF8.GetBytes(routerPassword);

        TorDohHandler = new SocketsHttpHandler
        {
            Proxy = new WebProxy($"socks5://{AppConstants.LoopbackIpv4}:{torSocksPort}"),
            UseProxy = true,
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2)
        };
        TorDohClient = new HttpClient(TorDohHandler) { Timeout = Timeout.InfiniteTimeSpan };
        ActiveEndpoints = new DomainRouterEndpoints(
            0, 0, 0, DefaultRouterUsername, routerPassword, DefaultDirectBridgeUsername, directBridgePassword);
    }

    /// <summary>Active loopback ports and ephemeral SOCKS5 credentials passed to <c>sing-box</c>.</summary>
    public DomainRouterEndpoints Endpoints => ActiveEndpoints;

    /// <summary>Returns in-memory recent domain observations ordered newest first.</summary>
    public static IReadOnlyList<RecentDomainObservation> GetRecentDomains()
    {
        lock (RecentGate)
        {
            return RecentDomainsMap.Values.OrderByDescending(static entry => entry.LastSeenUtc).ToArray();
        }
    }

    /// <summary>Clears all in-memory recent domain observations.</summary>
    public static void ClearRecentDomains()
    {
        lock (RecentGate)
        {
            RecentDomainsMap.Clear();
        }
    }

    /// <summary>Records a normalized non-IP hostname and its last routing decision in memory.</summary>
    /// <param name="domain">Observed hostname.</param>
    /// <param name="action">Routing action applied.</param>
    public static void RecordDomain(string? domain, WebsiteAction action)
    {
        if (!WebsiteFilters.TryNormalizeDomain(domain, out string normalized, out _, out bool isIpLiteral) || isIpLiteral)
        {
            return;
        }

        int capacity = Math.Clamp(RecentDomainsCapacity, 20, 1000);
        lock (RecentGate)
        {
            RecentDomainsMap[normalized] = new RecentDomainObservation(normalized, action, DateTimeOffset.UtcNow);
            if (RecentDomainsMap.Count > capacity)
            {
                foreach (string stale in RecentDomainsMap.Values
                    .OrderBy(static item => item.LastSeenUtc)
                    .Take(RecentDomainsMap.Count - capacity)
                    .Select(static item => item.Domain)
                    .ToArray())
                {
                    RecentDomainsMap.Remove(stale);
                }
            }
        }
    }

    /// <summary>Starts TCP SOCKS5 and UDP DNS loopback listeners and reserves a conflict-free <c>direct-bridge-in</c> port.</summary>
    public void Start()
    {
        lock (StateGate)
        {
            if (TcpListener is not null)
            {
                return;
            }

            var tcpListener = new TcpListener(IPAddress.Loopback, 0);
            tcpListener.Start();
            int tcpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;

            var dnsListener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int dnsPort = ((IPEndPoint?)dnsListener.Client.LocalEndPoint)?.Port
                ?? throw new InvalidOperationException("Could not determine the local DNS router port.");

            int directBridgePort = NetworkProbe.FindFreeTcpPort(0, new HashSet<int> { tcpPort, TorSocksPort });
            TcpListener = tcpListener;
            DnsListener = dnsListener;
            ActiveEndpoints = ActiveEndpoints with { TcpRouterPort = tcpPort, DirectBridgePort = directBridgePort, DnsRouterPort = dnsPort };
            TcpAcceptTask = Task.Run(() => AcceptTcpLoopAsync(tcpListener, ShutdownCancellation.Token));
            DnsReceiveTask = Task.Run(() => ReceiveDnsLoopAsync(dnsListener, ShutdownCancellation.Token));
            Log($"DomainRouter started (tcp={tcpPort}, dns={dnsPort}, directBridge={directBridgePort}, torSocks={TorSocksPort})", isRun: IsLogEnabled);
        }
    }

    /// <summary>Allocates a new free loopback port for <c>sing-box</c>'s <c>direct-bridge-in</c> during startup retries.</summary>
    /// <returns>Updated endpoints snapshot.</returns>
    public DomainRouterEndpoints RotateDirectBridgePort()
    {
        lock (StateGate)
        {
            int nextPort = NetworkProbe.FindFreeTcpPort(
                0,
                new HashSet<int> { ActiveEndpoints.TcpRouterPort, ActiveEndpoints.DirectBridgePort, TorSocksPort });
            ActiveEndpoints = ActiveEndpoints with { DirectBridgePort = nextPort };
            Log($"DomainRouter rotated direct-bridge-in port to {nextPort}", isRun: IsLogEnabled);
            return ActiveEndpoints;
        }
    }

    /// <summary>Atomically swaps <see cref="ActivePolicy"/> and aborts only live sockets whose routing decision changed.</summary>
    /// <param name="filters">Updated website filter settings.</param>
    public void UpdateFilters(WebsiteFilters filters)
    {
        WebsitePolicy previous = ActivePolicy;
        var next = new WebsitePolicy(filters);
        ActivePolicy = next;

        int evicted = 0;
        foreach (KeyValuePair<long, ActiveRelayConnection> entry in ActiveConnections)
        {
            ActiveRelayConnection connection = entry.Value;
            if (previous.Decide(connection.Host, connection.TargetIp) != next.Decide(connection.Host, connection.TargetIp) &&
                ActiveConnections.TryRemove(entry.Key, out ActiveRelayConnection? removed))
            {
                removed.Dispose();
                evicted++;
            }
        }

        Log($"DomainRouter policy updated live (enabled={next.Filters.Enabled}, default={next.Filters.DefaultAction}, rules={next.Filters.Rules.Length}, evictedSockets={evicted})", isRun: IsLogEnabled);
    }

    /// <summary>Stops listeners, aborts tracked relays, and releases sockets and HTTP handlers.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref Disposed, 1) == 1)
        {
            return;
        }

        try { await ShutdownCancellation.CancelAsync().ConfigureAwait(false); } catch { }
        TcpListener? tcp;
        UdpClient? dns;
        Task? acceptTask;
        Task? dnsTask;
        lock (StateGate)
        {
            tcp = TcpListener;
            dns = DnsListener;
            acceptTask = TcpAcceptTask;
            dnsTask = DnsReceiveTask;
            TcpListener = null;
            DnsListener = null;
            TcpAcceptTask = null;
            DnsReceiveTask = null;
        }

        try { tcp?.Stop(); } catch { }
        try { dns?.Dispose(); } catch { }
        foreach (KeyValuePair<long, ActiveRelayConnection> entry in ActiveConnections)
        {
            if (ActiveConnections.TryRemove(entry.Key, out ActiveRelayConnection? connection))
            {
                connection.Dispose();
            }
        }

        Task[] tasks = new[] { acceptTask, dnsTask }.OfType<Task>().ToArray();
        if (tasks.Length > 0)
        {
            try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        }

        TorDohClient.Dispose();
        TorDohHandler.Dispose();
        ShutdownCancellation.Dispose();
        Log("DomainRouter stopped", isRun: IsLogEnabled);
    }

    #region TCP Relay And Sniffing

    async Task AcceptTcpLoopAsync(TcpListener listener, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(token).ConfigureAwait(false); }
            catch (Exception exception) when (token.IsCancellationRequested || exception is ObjectDisposedException or SocketException) { break; }
            catch (Exception exception) { Log("DomainRouter accept loop error", exception, isRun: IsLogEnabled); continue; }
            _ = Task.Run(() => HandleTcpClientAsync(client, token), token);
        }
    }

    async Task HandleTcpClientAsync(TcpClient client, CancellationToken shutdownToken)
    {
        long connectionId = 0;
        TcpClient? upstream = null;
        try
        {
            client.NoDelay = true;
            using NetworkStream clientStream = client.GetStream();
            if (!await Socks5Protocol.AuthenticateServerAsync(clientStream, ExpectedRouterUserBytes, ExpectedRouterPassBytes, shutdownToken).ConfigureAwait(false))
            {
                return;
            }

            (bool valid, string? targetDomain, string? targetIp, int targetPort) =
                await Socks5Protocol.ReadConnectRequestAsync(clientStream, shutdownToken).ConfigureAwait(false);
            await Socks5Protocol.WriteConnectReplyAsync(clientStream, valid, shutdownToken).ConfigureAwait(false);
            if (!valid)
            {
                return;
            }

            (byte[] initialPayload, string? sniffedHost) = await CaptureAndSniffAsync(clientStream, shutdownToken).ConfigureAwait(false);
            string? effectiveHost = sniffedHost ?? targetDomain ?? (targetIp is not null ? LookupIpHint(targetIp) : null);
            WebsiteAction action = ActivePolicy.Decide(effectiveHost, targetIp);
            if (!string.IsNullOrWhiteSpace(effectiveHost))
            {
                RecordDomain(effectiveHost, action);
            }

            if (action == WebsiteAction.Block)
            {
                return;
            }

            string dialHost = !string.IsNullOrWhiteSpace(effectiveHost) && !IPAddress.TryParse(effectiveHost, out _)
                ? effectiveHost
                : targetIp ?? effectiveHost ?? string.Empty;
            if (string.IsNullOrWhiteSpace(dialHost) || targetPort is <= 0 or > 65535)
            {
                return;
            }

            upstream = action == WebsiteAction.Direct
                ? await Socks5Protocol.ConnectUpstreamAsync(ActiveEndpoints.DirectBridgePort, ActiveEndpoints.DirectBridgeUsername, ActiveEndpoints.DirectBridgePassword, dialHost, targetPort, shutdownToken).ConfigureAwait(false)
                : await Socks5Protocol.ConnectUpstreamAsync(TorSocksPort, null, null, dialHost, targetPort, shutdownToken).ConfigureAwait(false);
            if (upstream is null)
            {
                return;
            }

            connectionId = Interlocked.Increment(ref NextConnectionId);
            var activeRelay = new ActiveRelayConnection(effectiveHost, targetIp, client, upstream);
            ActiveConnections[connectionId] = activeRelay;
            if (ActivePolicy.Decide(effectiveHost, targetIp) != action)
            {
                return;
            }

            using NetworkStream upstreamStream = upstream.GetStream();
            if (initialPayload.Length > 0)
            {
                await upstreamStream.WriteAsync(initialPayload, shutdownToken).ConfigureAwait(false);
                await upstreamStream.FlushAsync(shutdownToken).ConfigureAwait(false);
            }

            using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken, activeRelay.Token);
            Task up = PumpAsync(clientStream, upstreamStream, relayCancellation.Token);
            Task down = PumpAsync(upstreamStream, clientStream, relayCancellation.Token);
            await Task.WhenAny(up, down).ConfigureAwait(false);
            await relayCancellation.CancelAsync().ConfigureAwait(false);
            try { await Task.WhenAll(up, down).ConfigureAwait(false); } catch { }
        }
        catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
        {
            // Expected close, reset, shutdown, or live policy eviction.
        }
        catch (Exception exception)
        {
            Log($"DomainRouter TCP relay error: {exception.GetType().Name}: {exception.Message}", isRun: IsLogEnabled);
        }
        finally
        {
            if (connectionId != 0 && ActiveConnections.TryRemove(connectionId, out ActiveRelayConnection? removed))
            {
                removed.Dispose();
            }

            try { upstream?.Dispose(); } catch { }
            try { client.Dispose(); } catch { }
        }
    }

    static async Task<(byte[] Payload, string? Host)> CaptureAndSniffAsync(NetworkStream stream, CancellationToken shutdownToken)
    {
        byte[] buffer = new byte[MaxInitialBufferBytes];
        int totalRead;
        using (var firstCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken))
        {
            firstCts.CancelAfter(SniffFirstByteTimeout);
            try
            {
                totalRead = await stream.ReadAsync(buffer.AsMemory(), firstCts.Token).ConfigureAwait(false);
                if (totalRead <= 0)
                {
                    return ([], null);
                }
            }
            catch (OperationCanceledException) when (!shutdownToken.IsCancellationRequested)
            {
                return ([], null);
            }
        }

        if (TlsSniParser.TryExtractTlsSni(buffer.AsSpan(0, totalRead), out string? immediateTls))
        {
            return (buffer.AsSpan(0, totalRead).ToArray(), immediateTls);
        }

        bool isTls = TlsSniParser.TryInspectTlsRecord(buffer.AsSpan(0, totalRead), out int targetTlsLength, out bool tlsHandshake) && tlsHandshake;
        bool isHttp = !isTls && TlsSniParser.LooksLikeHttpRequest(buffer.AsSpan(0, totalRead));
        if (!isTls && !isHttp && totalRead >= 5)
        {
            return (buffer.AsSpan(0, totalRead).ToArray(), null);
        }

        using var completeCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
        completeCts.CancelAfter(SniffRecordCompletionTimeout);
        while (totalRead < buffer.Length)
        {
            ReadOnlySpan<byte> current = buffer.AsSpan(0, totalRead);
            if (!isTls && totalRead >= 5)
            {
                if (TlsSniParser.TryInspectTlsRecord(current, out targetTlsLength, out tlsHandshake) && tlsHandshake) isTls = true;
                else if (TlsSniParser.LooksLikeHttpRequest(current)) isHttp = true;
                else break;
            }

            if (isTls && totalRead >= Math.Min(targetTlsLength, buffer.Length)) break;
            if (isHttp && (TlsSniParser.TryExtractHttpHost(current, out string? httpHost, out bool complete) || complete || totalRead >= MaxHttpSniffBytes))
            {
                return (current.ToArray(), httpHost);
            }

            try
            {
                int read = await stream.ReadAsync(buffer.AsMemory(totalRead, buffer.Length - totalRead), completeCts.Token).ConfigureAwait(false);
                if (read <= 0) break;
                totalRead += read;
            }
            catch (OperationCanceledException) when (!shutdownToken.IsCancellationRequested) { break; }
        }

        ReadOnlySpan<byte> finalSlice = buffer.AsSpan(0, totalRead);
        return TlsSniParser.TryExtractTlsSni(finalSlice, out string? finalTls)
            ? (finalSlice.ToArray(), finalTls)
            : TlsSniParser.TryExtractHttpHost(finalSlice, out string? finalHttp, out _)
                ? (finalSlice.ToArray(), finalHttp)
                : (finalSlice.ToArray(), null);
    }

    static async Task PumpAsync(NetworkStream source, NetworkStream destination, CancellationToken token)
    {
        byte[] buffer = new byte[RelayBufferSize];
        while (!token.IsCancellationRequested)
        {
            int read = await source.ReadAsync(buffer, token).ConfigureAwait(false);
            if (read <= 0) break;
            await destination.WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false);
        }
    }

    #endregion

    #region Policy-Aware UDP DNS

    async Task ReceiveDnsLoopAsync(UdpClient listener, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            UdpReceiveResult received;
            try { received = await listener.ReceiveAsync(token).ConfigureAwait(false); }
            catch (Exception exception) when (token.IsCancellationRequested || exception is ObjectDisposedException) { break; }
            catch (SocketException) { continue; }
            catch (Exception exception) { Log("DomainRouter DNS receive error", exception, isRun: IsLogEnabled); continue; }
            _ = Task.Run(() => HandleDnsPacketAsync(listener, received.RemoteEndPoint, received.Buffer, token), token);
        }
    }

    async Task HandleDnsPacketAsync(UdpClient listener, IPEndPoint remoteEndPoint, byte[] query, CancellationToken shutdownToken)
    {
        if (!EncryptedDns.TryParseWireQuestion(query, out string qname, out ushort qtype, out int questionEnd))
        {
            return;
        }

        if (qtype is RecordTypeHttps or RecordTypeSvcb)
        {
            await SendUdpSafelyAsync(listener, remoteEndPoint, EncryptedDns.BuildEmptyWireReply(query, questionEnd, DnsRcodeNoError)).ConfigureAwait(false);
            return;
        }

        WebsiteAction action = ActivePolicy.Decide(qname);
        RecordDomain(qname, action);
        if (action == WebsiteAction.Block)
        {
            await SendUdpSafelyAsync(listener, remoteEndPoint, EncryptedDns.BuildEmptyWireReply(query, questionEnd, DnsRcodeNxDomain)).ConfigureAwait(false);
            return;
        }

        byte[]? reply = await EncryptedDns.ForwardWireQueryAsync(
            query,
            viaTor: action != WebsiteAction.Direct,
            TorDohClient,
            UpstreamDnsServers,
            AllowDirectIpv6,
            DnsQueryTimeout,
            shutdownToken).ConfigureAwait(false);

        if (reply is not null && reply.Length >= DnsHeaderLength)
        {
            reply[0] = query[0];
            reply[1] = query[1];
            RecordAnswerIpHints(reply, qname);
            await SendUdpSafelyAsync(listener, remoteEndPoint, reply).ConfigureAwait(false);
        }
    }

    void RecordAnswerIpHints(byte[] reply, string qname)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (IpHintCache.Count >= MaxIpHints)
        {
            foreach (KeyValuePair<string, IpHintEntry> item in IpHintCache)
            {
                if (item.Value.ExpiresUtc <= now) IpHintCache.TryRemove(item.Key, out _);
            }
        }

        DateTimeOffset expires = now.AddMinutes(IpHintTtlMinutes);
        foreach (ushort recordType in new ushort[] { 1, 28 })
        {
            (IReadOnlyList<IPAddress> addresses, _, int rcode) = EncryptedDns.ParseWireAnswerRecordsWithRcode(reply, recordType);
            if (rcode != 0) continue;
            foreach (IPAddress address in addresses)
            {
                IpHintCache[address.ToString()] = new IpHintEntry(qname, expires);
            }
        }
    }

    string? LookupIpHint(string ip)
    {
        if (!IpHintCache.TryGetValue(ip, out IpHintEntry? entry)) return null;
        if (entry.ExpiresUtc > DateTimeOffset.UtcNow) return entry.Domain;
        IpHintCache.TryRemove(ip, out _);
        return null;
    }

    static async Task SendUdpSafelyAsync(UdpClient listener, IPEndPoint remoteEndPoint, byte[] payload)
    {
        try { await listener.SendAsync(payload, remoteEndPoint).ConfigureAwait(false); } catch { }
    }

    sealed record IpHintEntry(string Domain, DateTimeOffset ExpiresUtc);

    sealed class ActiveRelayConnection(string? host, string? targetIp, TcpClient client, TcpClient upstream) : IDisposable
    {
        readonly CancellationTokenSource RelayCancellation = new();
        int Disposed;

        public readonly string? Host = host;
        public readonly string? TargetIp = targetIp;
        public CancellationToken Token => RelayCancellation.Token;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref Disposed, 1) == 1) return;
            try { RelayCancellation.Cancel(); } catch { }
            try { client.Close(); } catch { }
            try { upstream.Close(); } catch { }
            try { RelayCancellation.Dispose(); } catch { }
        }
    }

    #endregion
}
