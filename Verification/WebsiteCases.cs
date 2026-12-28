using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Verification;

/// <summary>Verifies website filter rules, fragmented TLS SNI parsing, live <see cref="DomainRouter"/> eviction, and <see cref="ExtensionBridgeServer"/> security.</summary>
static class WebsiteCases
{
    /// <summary>Executes all website-filtering and extension-bridge verification checks.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    /// <param name="singBoxExe">Optional path to <c>sing-box.exe</c> for live config syntax validation.</param>
    public static async Task RunAsync(string folder, string? singBoxExe)
    {
        VerifyFiltersAndSparseJson(folder);
        VerifyTlsAndHttpSniffing();
        VerifyChromeExtensionManifest();
        await VerifyDomainRouterLiveAsync().ConfigureAwait(false);
        await VerifyExtensionBridgeSecurityAsync(folder).ConfigureAwait(false);
        VerifySingBoxConfigs(folder, singBoxExe);
    }

    static void VerifyFiltersAndSparseJson(string folder)
    {
        Check(
            WebsiteFilters.TryNormalizeDomain("https://WWW.Gemini.Google.com/app?x=1", out string host, out bool wild, out bool isIp) &&
            host == "www.gemini.google.com" && !wild && !isIp,
            "WebsiteFilters normalizes URLs to lowercase host");
        Check(
            WebsiteFilters.TryNormalizeDomain("*.example.com.tr", out host, out wild, out isIp) &&
            host == "example.com.tr" && wild && !isIp,
            "WebsiteFilters recognizes wildcard subdomains");
        Check(
            WebsiteFilters.TryNormalizeDomain("örnek.tr", out host, out _, out _) && host.StartsWith("xn--", StringComparison.Ordinal),
            "WebsiteFilters punycodes internationalized domains");
        Check(
            !WebsiteFilters.TryNormalizeDomain("127.0.0.1", out _, out _, out _) &&
            !WebsiteFilters.TryNormalizeDomain("localhost", out _, out _, out _),
            "WebsiteFilters rejects loopback entries");
        Check(
            WebsiteFilters.ExtractTargetForScope("www.gemini.google.com", WebsiteAddScope.SiteHost) == ("gemini.google.com", true) &&
            WebsiteFilters.ExtractTargetForScope("sub.site.com.tr", WebsiteAddScope.RegistrableDomain) == ("site.com.tr", true) &&
            WebsiteFilters.ExtractTargetForScope("news.bbc.co.uk", WebsiteAddScope.RegistrableDomain) == ("bbc.co.uk", true) &&
            WebsiteFilters.ExtractTargetForScope("www.gemini.google.com", WebsiteAddScope.ExactHost) == ("www.gemini.google.com", false),
            "WebsiteFilters extracts SiteHost, multi-label RegistrableDomain, and ExactHost scopes accurately");

        var policy = new WebsitePolicy(new WebsiteFilters
        {
            Enabled = true,
            DefaultAction = WebsiteAction.Tor,
            Rules =
            [
                new("google.com", true, WebsiteAction.Tor),
                new("gemini.google.com", true, WebsiteAction.Direct),
                new("ads.gemini.google.com", false, WebsiteAction.Block),
                new("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion", true, WebsiteAction.Direct)
            ]
        });
        Check(
            policy.Decide("ads.gemini.google.com") == WebsiteAction.Block &&
            policy.Decide("api.gemini.google.com") == WebsiteAction.Direct &&
            policy.Decide("mail.google.com") == WebsiteAction.Tor &&
            policy.Decide("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion") == WebsiteAction.Tor,
            "WebsitePolicy enforces most-specific subdomain precedence and blocks .onion direct bypass");

        (WebsiteFilters addedFilters, bool added, string? addedDomain) =
            WebsitePolicy.ToggleUrlOrHost(WebsiteFilters.Default, "https://www.gemini.google.com/chat");
        (WebsiteFilters removedFilters, bool addedAgain, string? removedDomain) =
            WebsitePolicy.ToggleUrlOrHost(addedFilters, "https://gemini.google.com/chat");
        Check(
            added && addedDomain == "gemini.google.com" && addedFilters.Rules.Length == 1 &&
            !addedAgain && removedDomain == "gemini.google.com" && removedFilters.Rules.Length == 0,
            "WebsitePolicy.ToggleUrlOrHost performs add/remove round-trip");

        string sparseFile = Path.Combine(folder, "website-sparse.json");
        AppSettings settings = AppSettings.Load(sparseFile);
        settings.Save();
        using (JsonDocument doc = JsonDocument.Parse(File.ReadAllText(sparseFile)))
        {
            Check(!doc.RootElement.GetProperty("Profiles")[0].GetProperty("Settings").TryGetProperty("WebsiteFilters", out _),
                "Untouched WebsiteFilters is omitted from sparse settings.json");
        }
    }

    static void VerifyTlsAndHttpSniffing()
    {
        byte[] standardHello = BuildTlsClientHello("gemini.google.com", paddingBytes: 0);
        Check(
            TlsSniParser.TryExtractTlsSni(standardHello, out string? standardHost) && standardHost == "gemini.google.com",
            "TlsSniParser extracts SNI from standard single-record ClientHello");

        byte[] pqHello = BuildTlsClientHello("gemini.google.com", paddingBytes: 1900);
        Check(
            pqHello.Length > 1800 &&
            TlsSniParser.TryInspectTlsRecord(pqHello.AsSpan(0, 1380), out int totalLen, out bool isHandshake) &&
            isHandshake && totalLen == pqHello.Length &&
            TlsSniParser.TryExtractTlsSni(pqHello, out string? pqHost) && pqHost == "gemini.google.com",
            "TlsSniParser inspects and extracts SNI from >1800-byte post-quantum TLS ClientHello");

        byte[] noSniHello = BuildTlsClientHello(null, paddingBytes: 16);
        Check(!TlsSniParser.TryExtractTlsSni(noSniHello, out _), "TlsSniParser returns false when ClientHello omits SNI");

        byte[] http = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n");
        Check(
            TlsSniParser.TryExtractHttpHost(http, out string? httpHost, out bool complete) &&
            httpHost == "example.com" && complete,
            "TlsSniParser extracts normalized HTTP Host header");
    }

    static void VerifyChromeExtensionManifest()
    {
        string? repoManifest = FindRepoFile(Path.Combine("ChromeExtension", "manifest.json"));
        if (repoManifest is null) return;

        using JsonDocument manifest = JsonDocument.Parse(File.ReadAllText(repoManifest));
        string publicKeyB64 = manifest.RootElement.GetProperty("key").GetString()
            ?? throw new InvalidOperationException("manifest.json missing key.");
        byte[] hash = SHA256.HashData(Convert.FromBase64String(publicKeyB64));
        char[] chars = new char[32];
        for (int i = 0; i < 16; i++)
        {
            chars[i * 2] = (char)('a' + ((hash[i] >> 4) & 0x0F));
            chars[(i * 2) + 1] = (char)('a' + (hash[i] & 0x0F));
        }

        Check(
            manifest.RootElement.GetProperty("manifest_version").GetInt32() == 3 &&
            new string(chars) == AppConstants.ChromeExtensionId &&
            !manifest.RootElement.GetProperty("action").TryGetProperty("default_popup", out _),
            "ChromeExtension manifest.json is valid MV3 without default_popup and matches ChromeExtensionId");
    }

    static async Task VerifyDomainRouterLiveAsync()
    {
        var torHosts = new ConcurrentQueue<string>();
        var directHosts = new ConcurrentQueue<string>();
        await using var mockTor = StartMockSocksServer(torHosts, requireAuth: false, null, null);
        await using var router = new DomainRouter(WebsiteFilters.Default, mockTor.Port, ["9.9.9.9"], allowDirectIpv6: false);
        router.Start();
        DomainRouterEndpoints ep = router.Endpoints;
        await using var mockDirect = StartMockSocksServer(directHosts, requireAuth: true, ep.DirectBridgeUsername, ep.DirectBridgePassword, ep.DirectBridgePort);

        // 1. Open keep-alive TLS streams to gemini.google.com and torproject.org (both initially via Tor).
        using TcpClient geminiClient = await ConnectRouterClientAsync(ep, "142.251.157.2", 443);
        using TcpClient torClient = await ConnectRouterClientAsync(ep, "185.220.101.1", 443);
        byte[] geminiHello = BuildTlsClientHello("gemini.google.com", 1900);
        byte[] torHello = BuildTlsClientHello("torproject.org", 0);
        await geminiClient.GetStream().WriteAsync(geminiHello);
        await torClient.GetStream().WriteAsync(torHello);

        // Wait until both relays echo back bytes so both are registered inside DomainRouter.ActiveConnections.
        await ReadExactAsync(geminiClient.GetStream(), new byte[geminiHello.Length]);
        await ReadExactAsync(torClient.GetStream(), new byte[torHello.Length]);
        Check(torHosts.Contains("gemini.google.com") && torHosts.Contains("torproject.org"),
            "DomainRouter initially routes both sniffed SNI domains through Tor using ATYP=0x03");

        // 2. Flip gemini.google.com to Direct live: gemini socket must close while torproject.org stays alive.
        router.UpdateFilters(new WebsiteFilters
        {
            Enabled = true,
            Rules = [new("gemini.google.com", true, WebsiteAction.Direct)]
        });

        byte[] readBuf = new byte[16];
        using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        int geminiRead = await geminiClient.GetStream().ReadAsync(readBuf, closeCts.Token);
        Check(geminiRead == 0, "DomainRouter immediately closes live socket whose domain switched route");

        byte[] ping = Encoding.ASCII.GetBytes("PING");
        await torClient.GetStream().WriteAsync(ping);
        int torEcho = await torClient.GetStream().ReadAsync(readBuf.AsMemory(0, 4), closeCts.Token);
        Check(torEcho == 4 && Encoding.ASCII.GetString(readBuf, 0, 4) == "PING",
            "DomainRouter leaves unrelated open Tor socket completely uninterrupted during live rule update");

        // 3. New connection with SNI=gemini.google.com must go to Direct bridge with ATYP=0x03.
        using TcpClient directCheck = await ConnectRouterClientAsync(ep, "142.251.157.2", 443);
        await directCheck.GetStream().WriteAsync(BuildTlsClientHello("gemini.google.com", 0));
        await WaitUntilAsync(() => directHosts.Count >= 1);
        Check(directHosts.Contains("gemini.google.com"),
            "DomainRouter routes newly excluded domain to authenticated direct-bridge-in with ATYP=0x03");

        // 4. DNS HTTPS (QTYPE=65) returns instant NOERROR; blocked domain returns NXDOMAIN.
        router.UpdateFilters(new WebsiteFilters { Enabled = true, Rules = [new("blocked.example", true, WebsiteAction.Block)] });
        using var udp = new UdpClient();
        var dnsEndpoint = new IPEndPoint(IPAddress.Loopback, ep.DnsRouterPort);
        await udp.SendAsync(EncryptedDns.BuildWireQuery("gemini.google.com", 65), dnsEndpoint);
        UdpReceiveResult httpsReply = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(2));
        Check((httpsReply.Buffer[2] & 0x80) != 0 && (httpsReply.Buffer[3] & 0x0F) == 0,
            "DomainRouter suppresses HTTPS/SVCB (ECH) with empty NOERROR");

        await udp.SendAsync(EncryptedDns.BuildWireQuery("blocked.example", 1), dnsEndpoint);
        UdpReceiveResult blockReply = await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(2));
        Check((blockReply.Buffer[2] & 0x80) != 0 && (blockReply.Buffer[3] & 0x0F) == 3,
            "DomainRouter answers blocked domain DNS query with NXDOMAIN");
    }

    static async Task VerifyExtensionBridgeSecurityAsync(string folder)
    {
        AppSettings settings = AppSettings.Load(Path.Combine(folder, "ext-settings.json"));
        await using var bridge = new ExtensionBridgeServer(settings, static () => VpnState.Connected, tokenOverride: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90");
        bridge.Start(portOverride: 0, syncExtensionFiles: false);
        int port = bridge.ActivePort;
        string extOrigin = $"chrome-extension://{AppConstants.ChromeExtensionId}";

        Check((await SendRawHttpAsync(port, $"GET /api/websites/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")).StartsWith("HTTP/1.1 403", StringComparison.Ordinal),
            "ExtensionBridgeServer rejects requests missing X-TorVpn-Token");
        Check((await SendRawHttpAsync(port, $"GET /api/websites/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nX-TorVpn-Token: {bridge.Token}\r\n\r\n")).StartsWith("HTTP/1.1 403", StringComparison.Ordinal),
            "ExtensionBridgeServer rejects requests from web-page origins");
        Check((await SendRawHttpAsync(port, $"GET /api/websites/status HTTP/1.1\r\nHost: evil.example\r\nX-TorVpn-Token: {bridge.Token}\r\n\r\n")).StartsWith("HTTP/1.1 403", StringComparison.Ordinal),
            "ExtensionBridgeServer rejects mismatched Host header");

        string toggleBody = "{\"url\":\"https://www.gemini.google.com/app\"}";
        string toggleResp = await SendRawHttpAsync(port, $"POST /api/websites/toggle HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {extOrigin}\r\nX-TorVpn-Token: {bridge.Token}\r\nContent-Type: application/json\r\nContent-Length: {toggleBody.Length}\r\n\r\n{toggleBody}");
        Check(toggleResp.StartsWith("HTTP/1.1 200", StringComparison.Ordinal) && settings.Values.WebsiteFilters.Rules.Any(static r => r.Domain == "gemini.google.com"),
            "ExtensionBridgeServer authenticated toggle adds active tab website");

        string disableBody = "{\"enabled\":false}";
        string disableResp = await SendRawHttpAsync(port, $"POST /api/websites/enabled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {extOrigin}\r\nX-TorVpn-Token: {bridge.Token}\r\nContent-Type: application/json\r\nContent-Length: {disableBody.Length}\r\n\r\n{disableBody}");
        Check(disableResp.StartsWith("HTTP/1.1 200", StringComparison.Ordinal) && !settings.Values.WebsiteFilters.Enabled,
            "ExtensionBridgeServer authenticated enabled endpoint switches filtering passive");
    }

    static void VerifySingBoxConfigs(string folder, string? singBoxExe)
    {
        if (singBoxExe is null) return;
        var binaries = new Binaries(
            new(@"C:\Tools\tor.exe", BinarySource.Bundled, null),
            new(@"C:\Tools\lyrebird.exe", BinarySource.Bundled, null),
            new(@"C:\Tools\sing-box.exe", BinarySource.Bundled, null));
        var settings = new SettingsValues
        {
            WebsiteFilters = new WebsiteFilters
            {
                Enabled = true,
                Rules = [new("gemini.google.com", true, WebsiteAction.Direct), new("blocked.example", false, WebsiteAction.Block)]
            }
        };
        var policy = new NetworkPolicy(settings, binaries);
        var endpoints = new SessionEndpoints(9250, 9253, 9251);
        var routerEndpoints = new DomainRouterEndpoints(19555, 19554, 19553, "sb", "p1", "dr", "p2");

        foreach ((string name, string json) in new[]
        {
            ("static-websites", SingBoxConfigBuilder.Build(settings, endpoints, policy, ["9.9.9.9"], hasUsableIpv6: false, hasGlobalIpv6: false)),
            ("live-router", SingBoxConfigBuilder.Build(settings, endpoints, policy, ["9.9.9.9"], hasUsableIpv6: false, hasGlobalIpv6: false, routerEndpoints: routerEndpoints))
        })
        {
            string path = Path.Combine(folder, $"sing-box-{name}.json");
            File.WriteAllText(path, json);
            using var proc = Process.Start(new ProcessStartInfo(singBoxExe, ["check", "-c", path]) { UseShellExecute = false, RedirectStandardError = true, CreateNoWindow = true })
                ?? throw new InvalidOperationException("Failed to run sing-box check.");
            string err = proc.StandardError.ReadToEnd();
            proc.WaitForExit();
            Check(proc.ExitCode == 0, $"sing-box check accepted {name} config: {err}");
        }
    }

    static byte[] BuildTlsClientHello(string? serverName, int paddingBytes)
    {
        using var ext = new MemoryStream();
        if (serverName is not null)
        {
            byte[] nameBytes = Encoding.ASCII.GetBytes(serverName);
            WriteU16(ext, 0x0000);
            WriteU16(ext, nameBytes.Length + 5);
            WriteU16(ext, nameBytes.Length + 3);
            ext.WriteByte(0x00);
            WriteU16(ext, nameBytes.Length);
            ext.Write(nameBytes);
        }

        if (paddingBytes > 0)
        {
            WriteU16(ext, 0x0015);
            WriteU16(ext, paddingBytes);
            ext.Write(new byte[paddingBytes]);
        }

        using var body = new MemoryStream();
        body.Write([0x03, 0x03]);
        body.Write(new byte[32]);
        body.WriteByte(0x00);
        body.Write([0x00, 0x02, 0x13, 0x01]);
        body.Write([0x01, 0x00]);
        byte[] extBytes = ext.ToArray();
        WriteU16(body, extBytes.Length);
        body.Write(extBytes);

        byte[] bodyBytes = body.ToArray();
        using var record = new MemoryStream();
        record.Write([0x16, 0x03, 0x01]);
        WriteU16(record, bodyBytes.Length + 4);
        record.Write([0x01, (byte)(bodyBytes.Length >> 16), (byte)(bodyBytes.Length >> 8), (byte)bodyBytes.Length]);
        record.Write(bodyBytes);
        return record.ToArray();
    }

    static void WriteU16(Stream stream, int value) => stream.Write([(byte)(value >> 8), (byte)(value & 0xFF)]);

    static async Task<TcpClient> ConnectRouterClientAsync(DomainRouterEndpoints ep, string ipv4, int port)
    {
        var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(IPAddress.Loopback, ep.TcpRouterPort);
        NetworkStream s = client.GetStream();
        await s.WriteAsync(new byte[] { 0x05, 0x01, 0x02 });
        byte[] buf = new byte[16];
        _ = await s.ReadAsync(buf.AsMemory(0, 2));
        byte[] u = Encoding.UTF8.GetBytes(ep.RouterUsername);
        byte[] p = Encoding.UTF8.GetBytes(ep.RouterPassword);
        byte[] auth = new byte[3 + u.Length + p.Length];
        auth[0] = 0x01; auth[1] = (byte)u.Length; u.CopyTo(auth, 2); auth[2 + u.Length] = (byte)p.Length; p.CopyTo(auth, 3 + u.Length);
        await s.WriteAsync(auth);
        _ = await s.ReadAsync(buf.AsMemory(0, 2));
        byte[] ipBytes = IPAddress.Parse(ipv4).GetAddressBytes();
        await s.WriteAsync(new byte[] { 0x05, 0x01, 0x00, 0x01, ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3], (byte)(port >> 8), (byte)(port & 0xFF) });
        _ = await s.ReadAsync(buf.AsMemory(0, 10));
        return client;
    }

    static MockSocksServer StartMockSocksServer(ConcurrentQueue<string> hosts, bool requireAuth, string? user, string? pass, int port = 0) =>
        new(hosts, requireAuth, user, pass, port);

    static async Task<string> SendRawHttpAsync(int port, string raw)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using NetworkStream stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(raw));
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return await reader.ReadToEndAsync();
    }

    static async Task ReadExactAsync(NetworkStream stream, byte[] buffer)
    {
        int offset = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), cts.Token);
            if (read <= 0) throw new EndOfStreamException("Unexpected EOF while waiting for mock SOCKS echo.");
            offset += read;
        }
    }

    static async Task WaitUntilAsync(Func<bool> predicate)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(3);
        while (!predicate() && DateTime.UtcNow < deadline) await Task.Delay(20);
    }

    static string? FindRepoFile(string relative)
    {
        for (DirectoryInfo? dir = new(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            string candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException($"FAIL: {message}");
        Console.WriteLine($"PASS: {message}");
    }

    sealed class MockSocksServer : IAsyncDisposable
    {
        readonly TcpListener Listener;
        readonly CancellationTokenSource Cts = new();
        readonly Task Loop;
        public readonly int Port;

        public MockSocksServer(ConcurrentQueue<string> hosts, bool requireAuth, string? user, string? pass, int port)
        {
            Listener = new TcpListener(IPAddress.Loopback, port);
            Listener.Start();
            Port = ((IPEndPoint)Listener.LocalEndpoint).Port;
            Loop = Task.Run(async () =>
            {
                while (!Cts.IsCancellationRequested)
                {
                    TcpClient client;
                    try { client = await Listener.AcceptTcpClientAsync(Cts.Token); } catch { break; }
                    _ = Task.Run(async () =>
                    {
                        using (client)
                        using (NetworkStream s = client.GetStream())
                        {
                            try
                            {
                                byte[] buf = new byte[256];
                                _ = await s.ReadAsync(buf.AsMemory(0, 3), Cts.Token);
                                await s.WriteAsync(new byte[] { 0x05, (byte)(requireAuth ? 0x02 : 0x00) }, Cts.Token);
                                if (requireAuth)
                                {
                                    int n = await s.ReadAsync(buf, Cts.Token);
                                    if (n < 3) return;
                                    await s.WriteAsync(new byte[] { 0x01, 0x00 }, Cts.Token);
                                }

                                int reqLen = await s.ReadAsync(buf, Cts.Token);
                                if (reqLen >= 7 && buf[3] == 0x03)
                                {
                                    hosts.Enqueue(Encoding.ASCII.GetString(buf, 5, buf[4]));
                                }

                                await s.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, Cts.Token);
                                byte[] echo = new byte[4096];
                                while (!Cts.IsCancellationRequested)
                                {
                                    int read = await s.ReadAsync(echo, Cts.Token);
                                    if (read <= 0) break;
                                    await s.WriteAsync(echo.AsMemory(0, read), Cts.Token);
                                }
                            }
                            catch { }
                        }
                    });
                }
            });
        }

        public async ValueTask DisposeAsync()
        {
            await Cts.CancelAsync();
            Listener.Stop();
            try { await Loop.WaitAsync(TimeSpan.FromSeconds(1)); } catch { }
            Cts.Dispose();
        }
    }
}
