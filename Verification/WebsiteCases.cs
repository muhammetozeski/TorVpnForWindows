using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Verification;

/// <summary>
/// Exercises domain normalization, unified website policy precedence, fragmented TLS/HTTP sniffing,
/// live <see cref="DomainRouter"/> relaying and socket eviction, <see cref="ExtensionBridgeServer"/>
/// security/endpoints, and <c>sing-box check</c> validation for live-router configurations.
/// </summary>
internal static class WebsiteCases
{
    const string TestExtensionId = "abcdefghijklmnopabcdefghijklmnop";
    const string TestExtensionToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const string ChromePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
    const ushort RecordTypeA = 1;
    const ushort RecordTypeAaaa = 28;
    const ushort RecordTypeSvcb = 64;
    const ushort RecordTypeHttps = 65;
    const int DnsRcodeNoError = 0;
    const int DnsRcodeNxDomain = 3;

    /// <summary>Runs every deterministic website-routing and extension-bridge verification case.</summary>
    /// <param name="fixtureRoot">Caller-supplied disposable temporary directory.</param>
    public static void RunAll(string fixtureRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fixtureRoot);
        DomainNormalizationAndTorOnlySafety();
        UnifiedPolicyPrecedenceAndEffects(fixtureRoot);
        FragmentedTlsAndHttpSniffing();
        LiveDomainRouterAsync().GetAwaiter().GetResult();
        ExtensionBridgeSecurityAndEndpointsAsync(fixtureRoot).GetAwaiter().GetResult();
        SingBoxLiveRouterConfigs(fixtureRoot);
    }

    /// <summary>Verifies URL/IDN/wildcard/IP normalization, loopback/malformed rejection, and Tor-only stripping.</summary>
    static void DomainNormalizationAndTorOnlySafety()
    {
        Check(
            DomainRules.TryNormalizeDomain("https://www.Gemini.Google.com/app?x=1", out string urlHost, out bool urlWildcard, out bool urlIsIp) &&
            urlHost == "www.gemini.google.com" &&
            !urlWildcard &&
            !urlIsIp,
            "DomainRules normalizes mixed-case HTTPS URLs with path and query string");

        WebsiteRule? quickRule = DomainRules.ExtractQuickSiteRule("https://www.Gemini.Google.com/app?x=1");
        Check(
            quickRule is { Domain: "gemini.google.com", IncludeSubdomains: true },
            "ExtractQuickSiteRule strips leading www. and enables subdomain matching for quick toggles");

        Check(
            DomainRules.TryNormalizeDomain("https://bücher.example/path", out string idnHost, out _, out bool idnIsIp) &&
            idnHost == "xn--bcher-kva.example" &&
            !idnIsIp &&
            DomainRules.TryNormalizeDomain("München.de:8443", out string munichHost, out _, out _) &&
            munichHost == "xn--mnchen-3ya.de",
            "DomainRules converts internationalized domain names to lowercase ASCII punycode and strips ports");

        Check(
            DomainRules.TryNormalizeDomain("*.example.com", out string starHost, out bool starWildcard, out _) &&
            starHost == "example.com" &&
            starWildcard &&
            DomainRules.TryNormalizeDomain(".example.com", out string dotHost, out bool dotWildcard, out _) &&
            dotHost == "example.com" &&
            dotWildcard,
            "DomainRules strips *. and leading dot wildcard prefixes and flags subdomain matching");

        Check(
            new WebsiteRule("*.example.com", IncludeSubdomains: false).Normalized() is { Domain: "example.com", IncludeSubdomains: true },
            "WebsiteRule.Normalized upgrades explicit wildcard prefixes to IncludeSubdomains=true");

        Check(
            DomainRules.TryNormalizeDomain("203.0.113.10:443", out string ipv4Host, out bool ipv4Wildcard, out bool ipv4IsIp) &&
            ipv4Host == "203.0.113.10" &&
            !ipv4Wildcard &&
            ipv4IsIp &&
            DomainRules.TryNormalizeDomain("https://[2001:DB8::1]:8443/path", out string ipv6Host, out bool ipv6Wildcard, out bool ipv6IsIp) &&
            ipv6Host == "2001:db8::1" &&
            !ipv6Wildcard &&
            ipv6IsIp &&
            DomainRules.TryNormalizeDomain("[2001:DB8::1]", out string bracketedIpv6, out _, out bool bracketedIsIp) &&
            bracketedIpv6 == "2001:db8::1" &&
            bracketedIsIp &&
            new WebsiteRule("203.0.113.10", IncludeSubdomains: true).Normalized() is { Domain: "203.0.113.10", IncludeSubdomains: false },
            "DomainRules normalizes IPv4/IPv6 literals with port stripping and disables subdomain matching for IPs");

        Check(
            DomainRules.TryNormalizeDomain("Example.ORG:8080/items?a=2#top", out string strippedPortHost, out _, out _) &&
            strippedPortHost == "example.org",
            "DomainRules strips paths, queries, fragments, and numeric ports from bare host inputs");

        string?[] rejectedInputs =
        [
            null,
            "",
            "   ",
            "localhost",
            "sub.localhost",
            "127.0.0.1",
            "127.0.0.1:443",
            "::1",
            "[::1]:8080",
            "0.0.0.0",
            "::",
            "255.255.255.255",
            "ftp://example.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad host.example.com",
            "a..b.com",
            new string('a', 64) + ".com",
            string.Join('.', Enumerable.Repeat(new string('b', 60), 5)) + ".com"
        ];
        foreach (string? rejected in rejectedInputs)
        {
            Check(
                !DomainRules.TryNormalizeDomain(rejected, out _, out _, out _),
                $"DomainRules rejects invalid or loopback input '{rejected ?? "<null>"}'");
        }

        Check(
            DomainRules.IsTorOnlyDomain("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion") &&
            DomainRules.IsTorOnlyDomain("service.onion.") &&
            DomainRules.IsTorOnlyDomain("onion") &&
            DomainRules.IsTorOnlyDomain("relay.exit") &&
            DomainRules.IsTorOnlyDomain("exit") &&
            !DomainRules.IsTorOnlyDomain("example.com") &&
            !DomainRules.IsTorOnlyDomain("notonion.com") &&
            !DomainRules.IsTorOnlyDomain("sub.onion.com") &&
            !DomainRules.IsTorOnlyDomain(null),
            "DomainRules.IsTorOnlyDomain accurately identifies .onion and .exit suffixes");

        var settingsWithTorOnlyBypass = new SettingsValues
        {
            TunnelLists = new ProgramLists
            {
                Mode = ProgramListMode.Blacklist,
                WebsiteBlacklist =
                [
                    new WebsiteRule("hidden.onion"),
                    new WebsiteRule("custom.exit"),
                    new WebsiteRule("gemini.google.com")
                ]
            }
        }.Normalized();
        Check(
            settingsWithTorOnlyBypass.TunnelLists.WebsiteBlacklist.Select(static rule => rule.Domain).SequenceEqual(["gemini.google.com"]),
            "SettingsValues.Normalized strips .onion and .exit rules from TunnelLists.WebsiteBlacklist");
    }

    /// <summary>Verifies policy precedence, master switch behavior, quick toggle transitions, zero-downtime effects, and legacy migration.</summary>
    /// <param name="fixtureRoot">Disposable temporary fixture directory.</param>
    static void UnifiedPolicyPrecedenceAndEffects(string fixtureRoot)
    {
        // InternetLists > TunnelLists regardless of program default or conflicting Tunnel rules.
        var internetBlockSettings = new SettingsValues
        {
            InternetLists = new ProgramLists
            {
                Mode = ProgramListMode.Blacklist,
                WebsiteBlacklist = [new WebsiteRule("blocked.example", IncludeSubdomains: true)]
            },
            TunnelLists = new ProgramLists
            {
                Mode = ProgramListMode.Both,
                WebsiteWhitelist = [new WebsiteRule("blocked.example", IncludeSubdomains: true)],
                WebsiteBlacklist = [new WebsiteRule("blocked.example", IncludeSubdomains: true)]
            }
        };
        var internetBlockPolicy = new UnifiedWebsitePolicy(internetBlockSettings);
        Check(
            internetBlockPolicy.Decide("blocked.example", programUsesTorByDefault: false) == WebsiteAction.Block &&
            internetBlockPolicy.Decide("blocked.example", programUsesTorByDefault: true) == WebsiteAction.Block &&
            internetBlockPolicy.Decide("sub.blocked.example", programUsesTorByDefault: false) == WebsiteAction.Block &&
            internetBlockPolicy.Decide("sub.blocked.example", programUsesTorByDefault: true) == WebsiteAction.Block,
            "InternetLists.WebsiteBlacklist overrides TunnelLists whitelist/blacklist and direct program defaults");

        // InternetLists.WebsiteWhitelist blocks unlisted domains for both Tor and Direct programs while allowing listed domains and subdomains.
        var internetWhiteSettings = new SettingsValues
        {
            InternetLists = new ProgramLists
            {
                Mode = ProgramListMode.Whitelist,
                WebsiteWhitelist =
                [
                    new WebsiteRule("allowed.example", IncludeSubdomains: true),
                    new WebsiteRule("exact.example", IncludeSubdomains: false)
                ]
            }
        };
        var internetWhitePolicy = new UnifiedWebsitePolicy(internetWhiteSettings);
        Check(
            internetWhitePolicy.Decide("allowed.example", programUsesTorByDefault: true) == WebsiteAction.Tor &&
            internetWhitePolicy.Decide("sub.allowed.example", programUsesTorByDefault: false) == WebsiteAction.Direct &&
            internetWhitePolicy.Decide("exact.example", programUsesTorByDefault: true) == WebsiteAction.Tor &&
            internetWhitePolicy.Decide("sub.exact.example", programUsesTorByDefault: true) == WebsiteAction.Block &&
            internetWhitePolicy.Decide("unlisted.example", programUsesTorByDefault: true) == WebsiteAction.Block &&
            internetWhitePolicy.Decide("unlisted.example", programUsesTorByDefault: false) == WebsiteAction.Block &&
            internetWhitePolicy.Decide("unlisted.example", programUsesTorByDefault: true, programInInternetWhitelist: true) == WebsiteAction.Tor,
            "InternetLists.WebsiteWhitelist blocks unlisted domains for both Tor and Direct flows while allowing listed hosts and subdomains");

        // Website > Program in ProgramListMode.Both (the 'T' profile scenario).
        var profileTSettings = new SettingsValues
        {
            TunnelLists = new ProgramLists
            {
                Mode = ProgramListMode.Both,
                Whitelist = [ChromePath],
                WebsiteBlacklist = [new WebsiteRule("gemini.google.com", IncludeSubdomains: true)]
            }
        };
        var profileTPolicy = new UnifiedWebsitePolicy(profileTSettings);
        Check(
            profileTPolicy.Decide("check.torproject.org", programUsesTorByDefault: true) == WebsiteAction.Tor &&
            profileTPolicy.Decide("gemini.google.com", programUsesTorByDefault: true) == WebsiteAction.Direct &&
            profileTPolicy.Decide("a.gemini.google.com", programUsesTorByDefault: true) == WebsiteAction.Direct &&
            profileTPolicy.Decide("example.org", programUsesTorByDefault: false) == WebsiteAction.Direct,
            "Profile T (ProgramListMode.Both) routes Chrome normally via Tor, bypasses Gemini/subdomains directly, and keeps non-whitelisted apps direct");

        // WebsiteFilteringEnabled = false suspends website rules while preserving program default and .onion -> Tor.
        var disabledPolicy = new UnifiedWebsitePolicy(new SettingsValues
        {
            WebsiteFilteringEnabled = false,
            InternetLists = new ProgramLists
            {
                Mode = ProgramListMode.Both,
                WebsiteWhitelist = [new WebsiteRule("only.example")],
                WebsiteBlacklist = [new WebsiteRule("blocked.example")]
            },
            TunnelLists = new ProgramLists
            {
                Mode = ProgramListMode.Both,
                WebsiteWhitelist = [new WebsiteRule("toronly.example")],
                WebsiteBlacklist = [new WebsiteRule("gemini.google.com")]
            }
        });
        Check(
            disabledPolicy.Decide("blocked.example", programUsesTorByDefault: true) == WebsiteAction.Tor &&
            disabledPolicy.Decide("gemini.google.com", programUsesTorByDefault: true) == WebsiteAction.Tor &&
            disabledPolicy.Decide("blocked.example", programUsesTorByDefault: false) == WebsiteAction.Direct &&
            disabledPolicy.Decide("toronly.example", programUsesTorByDefault: false) == WebsiteAction.Direct &&
            disabledPolicy.Decide("secret.onion", programUsesTorByDefault: false) == WebsiteAction.Tor,
            "WebsiteFilteringEnabled=false suspends all website rules while keeping program defaults and routing .onion through Tor");

        // ToggleTunnelException adds to TunnelLists.WebsiteBlacklist, preserves WhitelistEnabled -> Both, and removes on second toggle.
        var whitelistOnlySettings = new SettingsValues
        {
            TunnelLists = new ProgramLists
            {
                Mode = ProgramListMode.Whitelist,
                Whitelist = [ChromePath]
            }
        };
        (ProgramLists toggledOn, bool addedFirst, string? domainFirst) =
            UnifiedWebsitePolicy.ToggleTunnelException(whitelistOnlySettings, "https://www.gemini.google.com/app");
        Check(
            addedFirst &&
            domainFirst == "gemini.google.com" &&
            toggledOn.Mode == ProgramListMode.Both &&
            toggledOn.WhitelistEnabled &&
            toggledOn.BlacklistEnabled &&
            toggledOn.WebsiteBlacklist.Select(static rule => rule.Domain).SequenceEqual(["gemini.google.com"]),
            "ToggleTunnelException adds domain, enables BlacklistEnabled, and preserves WhitelistEnabled as Both");

        (ProgramLists toggledOff, bool addedSecond, string? domainSecond) =
            UnifiedWebsitePolicy.ToggleTunnelException(whitelistOnlySettings with { TunnelLists = toggledOn }, "https://a.gemini.google.com/chat");
        Check(
            !addedSecond &&
            domainSecond == "gemini.google.com" &&
            toggledOff.WebsiteBlacklist.IsEmpty,
            "Second ToggleTunnelException matching an active subdomain removes the existing exception rule");

        (ProgramLists ignoredOnion, bool onionAdded, string? onionDomain) =
            UnifiedWebsitePolicy.ToggleTunnelException(whitelistOnlySettings, "http://example.onion/");
        Check(
            !onionAdded &&
            onionDomain is null &&
            ignoredOnion.WebsiteBlacklist.IsEmpty &&
            ignoredOnion.Mode == ProgramListMode.Whitelist,
            "ToggleTunnelException ignores .onion hostnames without enabling BlacklistEnabled");

        // Zero-downtime SettingDefinitions.Effects checks.
        var baseline = new SettingsValues
        {
            InternetLists = new ProgramLists { Mode = ProgramListMode.Both, Whitelist = [@"C:\Apps\ok.exe"], Blacklist = [@"C:\Apps\no.exe"] },
            TunnelLists = new ProgramLists { Mode = ProgramListMode.Both, Whitelist = [ChromePath], Blacklist = [@"C:\Apps\direct.exe"] }
        };
        Check(
            SettingDefinitions.Effects(baseline, baseline with { TunnelLists = baseline.TunnelLists with { WebsiteBlacklist = [new WebsiteRule("a.example")] } }) == SettingsEffect.Websites &&
            SettingDefinitions.Effects(baseline, baseline with { TunnelLists = baseline.TunnelLists with { WebsiteWhitelist = [new WebsiteRule("b.example")] } }) == SettingsEffect.Websites &&
            SettingDefinitions.Effects(baseline, baseline with { InternetLists = baseline.InternetLists with { WebsiteBlacklist = [new WebsiteRule("c.example")] } }) == SettingsEffect.Websites &&
            SettingDefinitions.Effects(baseline, baseline with { InternetLists = baseline.InternetLists with { WebsiteWhitelist = [new WebsiteRule("d.example")] } }) == SettingsEffect.Websites &&
            SettingDefinitions.Effects(baseline, baseline with { WebsiteFilteringEnabled = false }) == SettingsEffect.Websites,
            "Website-only edits across InternetLists and TunnelLists produce SettingsEffect.Websites without Connection or Internet reload");

        SettingsEffect tunnelProgramEffect = SettingDefinitions.Effects(
            baseline,
            baseline with { TunnelLists = baseline.TunnelLists with { Whitelist = [ChromePath, @"C:\Apps\second.exe"] } });
        SettingsEffect tunnelBlackProgramEffect = SettingDefinitions.Effects(
            baseline,
            baseline with { TunnelLists = baseline.TunnelLists with { Blacklist = [] } });
        SettingsEffect internetProgramEffect = SettingDefinitions.Effects(
            baseline,
            baseline with { InternetLists = baseline.InternetLists with { Blacklist = [@"C:\Apps\no.exe", @"C:\Apps\no2.exe"] } });
        SettingsEffect internetWhiteProgramEffect = SettingDefinitions.Effects(
            baseline,
            baseline with { InternetLists = baseline.InternetLists with { Whitelist = [] } });
        Check(
            tunnelProgramEffect.HasFlag(SettingsEffect.Connection) &&
            tunnelBlackProgramEffect.HasFlag(SettingsEffect.Connection) &&
            internetProgramEffect.HasFlag(SettingsEffect.Internet) &&
            internetWhiteProgramEffect.HasFlag(SettingsEffect.Internet),
            "Executable Whitelist/Blacklist changes still trigger Connection (Tunnel) or Internet (WFP) reload");

        // Legacy v2.3.0 WebsiteFilters JSON migration.
        string migrationDir = Path.Combine(fixtureRoot, "websites-migration");
        Directory.CreateDirectory(migrationDir);
        string settingsPath = Path.Combine(migrationDir, "settings.json");
        File.WriteAllText(settingsPath, """
            {
              "SelectedProfileName": "Legacy",
              "Profiles": [
                {
                  "Name": "Legacy",
                  "Settings": {
                    "WebsiteFilters": {
                      "Enabled": true,
                      "Rules": [
                        { "Domain": "direct.example", "IncludeSubdomains": true, "Action": "Direct" },
                        { "Domain": "tor.example", "IncludeSubdomains": true, "Action": "Tor" },
                        { "Domain": "block.example", "IncludeSubdomains": false, "Action": "Block" }
                      ]
                    }
                  }
                }
              ]
            }
            """);

        AppSettings migrated = AppSettings.Load(settingsPath);
        migrated.Save();
        string savedJson = File.ReadAllText(settingsPath);
        Check(
            migrated.Values.WebsiteFilteringEnabled &&
            migrated.Values.TunnelLists.Mode == ProgramListMode.Both &&
            migrated.Values.TunnelLists.WebsiteBlacklist.Select(static rule => rule.Domain).SequenceEqual(["direct.example"]) &&
            migrated.Values.TunnelLists.WebsiteWhitelist.Select(static rule => rule.Domain).SequenceEqual(["tor.example"]) &&
            migrated.Values.InternetLists.BlacklistEnabled &&
            migrated.Values.InternetLists.WebsiteBlacklist.Any(static rule => rule.Domain == "block.example" && !rule.IncludeSubdomains) &&
            !savedJson.Contains("WebsiteFilters", StringComparison.Ordinal),
            "Legacy v2.3.0 WebsiteFilters migrate Direct/Tor/Block rules into unified lists and strip WebsiteFilters on save");
    }

    /// <summary>Verifies single-record and multi-record fragmented post-quantum TLS 1.3 ClientHello SNI and HTTP Host extraction.</summary>
    static void FragmentedTlsAndHttpSniffing()
    {
        byte[] pqHandshake = BuildClientHelloHandshake("Gemini.Google.com", keySharePaddingBytes: 1760);
        byte[] singleRecord = WrapTlsRecord(pqHandshake, minorVersion: 0x01);
        Check(
            singleRecord.Length > 1800 &&
            TlsSniParser.TryInspectTlsRecord(singleRecord.AsSpan(0, 5), out int expectedLength, out bool isHandshake) &&
            isHandshake &&
            expectedLength == singleRecord.Length &&
            !TlsSniParser.TryExtractTlsSni(singleRecord.AsSpan(0, 600), out _) &&
            TlsSniParser.TryExtractTlsSni(singleRecord, out string? singleSni) &&
            singleSni == "gemini.google.com",
            "TlsSniParser extracts normalized SNI from a >1,800-byte single-record post-quantum TLS 1.3 ClientHello");

        byte[] fragmentedRecords =
        [
            .. WrapTlsRecord(pqHandshake.AsSpan(0, 420), minorVersion: 0x03),
            .. WrapTlsRecord(pqHandshake.AsSpan(420, 720), minorVersion: 0x03),
            .. WrapTlsRecord(pqHandshake.AsSpan(1140), minorVersion: 0x03)
        ];
        Check(
            fragmentedRecords.Length > 1800 &&
            TlsSniParser.TryExtractTlsSni(fragmentedRecords, out string? fragmentedSni) &&
            fragmentedSni == "gemini.google.com",
            "TlsSniParser reassembles and extracts SNI from a multi-record fragmented >1,800-byte TLS 1.3 ClientHello");

        byte[] partialHttp = Encoding.ASCII.GetBytes("GET /app HTTP/1.1\r\n");
        byte[] fullHttp = Encoding.ASCII.GetBytes("GET /app HTTP/1.1\r\nHost: www.Example.ORG:8080\r\nConnection: close\r\n\r\n");
        byte[] missingHostHttp = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nConnection: close\r\n\r\n");
        Check(
            !TlsSniParser.TryExtractHttpHost(partialHttp, out _, out bool partialComplete) &&
            !partialComplete &&
            TlsSniParser.TryExtractHttpHost(fullHttp, out string? httpHost, out bool fullComplete) &&
            fullComplete &&
            httpHost == "www.example.org" &&
            !TlsSniParser.TryExtractHttpHost(missingHostHttp, out _, out bool missingComplete) &&
            missingComplete,
            "TlsSniParser extracts normalized plain HTTP Host headers and distinguishes incomplete vs header-complete buffers");
    }

    /// <summary>
    /// Exercises a live loopback <see cref="DomainRouter"/> against dummy Tor and <c>direct-bridge-in</c>
    /// SOCKS5 listeners, verifying routing decisions, selective socket eviction, and UDP DNS ECH/NXDOMAIN replies.
    /// </summary>
    static async Task LiveDomainRouterAsync()
    {
        var initialSettings = new SettingsValues
        {
            WebsiteFilteringEnabled = true,
            InternetLists = new ProgramLists
            {
                Mode = ProgramListMode.Blacklist,
                WebsiteBlacklist = [new WebsiteRule("blocked.example", IncludeSubdomains: true)]
            },
            TunnelLists = new ProgramLists
            {
                Mode = ProgramListMode.Both,
                WebsiteWhitelist = [new WebsiteRule("toronly.example", IncludeSubdomains: true)],
                WebsiteBlacklist = [new WebsiteRule("gemini.google.com", IncludeSubdomains: true)]
            }
        };

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using var torDummy = new DummySocksServer(expectedUser: null, expectedPassword: null);
        torDummy.Start(port: 0);

        await using var router = new DomainRouter(initialSettings, torDummy.Port, ["9.9.9.9"], allowDirectIpv6: false);
        router.Start();
        DomainRouterEndpoints endpoints = router.Endpoints;

        await using var directDummy = new DummySocksServer(endpoints.DirectBridgeUsername, endpoints.DirectBridgePassword);
        directDummy.Start(endpoints.DirectBridgePort);

        // "tor" user: unmatched SNI -> Tor dummy.
        await VerifySocksEchoRouteAsync(
            endpoints.TcpRouterPort, endpoints.TorDefaultUsername, endpoints.RouterPassword,
            "check.torproject.org", torDummy, directDummy, expectTor: true, cts.Token,
            "DomainRouter routes unmatched SNI for 'tor' user to Tor upstream");

        // "tor" user: TunnelLists.WebsiteBlacklist SNI -> direct-bridge-in dummy.
        await VerifySocksEchoRouteAsync(
            endpoints.TcpRouterPort, endpoints.TorDefaultUsername, endpoints.RouterPassword,
            "gemini.google.com", torDummy, directDummy, expectTor: false, cts.Token,
            "DomainRouter bypasses TunnelLists.WebsiteBlacklist SNI ('gemini.google.com') to direct-bridge-in for 'tor' user");

        // "direct" user: unmatched SNI -> direct-bridge-in dummy.
        await VerifySocksEchoRouteAsync(
            endpoints.TcpRouterPort, endpoints.DirectDefaultUsername, endpoints.RouterPassword,
            "plain.example", torDummy, directDummy, expectTor: false, cts.Token,
            "DomainRouter routes unmatched SNI for 'direct' user to direct-bridge-in");

        // "direct" user: InternetLists.WebsiteBlacklist SNI -> blocked immediately without dialing either upstream.
        using (TcpClient? blockedClient = await Socks5Protocol.ConnectUpstreamAsync(
                   endpoints.TcpRouterPort, endpoints.DirectDefaultUsername, endpoints.RouterPassword, "198.51.100.40", 443, cts.Token))
        {
            Check(blockedClient is not null, "DomainRouter accepts SOCKS5 CONNECT before sniffing blocked SNI");
            NetworkStream stream = blockedClient!.GetStream();
            byte[] blockedHello = WrapTlsRecord(BuildClientHelloHandshake("blocked.example", keySharePaddingBytes: 64), minorVersion: 0x03);
            await stream.WriteAsync(blockedHello, cts.Token);
            await stream.FlushAsync(cts.Token);
            bool closed = await WaitForRemoteCloseAsync(stream, cts.Token);
            Check(
                closed &&
                !torDummy.SawHost("blocked.example") &&
                !directDummy.SawHost("blocked.example"),
                "DomainRouter blocks InternetLists.WebsiteBlacklist SNI for 'direct' user without dialing any upstream");
        }

        // "direct" user: TunnelLists.WebsiteWhitelist SNI -> Tor dummy.
        await VerifySocksEchoRouteAsync(
            endpoints.TcpRouterPort, endpoints.DirectDefaultUsername, endpoints.RouterPassword,
            "toronly.example", torDummy, directDummy, expectTor: true, cts.Token,
            "DomainRouter routes TunnelLists.WebsiteWhitelist SNI for 'direct' user to Tor upstream");

        // Selective socket eviction on UpdatePolicy: 'switch.example' changes Tor -> Direct while 'stay.example' remains Tor.
        using TcpClient? evictedClient = await Socks5Protocol.ConnectUpstreamAsync(
            endpoints.TcpRouterPort, endpoints.TorDefaultUsername, endpoints.RouterPassword, "198.51.100.51", 443, cts.Token);
        using TcpClient? survivorClient = await Socks5Protocol.ConnectUpstreamAsync(
            endpoints.TcpRouterPort, endpoints.TorDefaultUsername, endpoints.RouterPassword, "198.51.100.52", 443, cts.Token);
        Check(evictedClient is not null && survivorClient is not null, "Persistent relay sockets connect to DomainRouter");

        NetworkStream evictedStream = evictedClient!.GetStream();
        NetworkStream survivorStream = survivorClient!.GetStream();
        byte[] switchHello = WrapTlsRecord(BuildClientHelloHandshake("switch.example", keySharePaddingBytes: 64), minorVersion: 0x03);
        byte[] stayHello = WrapTlsRecord(BuildClientHelloHandshake("stay.example", keySharePaddingBytes: 64), minorVersion: 0x03);
        await evictedStream.WriteAsync(switchHello, cts.Token);
        await survivorStream.WriteAsync(stayHello, cts.Token);
        Check(
            (await ReadExactAsync(evictedStream, switchHello.Length, cts.Token)).AsSpan().SequenceEqual(switchHello) &&
            (await ReadExactAsync(survivorStream, stayHello.Length, cts.Token)).AsSpan().SequenceEqual(stayHello),
            "Both persistent relay sockets complete initial Tor echo before policy update");

        router.UpdatePolicy(initialSettings with
        {
            TunnelLists = initialSettings.TunnelLists with
            {
                WebsiteBlacklist = [new WebsiteRule("gemini.google.com"), new WebsiteRule("switch.example")]
            }
        });

        Check(
            await WaitForRemoteCloseAsync(evictedStream, cts.Token),
            "DomainRouter.UpdatePolicy aborts an open relay socket whose route changed from Tor to Direct");

        byte[] ping = Encoding.ASCII.GetBytes("PING-ALIVE");
        await survivorStream.WriteAsync(ping, cts.Token);
        await survivorStream.FlushAsync(cts.Token);
        byte[] pong = await ReadExactAsync(survivorStream, ping.Length, cts.Token);
        Check(
            pong.AsSpan().SequenceEqual(ping),
            "DomainRouter.UpdatePolicy preserves an unaffected open relay socket");

        // Zero-RAM-history contract: DomainRouter exposes no RecentDomain members, and Tor DNS port suppresses AAAA immediately.
        Check(
            !typeof(DomainRouter).GetMembers(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.Static)
                .Any(static member => member.Name.Contains("RecentDomain", StringComparison.OrdinalIgnoreCase)),
            "DomainRouter stores zero RecentDomains history in RAM");

        byte[] torAaaaReply = await SendUdpDnsQueryAsync(endpoints.TorDefaultDnsPort, "example.com", RecordTypeAaaa, 0x4567, cts.Token);
        Check(
            IsEmptyDnsReply(torAaaaReply, 0x4567, DnsRcodeNoError),
            "DomainRouter TorDefaultDnsPort returns immediate empty NOERROR for AAAA (type 28) under ipv4_only guarantee");

        // UDP DNS checks on both TorDefaultDnsPort and DirectDefaultDnsPort.
        foreach ((int dnsPort, string label) in new[] { (endpoints.TorDefaultDnsPort, "TorDefaultDnsPort"), (endpoints.DirectDefaultDnsPort, "DirectDefaultDnsPort") })
        {
            byte[] httpsReply = await SendUdpDnsQueryAsync(dnsPort, "example.com", RecordTypeHttps, 0x1234, cts.Token);
            Check(
                IsEmptyDnsReply(httpsReply, 0x1234, DnsRcodeNoError),
                $"DomainRouter {label} returns immediate NOERROR with 0 answers for HTTPS (type 65)");

            byte[] svcbReply = await SendUdpDnsQueryAsync(dnsPort, "example.com", RecordTypeSvcb, 0x2345, cts.Token);
            Check(
                IsEmptyDnsReply(svcbReply, 0x2345, DnsRcodeNoError),
                $"DomainRouter {label} returns immediate NOERROR with 0 answers for SVCB (type 64)");

            byte[] blockedReply = await SendUdpDnsQueryAsync(dnsPort, "blocked.example", RecordTypeA, 0x3456, cts.Token);
            Check(
                IsEmptyDnsReply(blockedReply, 0x3456, DnsRcodeNxDomain),
                $"DomainRouter {label} returns NXDOMAIN (rcode 3) for Internet-blocked domain");
        }
    }

    /// <summary>Verifies <see cref="ExtensionBridgeServer"/> authentication/header guards and JSON website-control endpoints.</summary>
    /// <param name="fixtureRoot">Disposable temporary fixture directory.</param>
    static async Task ExtensionBridgeSecurityAndEndpointsAsync(string fixtureRoot)
    {
        string bridgeDir = Path.Combine(fixtureRoot, "websites-bridge");
        Directory.CreateDirectory(bridgeDir);
        AppSettings settings = AppSettings.Load(Path.Combine(bridgeDir, "settings.json"));

        await using var server = new ExtensionBridgeServer(
            settings,
            static () => VpnState.Connected,
            tokenOverride: TestExtensionToken,
            expectedExtensionId: TestExtensionId);
        server.Start(portOverride: 0, syncExtensionFiles: false);
        int port = server.ActivePort;
        string expectedHost = $"127.0.0.1:{port}";
        string expectedOrigin = $"chrome-extension://{TestExtensionId}";

        FilterListKind? selectorKind = null;
        string? selectorDomain = null;
        int selectorEvents = 0;
        server.OpenFilterSelectorRequested += (kind, domain) =>
        {
            selectorKind = kind;
            selectorDomain = domain;
            selectorEvents++;
        };

        RawHttpResponse missingToken = await SendRawHttpAsync(
            port, "GET", "/api/websites/status", expectedHost, expectedOrigin, token: null, body: null);
        Check(missingToken.StatusCode == 403, "ExtensionBridgeServer returns 403 on missing token");

        RawHttpResponse wrongToken = await SendRawHttpAsync(
            port, "GET", "/api/websites/status", expectedHost, expectedOrigin, token: "wrong-token", body: null);
        Check(wrongToken.StatusCode == 403, "ExtensionBridgeServer returns 403 on wrong token");

        RawHttpResponse wrongHost = await SendRawHttpAsync(
            port, "GET", "/api/websites/status", $"evil.example:{port}", expectedOrigin, TestExtensionToken, body: null);
        Check(wrongHost.StatusCode == 403, "ExtensionBridgeServer returns 403 on unexpected Host header");

        RawHttpResponse wrongOrigin = await SendRawHttpAsync(
            port, "GET", "/api/websites/status", expectedHost, "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", TestExtensionToken, body: null);
        Check(wrongOrigin.StatusCode == 403, "ExtensionBridgeServer returns 403 on unexpected chrome-extension Origin");

        RawHttpResponse status = await SendRawHttpAsync(
            port, "GET", "/api/websites/status?url=https%3A%2F%2Fwww.gemini.google.com%2Fapp", expectedHost, expectedOrigin, TestExtensionToken, body: null);
        using (JsonDocument statusDoc = JsonDocument.Parse(status.Body))
        {
            JsonElement root = statusDoc.RootElement;
            Check(
                status.StatusCode == 200 &&
                status.Headers.GetValueOrDefault("access-control-allow-origin") == expectedOrigin &&
                root.GetProperty("enabled").GetBoolean() &&
                !root.GetProperty("inTunnelBlacklist").GetBoolean() &&
                root.GetProperty("vpnState").GetString() == nameof(VpnState.Connected) &&
                root.GetProperty("effectiveAction").GetString() == nameof(WebsiteAction.Tor),
                "ExtensionBridgeServer GET /api/websites/status returns 200 with expected policy state and CORS origin");
        }

        RawHttpResponse toggleAdd = await SendRawHttpAsync(
            port, "POST", "/api/websites/toggle", expectedHost, expectedOrigin, TestExtensionToken,
            """{"url":"https://www.gemini.google.com/app"}""");
        using (JsonDocument addDoc = JsonDocument.Parse(toggleAdd.Body))
        {
            JsonElement root = addDoc.RootElement;
            Check(
                toggleAdd.StatusCode == 200 &&
                root.GetProperty("added").GetBoolean() &&
                root.GetProperty("affectedDomain").GetString() == "gemini.google.com" &&
                root.GetProperty("inTunnelBlacklist").GetBoolean() &&
                settings.Values.TunnelLists.BlacklistEnabled &&
                settings.Values.TunnelLists.WebsiteBlacklist.Any(static rule => rule.Domain == "gemini.google.com"),
                "ExtensionBridgeServer POST /api/websites/toggle adds exception to TunnelLists.WebsiteBlacklist");
        }

        RawHttpResponse toggleRemove = await SendRawHttpAsync(
            port, "POST", "/api/websites/toggle", expectedHost, expectedOrigin, TestExtensionToken,
            """{"url":"https://www.gemini.google.com/app"}""");
        using (JsonDocument removeDoc = JsonDocument.Parse(toggleRemove.Body))
        {
            JsonElement root = removeDoc.RootElement;
            Check(
                toggleRemove.StatusCode == 200 &&
                !root.GetProperty("added").GetBoolean() &&
                root.GetProperty("affectedDomain").GetString() == "gemini.google.com" &&
                !root.GetProperty("inTunnelBlacklist").GetBoolean() &&
                settings.Values.TunnelLists.WebsiteBlacklist.IsEmpty,
                "ExtensionBridgeServer second POST /api/websites/toggle removes the exception rule");
        }

        RawHttpResponse disable = await SendRawHttpAsync(
            port, "POST", "/api/websites/enabled", expectedHost, expectedOrigin, TestExtensionToken,
            """{"enabled":false}""");
        using (JsonDocument disableDoc = JsonDocument.Parse(disable.Body))
        {
            Check(
                disable.StatusCode == 200 &&
                !disableDoc.RootElement.GetProperty("enabled").GetBoolean() &&
                !settings.Values.WebsiteFilteringEnabled,
                "ExtensionBridgeServer POST /api/websites/enabled disables WebsiteFilteringEnabled");
        }

        RawHttpResponse openSelector = await SendRawHttpAsync(
            port, "POST", "/api/websites/open-selector", expectedHost, expectedOrigin, TestExtensionToken,
            """{"list":"InternetBlacklist","url":"https://www.Example.COM/foo?bar=1"}""");
        Check(
            openSelector.StatusCode == 200 &&
            selectorEvents == 1 &&
            selectorKind == FilterListKind.InternetBlacklist &&
            selectorDomain == "example.com",
            "ExtensionBridgeServer POST /api/websites/open-selector fires OpenFilterSelectorRequested with requested list and normalized domain");
    }

    /// <summary>Validates generated live-router <c>sing-box</c> configurations for Blacklist and Both profile shapes.</summary>
    /// <param name="fixtureRoot">Disposable temporary fixture directory.</param>
    static void SingBoxLiveRouterConfigs(string fixtureRoot)
    {
        var endpoints = new SessionEndpoints(9250, 9253, 9251);
        var routerEndpoints = new DomainRouterEndpoints(
            19300, 19301, 19302, 19303, "tor", "direct", "router-pass", "dr", "direct-pass");
        var binaries = new Binaries(
            new(@"C:\Tools\tor.exe", BinarySource.Bundled, null),
            new(@"C:\Tools\lyrebird.exe", BinarySource.Bundled, null),
            new(@"C:\Tools\sing-box.exe", BinarySource.Bundled, null));

        SettingsValues workShape = new()
        {
            InternetLists = new ProgramLists
            {
                Mode = ProgramListMode.Blacklist,
                WebsiteBlacklist = [new WebsiteRule("blocked.example")]
            },
            TunnelLists = new ProgramLists
            {
                Mode = ProgramListMode.Blacklist,
                Blacklist = [@"C:\Programs\direct.exe"],
                WebsiteBlacklist = [new WebsiteRule("gemini.google.com")]
            }
        };

        SettingsValues profileTShape = new()
        {
            InternetLists = new ProgramLists
            {
                Mode = ProgramListMode.Blacklist,
                WebsiteBlacklist = [new WebsiteRule("blocked.example")]
            },
            TunnelLists = new ProgramLists
            {
                Mode = ProgramListMode.Both,
                Whitelist = [ChromePath],
                WebsiteBlacklist = [new WebsiteRule("gemini.google.com")]
            }
        };

        string? singBoxExe = FindRepoSingBox();
        (string Name, SettingsValues Settings, string ExpectedFinalOutbound, string ExpectedFinalDns)[] scenarios =
        [
            ("blacklist-work", workShape, "router-tor-out", "policy-tor-dns"),
            ("both-profile-t", profileTShape, "router-direct-out", "policy-tor-dns")
        ];

        string outputDir = Path.Combine(fixtureRoot, "websites-singbox");
        Directory.CreateDirectory(outputDir);
        foreach ((string name, SettingsValues values, string expectedFinalOutbound, string expectedFinalDns) in scenarios)
        {
            var policy = new NetworkPolicy(values, binaries);
            string json = SingBoxConfigBuilder.Build(
                values,
                endpoints,
                policy,
                ["9.9.9.9"],
                defaultInterface: "Wi-Fi",
                hasUsableIpv6: true,
                hasGlobalIpv6: false,
                routerEndpoints: routerEndpoints);

            using (JsonDocument doc = JsonDocument.Parse(json))
            {
                JsonElement dns = doc.RootElement.GetProperty("dns");
                JsonElement route = doc.RootElement.GetProperty("route");
                Check(
                    dns.GetProperty("disable_cache").GetBoolean() &&
                    dns.GetProperty("final").GetString() == expectedFinalDns &&
                    route.GetProperty("final").GetString() == expectedFinalOutbound &&
                    doc.RootElement.GetProperty("inbounds").EnumerateArray().Any(static item => item.GetProperty("tag").GetString() == SingBoxConfigBuilder.DirectBridgeInboundTag) &&
                    doc.RootElement.GetProperty("outbounds").EnumerateArray().Any(static item => item.GetProperty("tag").GetString() == "router-tor-out") &&
                    doc.RootElement.GetProperty("outbounds").EnumerateArray().Any(static item => item.GetProperty("tag").GetString() == "router-direct-out") &&
                    dns.GetProperty("rules").EnumerateArray().Any(static rule =>
                        rule.TryGetProperty("query_type", out JsonElement qt) &&
                        qt.EnumerateArray().Select(static entry => entry.GetString()).SequenceEqual(["HTTPS", "SVCB"]) &&
                        rule.GetProperty("action").GetString() == "predefined" &&
                        rule.GetProperty("rcode").GetString() == "NOERROR"),
                    $"{name}: live-router sing-box config wires direct-bridge-in, router outbounds, uncached policy DNS, and HTTPS/SVCB suppression");
            }

            if (singBoxExe is not null)
            {
                string configPath = Path.Combine(outputDir, $"sing-box-router-{name}.json");
                File.WriteAllText(configPath, json);
                VerifySingBoxConfig(singBoxExe, configPath, $"{name}: sing-box check accepted live-router configuration");
            }
        }
    }

    #region Helpers

    /// <summary>Connects through <see cref="DomainRouter"/>, sends a ClientHello for <paramref name="sniHost"/>, and verifies which dummy upstream echoed it.</summary>
    /// <param name="routerPort">Loopback TCP port of the active <see cref="DomainRouter"/>.</param>
    /// <param name="username">SOCKS5 routing-default username (<c>tor</c> or <c>direct</c>).</param>
    /// <param name="password">Ephemeral SOCKS5 router password.</param>
    /// <param name="sniHost">TLS ClientHello SNI hostname to transmit.</param>
    /// <param name="torDummy">Dummy SOCKS5 server standing in for Tor.</param>
    /// <param name="directDummy">Dummy SOCKS5 server standing in for <c>direct-bridge-in</c>.</param>
    /// <param name="expectTor"><c>true</c> if traffic must reach <paramref name="torDummy"/>; <c>false</c> for <paramref name="directDummy"/>.</param>
    /// <param name="token">Cancellation token bounding the handshake and echo.</param>
    /// <param name="description">Assertion description reported on failure.</param>
    /// <returns>Task completing once the echoed payload and upstream counters are verified.</returns>
    static async Task VerifySocksEchoRouteAsync(
        int routerPort,
        string username,
        string password,
        string sniHost,
        DummySocksServer torDummy,
        DummySocksServer directDummy,
        bool expectTor,
        CancellationToken token,
        string description)
    {
        int torBefore = torDummy.CountFor(sniHost);
        int directBefore = directDummy.CountFor(sniHost);
        using TcpClient? client = await Socks5Protocol.ConnectUpstreamAsync(routerPort, username, password, "198.51.100.10", 443, token);
        Check(client is not null, $"{description} (SOCKS5 handshake)");

        NetworkStream stream = client!.GetStream();
        byte[] hello = WrapTlsRecord(BuildClientHelloHandshake(sniHost, keySharePaddingBytes: 64), minorVersion: 0x03);
        await stream.WriteAsync(hello, token);
        await stream.FlushAsync(token);
        byte[] echoed = await ReadExactAsync(stream, hello.Length, token);

        int torDelta = torDummy.CountFor(sniHost) - torBefore;
        int directDelta = directDummy.CountFor(sniHost) - directBefore;
        Check(
            echoed.AsSpan().SequenceEqual(hello) &&
            torDelta == (expectTor ? 1 : 0) &&
            directDelta == (expectTor ? 0 : 1),
            description);
    }

    /// <summary>Builds a raw TLS Handshake ClientHello message carrying optional PQ key-share padding before <c>server_name</c>.</summary>
    /// <param name="hostName">ASCII hostname written into the <c>server_name</c> extension.</param>
    /// <param name="keySharePaddingBytes">Payload length of the preceding synthetic <c>key_share</c> extension.</param>
    /// <returns>Serialized TLS ClientHello handshake payload (without outer 5-byte record header).</returns>
    static byte[] BuildClientHelloHandshake(string hostName, int keySharePaddingBytes)
    {
        byte[] hostBytes = Encoding.ASCII.GetBytes(hostName);
        byte[] sniPayload = new byte[5 + hostBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(sniPayload.AsSpan(0, 2), (ushort)(3 + hostBytes.Length));
        sniPayload[2] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(sniPayload.AsSpan(3, 2), (ushort)hostBytes.Length);
        Buffer.BlockCopy(hostBytes, 0, sniPayload, 5, hostBytes.Length);

        int extensionsLength = (4 + keySharePaddingBytes) + (4 + sniPayload.Length);
        byte[] body = new byte[2 + 32 + 1 + 2 + 4 + 1 + 1 + 2 + extensionsLength];
        int offset = 0;
        body[offset++] = 0x03;
        body[offset++] = 0x03;
        offset += 32; // Random
        body[offset++] = 0x00; // Session ID length
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(offset, 2), 4);
        offset += 2;
        body[offset++] = 0x13;
        body[offset++] = 0x01;
        body[offset++] = 0x13;
        body[offset++] = 0x02;
        body[offset++] = 0x01; // Compression methods length
        body[offset++] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(offset, 2), (ushort)extensionsLength);
        offset += 2;

        // Fake post-quantum key_share extension (type 0x0033) preceding SNI.
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(offset, 2), 0x0033);
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(offset + 2, 2), (ushort)keySharePaddingBytes);
        offset += 4 + keySharePaddingBytes;

        // server_name extension (type 0x0000).
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(offset, 2), 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(offset + 2, 2), (ushort)sniPayload.Length);
        offset += 4;
        Buffer.BlockCopy(sniPayload, 0, body, offset, sniPayload.Length);

        byte[] handshake = new byte[4 + body.Length];
        handshake[0] = 0x01;
        handshake[1] = (byte)(body.Length >> 16);
        handshake[2] = (byte)(body.Length >> 8);
        handshake[3] = (byte)(body.Length & 0xFF);
        Buffer.BlockCopy(body, 0, handshake, 4, body.Length);
        return handshake;
    }

    /// <summary>Wraps a TLS handshake payload slice inside one 5-byte TLS Handshake record header.</summary>
    /// <param name="handshakeFragment">Handshake bytes placed inside the record body.</param>
    /// <param name="minorVersion">TLS legacy record minor version byte (<c>0x01</c> or <c>0x03</c>).</param>
    /// <returns>Complete TLS Handshake record bytes.</returns>
    static byte[] WrapTlsRecord(ReadOnlySpan<byte> handshakeFragment, byte minorVersion)
    {
        byte[] record = new byte[5 + handshakeFragment.Length];
        record[0] = 0x16;
        record[1] = 0x03;
        record[2] = minorVersion;
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3, 2), (ushort)handshakeFragment.Length);
        handshakeFragment.CopyTo(record.AsSpan(5));
        return record;
    }

    /// <summary>Reads exactly <paramref name="count"/> bytes from <paramref name="stream"/> or throws on premature EOF.</summary>
    /// <param name="stream">Source network stream.</param>
    /// <param name="count">Exact byte count to read.</param>
    /// <param name="token">Cancellation token.</param>
    /// <returns>Buffer containing the exact bytes read.</returns>
    static async Task<byte[]> ReadExactAsync(NetworkStream stream, int count, CancellationToken token)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), token);
            if (read <= 0)
            {
                throw new EndOfStreamException($"Expected {count} bytes but stream closed after {offset}.");
            }

            offset += read;
        }

        return buffer;
    }

    /// <summary>Waits until <paramref name="stream"/> closes cleanly or resets remotely.</summary>
    /// <param name="stream">Network stream expected to be terminated by the peer.</param>
    /// <param name="token">Cancellation token bounding the wait.</param>
    /// <returns><c>true</c> when EOF or socket close/reset was observed; otherwise <c>false</c>.</returns>
    static async Task<bool> WaitForRemoteCloseAsync(NetworkStream stream, CancellationToken token)
    {
        byte[] probe = new byte[64];
        try
        {
            int read = await stream.ReadAsync(probe, token);
            return read == 0;
        }
        catch (Exception exception) when (exception is IOException or SocketException)
        {
            return true;
        }
    }

    /// <summary>Sends a single UDP DNS query to a loopback listener port and awaits its wire reply.</summary>
    /// <param name="port">Loopback UDP DNS port.</param>
    /// <param name="domain">Queried domain name.</param>
    /// <param name="qtype">Numeric DNS query type.</param>
    /// <param name="transactionId">16-bit DNS transaction ID written into the query header.</param>
    /// <param name="token">Cancellation token.</param>
    /// <returns>Raw DNS wire reply bytes.</returns>
    static async Task<byte[]> SendUdpDnsQueryAsync(int port, string domain, ushort qtype, ushort transactionId, CancellationToken token)
    {
        byte[] query = EncryptedDns.BuildWireQuery(domain, qtype);
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(0, 2), transactionId);
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        await udp.SendAsync(query, new IPEndPoint(IPAddress.Loopback, port), token);
        UdpReceiveResult received = await udp.ReceiveAsync(token);
        return received.Buffer;
    }

    /// <summary>Validates transaction ID, QR flag, expected RCODE, and zero answer count on a DNS wire reply.</summary>
    /// <param name="reply">Raw DNS wire reply bytes.</param>
    /// <param name="expectedTransactionId">Expected echoed 16-bit transaction ID.</param>
    /// <param name="expectedRcode">Expected DNS RCODE (<c>0</c> = NOERROR, <c>3</c> = NXDOMAIN).</param>
    /// <returns><c>true</c> when all header fields match; otherwise <c>false</c>.</returns>
    static bool IsEmptyDnsReply(ReadOnlySpan<byte> reply, ushort expectedTransactionId, int expectedRcode) =>
        reply.Length >= 12 &&
        BinaryPrimitives.ReadUInt16BigEndian(reply[..2]) == expectedTransactionId &&
        (reply[2] & 0x80) != 0 &&
        (reply[3] & 0x0F) == expectedRcode &&
        BinaryPrimitives.ReadUInt16BigEndian(reply.Slice(6, 2)) == 0;

    /// <summary>Sends a raw HTTP/1.1 loopback request with exact caller-supplied headers for security checks.</summary>
    /// <param name="port">Loopback TCP port of <see cref="ExtensionBridgeServer"/>.</param>
    /// <param name="method">HTTP verb (<c>GET</c> or <c>POST</c>).</param>
    /// <param name="target">Request path and optional query string.</param>
    /// <param name="hostHeader">Exact <c>Host</c> header value to send.</param>
    /// <param name="originHeader">Optional <c>Origin</c> header value.</param>
    /// <param name="token">Optional <c>X-TorVpn-Token</c> header value.</param>
    /// <param name="body">Optional UTF-8 JSON request body.</param>
    /// <returns>Parsed HTTP status code, headers, and response body.</returns>
    static async Task<RawHttpResponse> SendRawHttpAsync(
        int port,
        string method,
        string target,
        string hostHeader,
        string? originHeader,
        string? token,
        string? body)
    {
        byte[] bodyBytes = body is null ? [] : Encoding.UTF8.GetBytes(body);
        var builder = new StringBuilder();
        builder.Append($"{method} {target} HTTP/1.1\r\nHost: {hostHeader}\r\nConnection: close\r\n");
        if (originHeader is not null)
        {
            builder.Append($"Origin: {originHeader}\r\n");
        }

        if (token is not null)
        {
            builder.Append($"X-TorVpn-Token: {token}\r\n");
        }

        if (bodyBytes.Length > 0)
        {
            builder.Append("Content-Type: application/json\r\n");
            builder.Append($"Content-Length: {bodyBytes.Length}\r\n");
        }

        builder.Append("\r\n");

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using NetworkStream stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(builder.ToString()));
        if (bodyBytes.Length > 0)
        {
            await stream.WriteAsync(bodyBytes);
        }

        await stream.FlushAsync();

        using var responseBuffer = new MemoryStream();
        byte[] chunk = new byte[1024];
        while (true)
        {
            int read = await stream.ReadAsync(chunk);
            if (read <= 0)
            {
                break;
            }

            responseBuffer.Write(chunk, 0, read);
        }

        byte[] raw = responseBuffer.ToArray();
        int separator = raw.AsSpan().IndexOf("\r\n\r\n"u8);
        Check(separator >= 0, $"HTTP response from {method} {target} contains header terminator");

        string headerText = Encoding.ASCII.GetString(raw, 0, separator);
        string[] lines = headerText.Split("\r\n", StringSplitOptions.None);
        string[] statusParts = lines[0].Split(' ');
        int statusCode = int.Parse(statusParts[1]);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int index = 1; index < lines.Length; index++)
        {
            int colon = lines[index].IndexOf(':');
            if (colon > 0)
            {
                headers[lines[index][..colon].Trim()] = lines[index][(colon + 1)..].Trim();
            }
        }

        string responseBody = Encoding.UTF8.GetString(raw, separator + 4, raw.Length - separator - 4);
        return new RawHttpResponse(statusCode, headers, responseBody);
    }

    /// <summary>Locates <c>sing-box.exe</c> either alongside the executable or under the repository's <c>AppData\Tools</c> folder.</summary>
    /// <returns>Resolved executable path when found; otherwise <c>null</c>.</returns>
    static string? FindRepoSingBox()
    {
        if (File.Exists(AppPaths.BundledSingBoxExe))
        {
            return AppPaths.BundledSingBoxExe;
        }

        string relativePath = Path.Combine("AppData", "Tools", "sing-box", "sing-box.exe");
        foreach (string start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
        {
            for (DirectoryInfo? directory = new(start); directory is not null; directory = directory.Parent)
            {
                string candidate = Path.Combine(directory.FullName, relativePath);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    /// <summary>Runs <c>sing-box check -c</c> with a bounded timeout and asserts exit code 0.</summary>
    /// <param name="singBoxExe">Path to <c>sing-box.exe</c>.</param>
    /// <param name="configPath">Generated JSON configuration path to validate.</param>
    /// <param name="description">Assertion description reported on failure.</param>
    static void VerifySingBoxConfig(string singBoxExe, string configPath, string description)
    {
        using Process process = Process.Start(new ProcessStartInfo
        {
            FileName = singBoxExe,
            ArgumentList = { "check", "-c", configPath },
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true
        }) ?? throw new InvalidOperationException($"Failed to start {singBoxExe}.");
        string errorOutput = process.StandardError.ReadToEnd();
        if (!process.WaitForExit(10000))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"sing-box check timed out for {configPath}.");
        }

        Check(process.ExitCode == 0, $"{description} ({errorOutput.Trim()})");
    }

    /// <summary>Throws <see cref="InvalidOperationException"/> when <paramref name="condition"/> is <c>false</c>.</summary>
    /// <param name="condition">Boolean assertion result.</param>
    /// <param name="description">Failure message identifying the violated contract.</param>
    static void Check(bool condition, string description)
    {
        if (!condition)
        {
            throw new InvalidOperationException($"Verification failed: {description}");
        }
    }

    /// <summary>Parsed HTTP/1.1 loopback response used for extension-bridge checks.</summary>
    /// <param name="StatusCode">Numeric HTTP response status code.</param>
    /// <param name="Headers">Case-insensitive response headers dictionary.</param>
    /// <param name="Body">Decoded UTF-8 response body.</param>
    sealed record RawHttpResponse(int StatusCode, Dictionary<string, string> Headers, string Body);

    /// <summary>Minimal loopback SOCKS5 echo server standing in for Tor or <c>direct-bridge-in</c>.</summary>
    /// <param name="expectedUser">Optional RFC 1929 username required from clients; <c>null</c> selects no-auth mode.</param>
    /// <param name="expectedPassword">Optional RFC 1929 password required from clients.</param>
    sealed class DummySocksServer(string? expectedUser, string? expectedPassword) : IAsyncDisposable
    {
        readonly byte[]? ExpectedUserBytes = expectedUser is null ? null : Encoding.UTF8.GetBytes(expectedUser);
        readonly byte[]? ExpectedPassBytes = expectedPassword is null ? null : Encoding.UTF8.GetBytes(expectedPassword);
        readonly ConcurrentDictionary<string, int> SeenHosts = new(StringComparer.OrdinalIgnoreCase);
        readonly CancellationTokenSource Shutdown = new();

        TcpListener? Listener;
        Task? AcceptTask;

        /// <summary>Bound loopback TCP port.</summary>
        public int Port { get; private set; }

        /// <summary>Starts listening on <paramref name="port"/> (<c>0</c> = ephemeral).</summary>
        /// <param name="port">Loopback TCP port to bind, or <c>0</c> for an ephemeral port.</param>
        public void Start(int port)
        {
            var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Listener = listener;
            AcceptTask = Task.Run(() => AcceptLoopAsync(listener, Shutdown.Token));
        }

        /// <summary>Returns the number of accepted <c>CONNECT</c> requests targeting <paramref name="host"/>.</summary>
        /// <param name="host">Normalized hostname or IP target to count.</param>
        /// <returns>Number of matching <c>CONNECT</c> requests observed.</returns>
        public int CountFor(string host) => SeenHosts.GetValueOrDefault(host);

        /// <summary>Checks whether any <c>CONNECT</c> request targeted <paramref name="host"/>.</summary>
        /// <param name="host">Normalized hostname or IP target to query.</param>
        /// <returns><c>true</c> when at least one matching request was observed; otherwise <c>false</c>.</returns>
        public bool SawHost(string host) => SeenHosts.ContainsKey(host);

        /// <summary>Stops the dummy listener and awaits shutdown.</summary>
        /// <returns>Task completing once the accept loop stops.</returns>
        public async ValueTask DisposeAsync()
        {
            try { await Shutdown.CancelAsync(); } catch { }
            try { Listener?.Stop(); } catch { }
            if (AcceptTask is not null)
            {
                try { await AcceptTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            }

            Shutdown.Dispose();
        }

        /// <summary>Accepts incoming SOCKS5 clients until cancelled.</summary>
        /// <param name="listener">Active TCP listener.</param>
        /// <param name="token">Cancellation token.</param>
        /// <returns>Task completing when the accept loop exits.</returns>
        async Task AcceptLoopAsync(TcpListener listener, CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(token); }
                catch (Exception exception) when (token.IsCancellationRequested || exception is ObjectDisposedException or SocketException) { break; }
                _ = Task.Run(() => HandleClientAsync(client, token), token);
            }
        }

        /// <summary>Handles optional RFC 1929 auth, records the requested host, replies success, and echoes payload bytes.</summary>
        /// <param name="client">Accepted TCP client socket.</param>
        /// <param name="token">Cancellation token.</param>
        /// <returns>Task completing when the client disconnects or shuts down.</returns>
        async Task HandleClientAsync(TcpClient client, CancellationToken token)
        {
            try
            {
                using (client)
                using (NetworkStream stream = client.GetStream())
                {
                    if (ExpectedUserBytes is not null && ExpectedPassBytes is not null)
                    {
                        if (!await Socks5Protocol.AuthenticateServerAsync(stream, ExpectedUserBytes, ExpectedPassBytes, token))
                        {
                            return;
                        }
                    }
                    else
                    {
                        byte[] greeting = await ReadExactAsync(stream, 2, token);
                        if (greeting[0] != 0x05)
                        {
                            return;
                        }

                        if (greeting[1] > 0)
                        {
                            _ = await ReadExactAsync(stream, greeting[1], token);
                        }

                        await stream.WriteAsync(new byte[] { 0x05, 0x00 }, token);
                    }

                    (bool valid, string? domain, string? ip, _) = await Socks5Protocol.ReadConnectRequestAsync(stream, token);
                    await Socks5Protocol.WriteConnectReplyAsync(stream, valid, token);
                    if (!valid)
                    {
                        return;
                    }

                    string? target = domain ?? ip;
                    if (!string.IsNullOrWhiteSpace(target))
                    {
                        SeenHosts.AddOrUpdate(target, 1, static (_, count) => count + 1);
                    }

                    byte[] buffer = new byte[4096];
                    while (!token.IsCancellationRequested)
                    {
                        int read = await stream.ReadAsync(buffer, token);
                        if (read <= 0)
                        {
                            break;
                        }

                        await stream.WriteAsync(buffer.AsMemory(0, read), token);
                        await stream.FlushAsync(token);
                    }
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException or EndOfStreamException)
            {
                // Expected close on disconnect or live policy eviction.
            }
        }
    }

    #endregion
}
