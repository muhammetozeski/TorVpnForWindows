using System.Collections.Immutable;
using System.Text.Json;
using System.Text.RegularExpressions;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Verification;

/// <summary>Exercises the real application contracts without changing its implementation for tests.</summary>
internal static class Program
{
    /// <summary>Uses explicitly isolated storage supplied by the caller.</summary>
    static int Main(string[] arguments)
    {
        try
        {
            bool settingsOnly = arguments.Length == 2 && arguments[1] == "--settings-only";
            if (arguments.Length != 1 && !settingsOnly) throw new ArgumentException("Supply an empty, disposable fixture directory; optionally --settings-only.");
            string folder = Path.GetFullPath(arguments[0]);
            if (!Directory.Exists(folder) || Directory.EnumerateFileSystemEntries(folder).Any())
                throw new ArgumentException("The fixture directory must already exist and be empty.");
            Profiles(folder);
            SparseAndAdvancedSettings(folder);
            if (settingsOnly) { Console.WriteLine("Settings verification passed."); return 0; }
            Routing(folder);
            Bridges();
            Paths(folder);
            ConnectivityGuard(folder);
            Check(ControlCases.RunAsync(Path.Combine(folder, "control")).GetAwaiter().GetResult() == 0, "Control protocol and entry-address cases");
            Console.WriteLine("All verification cases passed.");
            return 0;
        }
        catch (Exception exception) { Console.Error.WriteLine(exception); return 1; }
    }

    /// <summary>Checks single-source preferences, identity, protection, migration and failure atomicity.</summary>
    static void Profiles(string folder)
    {
        string file = Path.Combine(folder, "settings.json");
        var settings = AppSettings.Load(file);
        Check(settings.Profiles.Count == 2 && settings.ActiveProfileName == "Profile 1", "First start includes protected Default and selects Profile 1");
        settings.Set(SettingDefinitions.Mtu, 1300);
        Check(ReferenceEquals(settings.Values, settings.CurrentProfile.Settings), "Live preferences are the selected profile, not a second copy");
        settings.Set(SettingDefinitions.CustomBridges, ["obfs4 192.0.2.1:443 example-cert"]);
        settings.RenameActiveProfile("Work");
        var work = settings.Values;
        settings.CreateProfile();
        settings.RenameActiveProfile("work");
        Check(settings.ActiveProfileName == "work 2", "Names are unique without regard to case");
        settings.Set(SettingDefinitions.Mtu, 1500);
        settings.SelectProfile("WORK");
        Check(settings.Values == work && settings.Values.Mtu == 1300, "Selection by actual name keeps independent values");
        Check(!settings.SelectProfile("profile-1"), "Legacy IDs are not an alternate public identity");
        settings.SelectProfile(AppSettings.DefaultProfileName);
        bool rejected = false;
        try { settings.Set(SettingDefinitions.Mtu, 1100); } catch (InvalidOperationException) { rejected = true; }
        Check(rejected && settings.Values.Mtu == SettingDefinitions.Defaults.Mtu, "The owner rejects edits to Default");
        settings.SelectProfile("Work");
        settings.ResetSetting(SettingDefinitions.Mtu);
        Check(settings.Values.Mtu == 1420 && settings.Values.CustomBridges.Length == 1, "Reset preserves unrelated personal bridge data");
        using (var document = JsonDocument.Parse(File.ReadAllText(file)))
        {
            Check(document.RootElement.EnumerateObject().Select(property => property.Name).Order().SequenceEqual(new[] { "Profiles", "SelectedProfileName" }), "Stored document contains only profiles and selected name");
            Check(!document.RootElement.GetProperty("Profiles")[0].TryGetProperty("Id", out _), "Profiles do not serialize redundant IDs");
        }
        var persisted = AppSettings.Load(file);
        Check(persisted.ActiveProfileName == "Work" && JsonSerializer.Serialize(persisted.Values) == JsonSerializer.Serialize(settings.Values), "Named profile survives serialization");
        Directory.CreateDirectory(file + ".tmp");
        rejected = false;
        try { settings.SelectProfile("work 2"); } catch (UnauthorizedAccessException) { rejected = true; }
        Check(rejected && settings.ActiveProfileName == "Work" && AppSettings.Load(file).ActiveProfileName == "Work", "Failed selection preserves both memory and saved selection");
        Directory.Delete(file + ".tmp");
        File.WriteAllText(file, """
            {"ActiveProfileId":"second","Mtu":999,"Profiles":[
              {"Id":"default","Name":"Default","Settings":{"Mtu":1200}},
              {"Id":"first","Name":"Work","Settings":{"Mtu":1300}},
              {"Id":"second","Name":"work","Settings":{"Mtu":1310}},
              {"Id":"third","Name":"Work 2","Settings":{"Mtu":1320}}]}
            """);
        var migrated = AppSettings.Load(file);
        Check(migrated.ActiveProfileName == "work 3" && migrated.Values.Mtu == 1310, "Legacy selection migrates by name without stealing another existing name");
        Check(migrated.Profiles.Select(profile => profile.Name).SequenceEqual(new[] { "Default", "Work", "work 3", "Work 2" }), "Migration retains every named profile and discards only the obsolete default copy");
        migrated.Save();
        Check(Directory.GetFiles(folder, "settings.json*").SequenceEqual([file]), "Repeated saves retain only the settings document");
        File.WriteAllText(file, "invalid");
        rejected = false;
        try { AppSettings.Load(file); } catch (JsonException) { rejected = true; }
        Check(rejected && File.ReadAllText(file) == "invalid" && Directory.GetFiles(folder, "settings.json*").SequenceEqual([file]),
            "Invalid settings are reported without creating copies or changing the original");
        string recoveryFile = Path.Combine(folder, "session", "recovery-settings.json");
        var recoveryFallback = AppSettings.CreateRecoveryFallback(recoveryFile);
        recoveryFallback.Set(SettingDefinitions.Mtu, 1360);
        Check(File.ReadAllText(file) == "invalid" && File.Exists(recoveryFile) && recoveryFallback.Values.Mtu == 1360,
            "Isolated startup recovery fallback allows session edits without overwriting corrupt UserData settings.json");

        Check(migrated.SelectProfile("  Work  ") && migrated.ActiveProfileName == "Work",
            "SelectProfile trims surrounding whitespace");
        migrated.Set(SettingDefinitions.ExitCountry, "12");
        Check(migrated.Values.ExitCountry is null, "Non-alphabetic two-character ExitCountry codes are rejected");
        migrated.Set(SettingDefinitions.ExitCountry, "NL");
        Check(migrated.Values.ExitCountry == "nl", "Valid ISO ExitCountry codes normalize to lowercase");
        migrated.Set(SettingDefinitions.ExitCountry, null);

        int atomicEvents = 0;
        SettingsEffect atomicEffect = SettingsEffect.None;
        void CountAtomic(SettingsEffect e) { atomicEvents++; atomicEffect |= e; }
        migrated.Set(SettingDefinitions.BridgeMode, BridgeMode.Obfs4);
        migrated.Changed += CountAtomic;
        migrated.SetCustomBridgesAndMode(["Bridge webtunnel 192.0.2.3:1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example/p"], activateCustomMode: true);
        migrated.Changed -= CountAtomic;
        Check(atomicEvents == 1 && atomicEffect == SettingsEffect.Connection && migrated.Values.BridgeMode == BridgeMode.Custom,
            "SetCustomBridgesAndMode commits bridge lines and Custom mode in a single atomic transaction");
        migrated.Set(SettingDefinitions.BridgeMode, BridgeMode.None);
        SettingsEffect effect = SettingsEffect.None;
        migrated.Changed += value => effect = value;
        migrated.Set(SettingDefinitions.Language, "en");
        Check(effect == SettingsEffect.Language, "Language effect is defined in the setting, not an editor");
        migrated.Set(SettingDefinitions.KillSwitch, false);
        Check(effect == SettingsEffect.Connection, "Connection effect follows the same typed definition");

        effect = SettingsEffect.None;
        migrated.Set(SettingDefinitions.BridgeFallbacks, BridgeFallbacks.Default);
        Check(effect == SettingsEffect.None, "Editing bridge fallback timers does not force an active session to tear down");

        // Equal CustomBridges across separately deserialized profiles must not emit spurious Connection effects.
        migrated.SelectProfile("Work");
        migrated.Set(SettingDefinitions.Mtu, 1320);
        migrated.Set(SettingDefinitions.KillSwitch, true);
        migrated.Set(SettingDefinitions.Language, "system");
        migrated.Set(SettingDefinitions.CustomBridges, ["obfs4 192.0.2.9:443 example"]);
        migrated.SelectProfile("Work 2");
        migrated.Set(SettingDefinitions.Mtu, 1320);
        migrated.Set(SettingDefinitions.KillSwitch, true);
        migrated.Set(SettingDefinitions.Language, "system");
        migrated.Set(SettingDefinitions.CustomBridges, ["obfs4 192.0.2.9:443 example"]);
        var reloadedForBridgeEq = AppSettings.Load(file);
        reloadedForBridgeEq.SelectProfile("Work");
        reloadedForBridgeEq.Set(SettingDefinitions.AutoConnect, true);
        SettingsEffect profileSwitchEffect = SettingsEffect.All;
        reloadedForBridgeEq.Changed += value => profileSwitchEffect = value;
        reloadedForBridgeEq.SelectProfile("Work 2");
        Check(profileSwitchEffect == SettingsEffect.None,
            "Switching between deserialized profiles with identical CustomBridges emits no false Connection reconnect");
    }

    /// <summary>Checks sparse default-omitting JSON persistence, [ShowInUI] reflection discovery, live static synchronization across profiles, and reset removal.</summary>
    static void SparseAndAdvancedSettings(string folder)
    {
        var entries = ShowInUIRegistry.Entries;
        Check(entries.Count >= 65, $"[ShowInUI] reflection discovers all {entries.Count} central settings across classes");
        Check(entries.All(e => !string.IsNullOrWhiteSpace(e.DisplayTitle) && e.DisplayTitle != e.FallbackTitle),
            "Every [ShowInUI] entry resolves an explicit localized Turkish label");

        using (var enStream = typeof(App).Assembly.GetManifestResourceStream("TorVpnForWindows.lang.en.xml")!)
        {
            var enDoc = System.Xml.Linq.XDocument.Load(enStream);
            var enNames = enDoc.Root!.Elements("s")
                .Select(x => x.Attribute("name")?.Value ?? string.Empty)
                .ToHashSet(StringComparer.Ordinal);
            Check(entries.All(e => enNames.Contains("Adv" + e.TypeName + e.MemberName)),
                "Every [ShowInUI] entry has a matching English translation in lang.en.xml");
        }

        string file = Path.Combine(folder, "sparse-settings.json");
        var settings = AppSettings.Load(file);
        settings.Save();

        using (var initialDoc = JsonDocument.Parse(File.ReadAllText(file)))
        {
            var profileSettings = initialDoc.RootElement.GetProperty("Profiles")[0].GetProperty("Settings");
            Check(!profileSettings.EnumerateObject().Any(),
                "Untouched profile serializes an empty Settings object with zero default bloat");
        }

        // Non-default boolean whose default is true (KillSwitch = true -> false) must be written,
        // and removed again once restored to true.
        settings.Set(SettingDefinitions.KillSwitch, false);
        using (var ksOffDoc = JsonDocument.Parse(File.ReadAllText(file)))
        {
            var profileSettings = ksOffDoc.RootElement.GetProperty("Profiles")[0].GetProperty("Settings");
            Check(profileSettings.TryGetProperty("KillSwitch", out var ksProp) && !ksProp.GetBoolean() &&
                  profileSettings.EnumerateObject().Count() == 1,
                "Sparse JSON writes only the single non-default preference (KillSwitch=false)");
        }

        settings.Set(SettingDefinitions.KillSwitch, true);
        using (var ksRestoredDoc = JsonDocument.Parse(File.ReadAllText(file)))
        {
            var profileSettings = ksRestoredDoc.RootElement.GetProperty("Profiles")[0].GetProperty("Settings");
            Check(!profileSettings.TryGetProperty("KillSwitch", out _),
                "Restoring a preference to its compiled default deletes it from settings.json");
        }

        var settleEntry = ShowInUIRegistry.Find("NetworkWatcher.SettleTime")!;
        var asyncDelayEntry = ShowInUIRegistry.Find("Resilience.AsyncRetryDelay")!;
        var cacheLifeEntry = ShowInUIRegistry.Find("BridgeProvider.CacheLifetime")!;
        var backoffEntry = ShowInUIRegistry.Find("VpnService.RetryBackoffSeconds")!;
        var tunIpv4Entry = ShowInUIRegistry.Find("SingBoxConfigBuilder.TunIpv4")!;

        SettingsEffect observedEffect = SettingsEffect.None;
        settings.Changed += e => observedEffect = e;

        // TimeSpan (seconds, milliseconds, days) + double[] + connection-effect string:
        Check(settleEntry.TryParseInput("7.5", out var settleParsed), "TimeSpan seconds entry parses float seconds");
        settings.SetAdvanced(settleEntry, settleParsed);
        Check(NetworkWatcher.SettleTime == TimeSpan.FromSeconds(7.5) && observedEffect == SettingsEffect.None,
            "[ShowInUI] updates live static TimeSpan (seconds) immediately without unnecessary connection restart");

        Check(asyncDelayEntry.TryParseInput("450", out var msParsed), "TimeSpan FromMilliseconds entry parses milliseconds");
        settings.SetAdvanced(asyncDelayEntry, msParsed);
        Check((TimeSpan)asyncDelayEntry.GetLiveValue() == TimeSpan.FromMilliseconds(450) &&
              BridgeProvider.CacheLifetime == TimeSpan.FromDays(3),
            "[ShowInUI] FromMilliseconds updates live TimeSpan while unchanged entries keep compiled defaults");

        Check(cacheLifeEntry.TryParseInput("5", out var daysParsed), "TimeSpan FromDays entry parses days");
        settings.SetAdvanced(cacheLifeEntry, daysParsed);
        Check(BridgeProvider.CacheLifetime == TimeSpan.FromDays(5), "[ShowInUI] FromDays updates live TimeSpan in days");

        Check(backoffEntry.TryParseInput("1, 3, 9", out var backoffParsed), "Array [ShowInUI] entry parses comma-separated numbers");
        settings.SetAdvanced(backoffEntry, backoffParsed);
        Check(VpnService.RetryBackoffSeconds.SequenceEqual([1d, 3d, 9d]), "[ShowInUI] updates live static array");

        observedEffect = SettingsEffect.None;
        settings.SetAdvanced(tunIpv4Entry, "172.19.0.5/30");
        Check(SingBoxConfigBuilder.TunIpv4 == "172.19.0.5/30" && observedEffect == SettingsEffect.Connection,
            "[ShowInUI] entry with Connection effect signals connection refresh");

        using (var advDoc = JsonDocument.Parse(File.ReadAllText(file)))
        {
            var advObj = advDoc.RootElement.GetProperty("Profiles")[0].GetProperty("Settings").GetProperty("Advanced");
            Check(advObj.GetProperty("NetworkWatcher.SettleTime").GetDouble() == 7.5 &&
                  advObj.GetProperty("Resilience.AsyncRetryDelay").GetDouble() == 450 &&
                  advObj.GetProperty("BridgeProvider.CacheLifetime").GetDouble() == 5 &&
                  advObj.GetProperty("SingBoxConfigBuilder.TunIpv4").GetString() == "172.19.0.5/30" &&
                  advObj.EnumerateObject().Count() == 5,
                "Sparse Advanced JSON stores only overridden keys in their declared units");
        }

        // Setting an overridden [ShowInUI] value back to its code default (3 s) must delete the key from JSON.
        settings.SetAdvanced(settleEntry, TimeSpan.FromSeconds(3));
        using (var afterDefaultSetDoc = JsonDocument.Parse(File.ReadAllText(file)))
        {
            var advObj = afterDefaultSetDoc.RootElement.GetProperty("Profiles")[0].GetProperty("Settings").GetProperty("Advanced");
            Check(!advObj.TryGetProperty("NetworkWatcher.SettleTime", out _) && NetworkWatcher.SettleTime == TimeSpan.FromSeconds(3),
                "Assigning the compiled default value removes the key from Advanced JSON");
        }

        // Switching to a fresh profile or Default must isolate static fields back to compiled defaults,
        // and switching back to Profile 1 must re-apply Profile 1's overrides!
        settings.CreateProfile();
        Check(BridgeProvider.CacheLifetime == TimeSpan.FromDays(3) &&
              SingBoxConfigBuilder.TunIpv4 == "172.19.0.1/30" &&
              VpnService.RetryBackoffSeconds.SequenceEqual([2d, 5d, 10d, 20d, 30d]),
            "Switching to a clean profile restores live [ShowInUI] static fields to compiled defaults");

        settings.SelectProfile("Profile 1");
        var reloaded = AppSettings.Load(file);
        Check(reloaded.ActiveProfileName == "Profile 1" &&
              BridgeProvider.CacheLifetime == TimeSpan.FromDays(5) &&
              SingBoxConfigBuilder.TunIpv4 == "172.19.0.5/30" &&
              VpnService.RetryBackoffSeconds.SequenceEqual([1d, 3d, 9d]),
            "Reloading from disk restores active profile's [ShowInUI] overrides into live static fields");

        reloaded.ResetAllAdvanced();
        using (var clearedDoc = JsonDocument.Parse(File.ReadAllText(file)))
        {
            var profileSettings = clearedDoc.RootElement.GetProperty("Profiles")[0].GetProperty("Settings");
            Check(!profileSettings.TryGetProperty("Advanced", out _) &&
                  BridgeProvider.CacheLifetime == TimeSpan.FromDays(3) &&
                  SingBoxConfigBuilder.TunIpv4 == "172.19.0.1/30" &&
                  VpnService.RetryBackoffSeconds.SequenceEqual([2d, 5d, 10d, 20d, 30d]),
                "ResetAllAdvanced restores every live static field and omits the Advanced block from settings.json");
        }

        var attemptTimeoutEntry = ShowInUIRegistry.Find("Resilience.DefaultAttemptTimeout")!;
        var clampedMinTimeout = (TimeSpan)attemptTimeoutEntry.NormalizeObject(TimeSpan.FromSeconds(-5));
        using var hugeJson = JsonDocument.Parse("1e100");
        var parsedHuge = attemptTimeoutEntry.TryDeserializeJson(hugeJson.RootElement, out var clampedMaxTimeout);
        Check(clampedMinTimeout >= TimeSpan.FromSeconds(1) &&
              parsedHuge && (TimeSpan)clampedMaxTimeout <= TimeSpan.FromDays(365),
            "[ShowInUI] out-of-range TimeSpan normalization honours Attribute.Min/Max without overflow or TimeSpan.Zero");
    }

    /// <summary>Checks exact image permissions, Conflux suppression, and encrypted DNS/routing contracts for all list modes.</summary>
    static void Routing(string folder)
    {
        var endpoints = new SessionEndpoints(9250, 9253, 9251);
        var torrc = TorRcBuilder.Build(new SettingsValues(), endpoints, [], "C:\\Tools\\lyrebird.exe");
        Check(torrc.Contains("ConfluxEnabled 0", StringComparison.Ordinal), "torrc disables Conflux to prevent dead-bridge unlinked circuit loops");

        var binaries = new Binaries(new("C:\\Tools\\tor.exe", BinarySource.Bundled, null),
            new("C:\\Tools\\lyrebird.exe", BinarySource.Bundled, null), new("C:\\Tools\\sing-box.exe", BinarySource.Bundled, null));
        string? singBoxExe = FindRepoSingBox();
        foreach (ProgramListMode mode in Enum.GetValues<ProgramListMode>())
        {
            var values = new SettingsValues { TunnelLists = new() { Mode = mode,
                Whitelist = ["C:\\Programs\\browser.exe"], Blacklist = ["C:\\Programs\\direct.exe"] } };
            var policy = new NetworkPolicy(values, binaries);
            Check(policy.InfrastructurePaths.Any(p => p.EndsWith("sing-box.exe", StringComparison.OrdinalIgnoreCase)) &&
                  policy.SingBoxPaths.Any(p => p.EndsWith("sing-box.exe", StringComparison.OrdinalIgnoreCase)) &&
                  !policy.TunnelInfrastructurePaths.Any(p => p.EndsWith("sing-box.exe", StringComparison.OrdinalIgnoreCase)) &&
                  policy.TunnelInfrastructurePaths.Any(p => p.EndsWith("tor.exe", StringComparison.OrdinalIgnoreCase)),
                $"{mode}: WFP infrastructure retains sing-box.exe while TUN direct-out infrastructure excludes sing-box.exe");

            string json = SingBoxConfigBuilder.Build(values, endpoints, policy, ["10.227.120.82"], defaultInterface: "Wi-Fi",
                hasUsableIpv6: true, hasGlobalIpv6: false);
            using var document = JsonDocument.Parse(json);
            Check(!json.Contains("process_name") && json.Contains("process_path_regex"), $"{mode}: routing is based only on exact image locations");
            var routeRules = document.RootElement.GetProperty("route").GetProperty("rules").EnumerateArray().ToArray();
            var selfDropRule = routeRules[0];
            Check(selfDropRule.GetProperty("action").GetString() == "reject" &&
                  selfDropRule.GetProperty("method").GetString() == "drop" &&
                  selfDropRule.GetProperty("process_path_regex").EnumerateArray()
                      .Any(x => Regex.IsMatch("C:\\Tools\\sing-box.exe", x.GetString()!, RegexOptions.CultureInvariant)),
                $"{mode}: first route rule drops any self-routed sing-box.exe packet entering tun-in");
            var multicastDropIndex = Array.FindIndex(routeRules, static r =>
                r.GetProperty("action").GetString() == "reject" &&
                r.TryGetProperty("method", out var m) && m.GetString() == "drop" &&
                r.TryGetProperty("ip_cidr", out var cidrs) &&
                cidrs.EnumerateArray().Select(c => c.GetString()).SequenceEqual(["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"]));
            var hijackDnsIndex = Array.FindIndex(routeRules, static r => r.GetProperty("action").GetString() == "hijack-dns");
            Check(multicastDropIndex == 1 && hijackDnsIndex > multicastDropIndex,
                $"{mode}: multicast and broadcast ranges are dropped BEFORE sniff/hijack-dns so mDNS/LLMNR never leak into DNS");
            Check(!routeRules.Where(r => r.TryGetProperty("outbound", out var ob) && ob.GetString() == "direct-out" && r.TryGetProperty("process_path_regex", out _))
                      .SelectMany(r => r.GetProperty("process_path_regex").EnumerateArray())
                      .Any(x => Regex.IsMatch("C:\\Tools\\sing-box.exe", x.GetString()!, RegexOptions.CultureInvariant)),
                $"{mode}: sing-box.exe never matches a direct-out route rule");
            Check(routeRules.Any(r => r.GetProperty("action").GetString() == "reject" &&
                                      r.TryGetProperty("ip_cidr", out var v6) &&
                                      v6.EnumerateArray().Select(c => c.GetString()).SequenceEqual(["::/0"])),
                $"{mode}: direct IPv6 is rejected when TUN holds ::/0 without physical global IPv6");

            string ipv4OnlyJson = SingBoxConfigBuilder.Build(values with { AllowLan = true }, endpoints, policy, ["10.227.120.82"],
                defaultInterface: "Wi-Fi", hasUsableIpv6: false, hasGlobalIpv6: false);
            using var ipv4Doc = JsonDocument.Parse(ipv4OnlyJson);
            var ipv4Tun = ipv4Doc.RootElement.GetProperty("inbounds")[0];
            Check(ipv4Tun.GetProperty("address").EnumerateArray().Select(a => a.GetString()).SequenceEqual(["172.19.0.1/30"]),
                $"{mode}: TUN omits IPv6 address when no physical gateway adapter has IPv6 bound");
            Check(ipv4Tun.GetProperty("route_exclude_address").EnumerateArray().Any(a => a.GetString() == "ff00::/8"),
                $"{mode}: AllowLan excludes IPv6 multicast ff00::/8 alongside private ranges");

            string dualStackJson = SingBoxConfigBuilder.Build(values, endpoints, policy, ["10.227.120.82"],
                defaultInterface: "Wi-Fi", hasUsableIpv6: true, hasGlobalIpv6: true);
            using var dualDoc = JsonDocument.Parse(dualStackJson);
            Check(!dualDoc.RootElement.GetProperty("route").GetProperty("rules").EnumerateArray()
                      .Any(r => r.GetProperty("action").GetString() == "reject" &&
                                r.TryGetProperty("ip_cidr", out var v6) &&
                                v6.EnumerateArray().Select(c => c.GetString()).SequenceEqual(["::/0"])),
                $"{mode}: direct IPv6 is permitted when physical global IPv6 connectivity is present");

            var dns = document.RootElement.GetProperty("dns");
            Check(dns.GetProperty("final").GetString() == "tor-dns", $"{mode}: default DNS resolver stays inside Tor");
            var servers = dns.GetProperty("servers").EnumerateArray().ToArray();
            var torDns = servers.Single(s => s.GetProperty("tag").GetString() == "tor-dns");
            var onionDns = servers.Single(s => s.GetProperty("tag").GetString() == "onion-dns");
            var directDns = servers.Single(s => s.GetProperty("tag").GetString() == "direct-dns");
            Check(torDns.GetProperty("type").GetString() == "https" &&
                  torDns.GetProperty("detour").GetString() == "tor-out" &&
                  torDns.GetProperty("server").GetString() == "9.9.9.9",
                $"{mode}: tor-dns uses Quad9 encrypted DoH detoured through Tor SOCKS");
            Check(onionDns.GetProperty("type").GetString() == "udp" &&
                  onionDns.GetProperty("server").GetString() == "127.0.0.1" &&
                  onionDns.GetProperty("server_port").GetInt32() == 9253,
                $"{mode}: onion-dns stays on loopback Tor DNSPort");
            Check(directDns.GetProperty("type").GetString() == "https" &&
                  directDns.GetProperty("server").GetString() == "9.9.9.9",
                $"{mode}: direct-dns defaults to Quad9 DoH and never falls back to plaintext gateway UDP 53");
            var firstDnsRule = dns.GetProperty("rules")[0];
            Check(firstDnsRule.GetProperty("server").GetString() == "onion-dns" &&
                  firstDnsRule.GetProperty("domain_suffix").EnumerateArray().Select(x => x.GetString()).SequenceEqual([".onion", ".exit"]),
                $"{mode}: .onion and .exit names route to onion-dns");
            Check(document.RootElement.GetProperty("route").GetProperty("default_interface").GetString() == "Wi-Fi",
                $"{mode}: physical default interface is recorded in route configuration");
            Check(!NetworkPolicy.PathPatterns(policy.InfrastructurePaths).Any(pattern => Regex.IsMatch("C:\\Untrusted\\tor.exe", pattern)), $"{mode}: a copied tor.exe name grants no permission");

            if (singBoxExe is not null)
            {
                foreach (var (variantName, variantJson) in new[] { ("linklocal6", json), ("ipv4only", ipv4OnlyJson), ("dualstack", dualStackJson) })
                {
                    string configPath = Path.Combine(folder, $"sing-box-{mode}-{variantName}.json");
                    File.WriteAllText(configPath, variantJson);
                    using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = singBoxExe,
                        ArgumentList = { "check", "-c", configPath },
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardError = true
                    })!;
                    string err = proc.StandardError.ReadToEnd();
                    proc.WaitForExit(10000);
                    Check(proc.ExitCode == 0, $"{mode} ({variantName}): sing-box check accepted generated configuration ({err.Trim()})");
                }
            }
        }

        // Dynamic TUN subnet collision avoidance (e.g. Hyper-V Default Switch randomly claiming 172.19.0.1/20 at boot):
        Check(!NetworkProbe.TryParseIpv4Cidr("198.18/15", out _, out _, out _, out _) &&
              !NetworkProbe.TryParseIpv4Cidr("172.19.1/30", out _, out _, out _, out _) &&
              !NetworkProbe.IsValidTunIpv4HostCidr("172.19.0.0/30", out _, out _, out _, out _) &&
              !NetworkProbe.IsValidTunIpv4HostCidr("172.19.0.3/30", out _, out _, out _, out _) &&
              !NetworkProbe.IsValidTunIpv4HostCidr("169.254.1.1/30", out _, out _, out _, out _) &&
              !NetworkProbe.IsValidOnionMapRange("10.0.0.0/15", out _, out _, out _),
            "Strict CIDR validators reject inet_aton shorthand, /30 network/broadcast addresses, link-local TUNs, and RFC 1918 OnionMapRanges");
        Check(NetworkProbe.TrySplitHostPort("[2001:db8::42]:8443", out var splitV6Host, out var splitV6Port) &&
              splitV6Host == "2001:db8::42" && splitV6Port == 8443 &&
              NetworkProbe.TrySplitHostPort("bridge.example.com:443", out var splitDnsHost, out var splitDnsPort) &&
              splitDnsHost == "bridge.example.com" && splitDnsPort == 443 &&
              !NetworkProbe.TrySplitHostPort("2001:db8::42", out _, out _),
            "Centralized NetworkProbe.TrySplitHostPort parses bracketed IPv6 and host:port while rejecting unbracketed IPv6");
        Check(NetworkProbe.TryParseIpv4Cidr("172.19.0.1/20", out _, out _, out var hvStart, out var hvEnd),
            "CIDR parser computes Hyper-V /20 network bounds");
        Check(NetworkProbe.TryParseIpv4Cidr("10.240.137.70/24", out _, out _, out var lanStart, out var lanEnd),
            "CIDR parser computes physical LAN /24 network bounds");
        var nonConflictingOccupied = new[]
        {
            new NetworkProbe.OccupiedIpv4Range(lanStart, lanEnd, "Wi-Fi", "10.240.137.70/24")
        };
        Check(NetworkProbe.SelectConflictFreeTunIpv4Cidr("172.19.0.1/30", occupiedOverride: nonConflictingOccupied) == "172.19.0.1/30",
            "Preferred TUN IPv4 CIDR is preserved when no adapter subnet overlaps it");

        var hyperVConflict = new[]
        {
            new NetworkProbe.OccupiedIpv4Range(lanStart, lanEnd, "Wi-Fi", "10.240.137.70/24"),
            new NetworkProbe.OccupiedIpv4Range(hvStart, hvEnd, "vEthernet (Default Switch)", "172.19.0.1/20")
        };
        string relocated = NetworkProbe.SelectConflictFreeTunIpv4Cidr("172.19.0.1/30", occupiedOverride: hyperVConflict);
        Check(relocated != "172.19.0.1/30" &&
              NetworkProbe.TryParseIpv4Cidr(relocated, out _, out var relPrefix, out var relStart, out var relEnd) &&
              relPrefix == 30 &&
              (relStart > hvEnd || relEnd < hvStart),
            $"Hyper-V 172.19.0.1/20 collision automatically relocates TUN IPv4 to non-overlapping /30 ({relocated})");

        NetworkProbe.TryParseIpv4Cidr("172.16.0.0/12", out _, out _, out var rfc172Start, out var rfc172End);
        NetworkProbe.TryParseIpv4Cidr("10.0.0.0/8", out _, out _, out var rfc10Start, out var rfc10End);
        NetworkProbe.TryParseIpv4Cidr("192.168.0.0/16", out _, out _, out var rfc192Start, out var rfc192End);
        NetworkProbe.TryParseIpv4Cidr("198.18.0.0/15", out _, out _, out var onionRangeStart, out var onionRangeEnd);
        var partialRfc1918 = new[]
        {
            new NetworkProbe.OccupiedIpv4Range(rfc172Start, rfc172End, "Corp172", "172.16.0.0/12"),
            new NetworkProbe.OccupiedIpv4Range(rfc10Start, rfc10End, "Corp10", "10.0.0.0/8"),
            new NetworkProbe.OccupiedIpv4Range(onionRangeStart, onionRangeEnd, "Tor OnionMapRange", "198.18.0.0/15")
        };
        Check(NetworkProbe.SelectConflictFreeTunIpv4Cidr("172.19.0.1/30", occupiedOverride: partialRfc1918) == "192.168.240.1/30",
            "When 172.16/12 and 10/8 are occupied, TUN selects remaining RFC 1918 space (192.168.240.1/30) before CGNAT");

        var saturatedRfc1918 = new[]
        {
            new NetworkProbe.OccupiedIpv4Range(rfc172Start, rfc172End, "Corp172", "172.16.0.0/12"),
            new NetworkProbe.OccupiedIpv4Range(rfc10Start, rfc10End, "Corp10", "10.0.0.0/8"),
            new NetworkProbe.OccupiedIpv4Range(rfc192Start, rfc192End, "Corp192", "192.168.0.0/16"),
            new NetworkProbe.OccupiedIpv4Range(onionRangeStart, onionRangeEnd, "Tor OnionMapRange", "198.18.0.0/15")
        };
        var rejectedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "100.100.240.1/30" };
        string cgnatFallback = NetworkProbe.SelectConflictFreeTunIpv4Cidr("172.19.0.1/30", rejectedCidrs: rejectedSet, occupiedOverride: saturatedRfc1918);
        Check(cgnatFallback.StartsWith("100.", StringComparison.Ordinal) && cgnatFallback != "100.100.240.1/30",
            $"When all RFC 1918 ranges are occupied and a candidate is rejected, TUN falls back cleanly to CGNAT ({cgnatFallback})");

        var liveOccupied = NetworkProbe.GetOccupiedIpv4Subnets("TorVPN");
        string liveSelected = NetworkProbe.SelectConflictFreeTunIpv4Cidr(SingBoxConfigBuilder.TunIpv4, "TorVPN", occupiedOverride: liveOccupied);
        Check(NetworkProbe.TryParseIpv4Cidr(liveSelected, out _, out _, out var liveStart, out var liveEnd) &&
              liveOccupied.All(o => liveStart > o.End || liveEnd < o.Start),
            $"Live host adapter scan selects zero-overlap TUN IPv4 ({liveSelected})");

        // Dynamic OnionMapRange collision avoidance (e.g. WARP/Fake-IP claiming 198.18.0.0/15 or user typing RFC 1918):
        var onionOccupied = new[]
        {
            new NetworkProbe.OccupiedIpv4Range(onionRangeStart, onionRangeEnd, "FakeIPAdapter", "198.18.0.0/15")
        };
        string relocatedOnion = NetworkProbe.SelectConflictFreeOnionMapRange("198.18.0.0/15", occupiedOverride: onionOccupied);
        Check(relocatedOnion != "198.18.0.0/15" &&
              NetworkProbe.TryParseIpv4Cidr(relocatedOnion, out _, out var relOnionPrefix, out var relOnionStart, out var relOnionEnd) &&
              relOnionPrefix <= 16 &&
              (relOnionStart > onionRangeEnd || relOnionEnd < onionRangeStart),
            $"Conflicting 198.18.0.0/15 adapter relocates OnionMapRange to non-RFC1918 /<=16 block ({relocatedOnion})");
        Check(NetworkProbe.SelectConflictFreeOnionMapRange("10.0.0.0/15", occupiedOverride: []) == "198.18.0.0/15" &&
              NetworkProbe.SelectConflictFreeOnionMapRange("224.0.0.0/15", occupiedOverride: []) == "198.18.0.0/15",
            "RFC 1918 and multicast OnionMapRange overrides are rejected so AllowLan and multicast drop rules never affect .onion traffic");

        var lowMtuSettings = new SettingsValues { Mtu = 900 };
        using (var v6MtuDoc = JsonDocument.Parse(SingBoxConfigBuilder.Build(lowMtuSettings, endpoints, new NetworkPolicy(lowMtuSettings, binaries), ["9.9.9.9"], hasUsableIpv6: true, hasGlobalIpv6: true)))
        using (var v4MtuDoc = JsonDocument.Parse(SingBoxConfigBuilder.Build(lowMtuSettings, endpoints, new NetworkPolicy(lowMtuSettings, binaries), ["9.9.9.9"], hasUsableIpv6: false, hasGlobalIpv6: false)))
        {
            Check(v6MtuDoc.RootElement.GetProperty("inbounds")[0].GetProperty("mtu").GetInt32() == 1280 &&
                  v4MtuDoc.RootElement.GetProperty("inbounds")[0].GetProperty("mtu").GetInt32() == 900,
                "SingBoxConfigBuilder enforces RFC 8200 minimum MTU 1280 when IPv6 is enabled on TUN while preserving custom IPv4-only MTU");
        }

        var pathSingBinaries = new Binaries(
            new("C:\\Tools\\tor.exe", BinarySource.Bundled, null),
            new("C:\\Tools\\lyrebird.exe", BinarySource.Bundled, null),
            new("C:\\BadPath\\sing-box.exe", BinarySource.SystemPath, "1.0"));
        pathSingBinaries.RegisterInfrastructurePath("C:\\BadPath\\sing-box.exe");
        var registeredCallbacks = new List<string>();
        pathSingBinaries.InfrastructurePathRegistered = p => registeredCallbacks.Add(p);
        var fallbackSingBinaries = pathSingBinaries.WithBundledSingBoxFallback("C:\\Bundled\\sing-box.exe");
        Check(fallbackSingBinaries.SingBox.Source == BinarySource.Bundled &&
              !fallbackSingBinaries.InfrastructurePaths.Any(p => p.Contains("BadPath", StringComparison.OrdinalIgnoreCase)) &&
              fallbackSingBinaries.InfrastructurePaths.Any(p => p.EndsWith("Bundled\\sing-box.exe", StringComparison.OrdinalIgnoreCase)) &&
              registeredCallbacks.Any(p => p.EndsWith("Bundled\\sing-box.exe", StringComparison.OrdinalIgnoreCase)),
            "WithBundledSingBoxFallback purges faulty PATH sing-box from infrastructure and synchronously notifies WFP permit listeners");
        var customOnionEndpoints = new SessionEndpoints(9250, 9253, 9251, relocatedOnion);
        var relocatedTorRc = TorRcBuilder.Build(new SettingsValues(), customOnionEndpoints, [], "C:\\Tools\\lyrebird.exe");
        Check(relocatedTorRc.Contains($"VirtualAddrNetworkIPv4 {relocatedOnion}", StringComparison.Ordinal),
            "torrc uses session-resolved conflict-free OnionMapRange");

        // Dynamic IPv6 ULA prefix collision avoidance + ULA exclusion from global IPv6 check:
        Check(!NetworkProbe.IsGlobalUnicastIpv6(System.Net.IPAddress.Parse("fd00::1")) &&
              NetworkProbe.IsGlobalUnicastIpv6(System.Net.IPAddress.Parse("2620:fe::fe")),
            "Global IPv6 check excludes fc00::/7 Unique Local Addresses while accepting public IPv6");
        Check(NetworkProbe.TryParseIpv6Cidr("fdfe:dcba:9876::/48", out _, out _, out var ula48Start, out var ula48End),
            "IPv6 CIDR parser computes /48 ULA bounds");
        var occupiedV6 = new[]
        {
            new NetworkProbe.OccupiedIpv6Range(ula48Start, ula48End, "OtherVpnTun", "fdfe:dcba:9876::/48")
        };
        string relocatedV6 = NetworkProbe.SelectConflictFreeTunIpv6Cidr("fdfe:dcba:9876::1/126", occupiedOverride: occupiedV6);
        Check(!relocatedV6.StartsWith("fdfe:dcba:9876:", StringComparison.OrdinalIgnoreCase) &&
              NetworkProbe.TryParseIpv6Cidr(relocatedV6, out _, out var relV6Len, out var relV6Start, out var relV6End) &&
              relV6Len == 126 &&
              (relV6Start > ula48End || relV6End < ula48Start),
            $"Overlapping /48 IPv6 ULA prefix relocates TUN IPv6 to distinct ULA /48 ({relocatedV6})");

        if (singBoxExe is not null)
        {
            var relocatedJson = SingBoxConfigBuilder.Build(
                new SettingsValues { AllowLan = true },
                endpoints,
                new NetworkPolicy(new SettingsValues { AllowLan = true }, binaries),
                ["9.9.9.11"],
                defaultInterface: "Wi-Fi",
                hasUsableIpv6: false,
                hasGlobalIpv6: false,
                tunIpv4Override: relocated,
                interfaceNameOverride: "TorVPN2");
            string relocatedPath = Path.Combine(folder, "sing-box-relocated.json");
            File.WriteAllText(relocatedPath, relocatedJson);
            using var proc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = singBoxExe,
                ArgumentList = { "check", "-c", relocatedPath },
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true
            })!;
            string err = proc.StandardError.ReadToEnd();
            proc.WaitForExit(10000);
            Check(proc.ExitCode == 0, $"sing-box check accepts relocated TUN subnet + fallback adapter configuration ({err.Trim()})");
        }
    }

    /// <summary>Checks bridge fallback rotation, non-leaking bridge-only failover, early dial-failure parsing, and transport stall allowances.</summary>
    static void Bridges()
    {
        Check(EncryptedDns.SelectDirectResolver(["9.9.9.11", "149.112.112.11"]) == "9.9.9.11" &&
              EncryptedDns.SelectTorResolver(["9.9.9.11", "149.112.112.11"]) == "9.9.9.9" &&
              EncryptedDns.SelectDirectResolver(["1.1.1.1"]) == "1.1.1.1" &&
              EncryptedDns.OrderedResolvers(["9.9.9.11"])[0] == "9.9.9.11",
            "Encrypted DNS honours adapter-configured Quad9 ECS (9.9.9.11) directly and uses no-ECS Quad9 (9.9.9.9) inside Tor");

        var query = EncryptedDns.BuildWireQuery("example.com");
        // Synthesize a valid RFC 1035 response echoing the question + 1 compressed-name A answer (93.184.216.34)
        byte[] answerTail = [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34];
        var response = new byte[query.Length + answerTail.Length];
        Buffer.BlockCopy(query, 0, response, 0, query.Length);
        response[2] = 0x81; response[3] = 0x80; response[6] = 0x00; response[7] = 0x01;
        Buffer.BlockCopy(answerTail, 0, response, query.Length, answerTail.Length);
        var parsedIps = EncryptedDns.ParseWireAnswerARecords(response);
        Check(parsedIps.Count == 1 && parsedIps[0].ToString() == "93.184.216.34",
            "RFC 8484 DNS wireformat parser decodes compressed A-record answers");

        var direct = new SettingsValues { BridgeMode = BridgeMode.None };
        Check(BridgeProvider.CandidateModes(direct).SequenceEqual([BridgeMode.None]),
            "Direct mode never switches to bridges implicitly");
        Check(BridgeProvider.ResolveAsync(direct, CancellationToken.None, fallbackAttempt: 3).GetAwaiter().GetResult().Lines.Count == 0,
            "Direct mode stays unbridged across retries");

        var custom = new SettingsValues
        {
            BridgeMode = BridgeMode.Custom,
            CustomBridges = ["webtunnel [2001:db8::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example/path ver=0.0.2"]
        };
        var candidates = BridgeProvider.CandidateModes(custom);
        Check(candidates.SequenceEqual([BridgeMode.Custom, BridgeMode.Obfs4, BridgeMode.Meek, BridgeMode.Snowflake]) &&
              !candidates.Contains(BridgeMode.None),
            "Default custom bridge failover rotates through Obfs4, Meek, and Snowflake without ever falling back to unbridged Tor");

        var attempt0 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 0).GetAwaiter().GetResult();
        var attempt1 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 1).GetAwaiter().GetResult();
        var attempt2 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 2).GetAwaiter().GetResult();
        var attempt3 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 3).GetAwaiter().GetResult();
        var attempt4 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 4).GetAwaiter().GetResult();

        Check(attempt0.EffectiveMode == BridgeMode.Custom && attempt0.Lines.Count == 1 && attempt0.Lines[0].StartsWith("webtunnel ", StringComparison.Ordinal),
            "First attempt uses the user's configured custom bridges");
        Check(attempt1.EffectiveMode == BridgeMode.Obfs4 && attempt1.Lines.All(l => l.StartsWith("obfs4 ", StringComparison.OrdinalIgnoreCase)),
            "Second attempt falls back to Obfs4 bridges by default when custom bridges fail");
        Check(attempt2.EffectiveMode == BridgeMode.Meek && attempt2.Lines.All(l => l.Contains("targets=", StringComparison.Ordinal)),
            "Third attempt falls back to Meek with shuffled mixed fronts");
        Check(attempt3.EffectiveMode == BridgeMode.Snowflake && attempt3.Lines.All(l => l.StartsWith("snowflake ", StringComparison.OrdinalIgnoreCase)),
            "Fourth attempt falls back to Snowflake bridges");
        Check(attempt4.EffectiveMode == BridgeMode.Custom,
            "Full fallback cycle wraps back to re-check the user's primary custom bridges");

        // Selection-specific conditional rule chain: "meek 120s -> obfs4 60s -> restart VPN",
        // while Custom keeps its own independent rule ending in "StaySnowflake" forever.
        var meekRule = new BridgeFallbackRule
        {
            PrimaryTimeoutSeconds = 120,
            Steps = [new BridgeFallbackStep(BridgeMode.Obfs4, TimeoutSeconds: 60, Enabled: true)],
            EndAction = BridgeFallbackEndAction.RestartChain
        };
        var customStayRule = new BridgeFallbackRule
        {
            PrimaryTimeoutSeconds = 30,
            Steps =
            [
                new BridgeFallbackStep(BridgeMode.Meek, TimeoutSeconds: 45, Enabled: true),
                new BridgeFallbackStep(BridgeMode.Snowflake, TimeoutSeconds: 90, Enabled: false)
            ],
            EndAction = BridgeFallbackEndAction.StayObfs4
        };
        var multiFallbacks = BridgeFallbacks.Default
            .WithRule(BridgeMode.Meek, meekRule)
            .WithRule(BridgeMode.Custom, customStayRule);

        var meekPlan = BridgeProvider.BuildPlan(custom with { BridgeMode = BridgeMode.Meek, BridgeFallbacks = multiFallbacks });
        Check(meekPlan.Stages.Count == 2 &&
              meekPlan.Stages[0].Mode == BridgeMode.Meek && meekPlan.Stages[0].Timeout == TimeSpan.FromSeconds(120) &&
              meekPlan.Stages[1].Mode == BridgeMode.Obfs4 && meekPlan.Stages[1].Timeout == TimeSpan.FromSeconds(60) &&
              meekPlan.EndAction == BridgeFallbackEndAction.RestartChain && meekPlan.TerminalStayMode is null,
            "Selection-specific Meek rule ('meek 120s -> obfs4 60s -> restart') executes independently of Custom rules");

        var customPlan = BridgeProvider.BuildPlan(custom with { BridgeFallbacks = multiFallbacks });
        Check(customPlan.Stages.Count == 2 &&
              customPlan.Stages[0].Mode == BridgeMode.Custom && customPlan.Stages[0].Timeout == TimeSpan.FromSeconds(30) &&
              customPlan.Stages[1].Mode == BridgeMode.Meek && customPlan.Stages[1].Timeout == TimeSpan.FromSeconds(45) &&
              customPlan.EndAction == BridgeFallbackEndAction.StayObfs4 &&
              customPlan.TerminalStayMode == BridgeMode.Obfs4,
            "Selection-specific Custom rule honours disabled steps and terminal Stay-Forever mode");

        var obfs4WithoutCustomLines = new SettingsValues { BridgeMode = BridgeMode.Obfs4, CustomBridges = [] };
        Check(BridgeProvider.CandidateModes(obfs4WithoutCustomLines).SequenceEqual([BridgeMode.Obfs4, BridgeMode.Meek, BridgeMode.Snowflake]),
            "Fallback candidate list omits Custom when no custom bridge lines are configured");

        Check(VpnService.StallAllowance(attempt0.Lines) == TimeSpan.FromSeconds(30) &&
              VpnService.StallAllowance(attempt3.Lines) == TimeSpan.FromSeconds(90) &&
              VpnService.StallAllowance(attempt2.Lines) == TimeSpan.FromSeconds(45),
            "Stall allowance follows the active attempt's transport lines rather than the static profile setting");

        Check(TorRunner.TryExtractFailedBridgeKey(
                  "Dec 07 12:05:37.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing bridge.example:443: dial tcp 192.0.2.10:443: connectex: timeout")
              == "bridge.example:443",
            "Lyrebird dial-error parser extracts distinct bridge endpoint");
        Check(TorRunner.TryExtractFailedBridgeKey(
                  "Dec 07 12:26:47.000 [warn] Proxy Client: unable to connect OR connection (handshaking (proxy)) with 45.145.95.6:27015 ID=<none> RSA_ID=C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C")
              == "45.145.95.6:27015",
            "Tor OR proxy failure parser extracts distinct bridge endpoint");

        // Partial bridge DNS failure survival + zero plaintext DNS leak guarantee:
        var partialResolved = new Dictionary<string, System.Net.IPAddress>(StringComparer.OrdinalIgnoreCase)
        {
            ["alive.bridge.example"] = System.Net.IPAddress.Parse("198.51.100.10"),
            ["1098762253.rsc.cdn77.org"] = System.Net.IPAddress.Parse("198.51.100.20"),
            ["www.datapacket.com"] = System.Net.IPAddress.Parse("198.51.100.21"),
            ["stun.telnyx.com"] = System.Net.IPAddress.Parse("198.51.100.22"),
            ["1603026938.rsc.cdn77.org"] = System.Net.IPAddress.Parse("198.51.100.30"),
            ["www.cdn77.com"] = System.Net.IPAddress.Parse("198.51.100.31")
        };
        var mixedBridges = new[]
        {
            "webtunnel [2001:db8::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://dead.bridge.example/secret ver=0.0.2",
            "webtunnel [2001:db8::2]:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://alive.bridge.example/secret ver=0.0.2",
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=dead.front.example,www.datapacket.com ice=stun:dead.stun.example:3478,stun:stun.telnyx.com:3478",
            "meek_lite 192.0.2.20:80 targets=https://1603026938.rsc.cdn77.org|dead.cdn.example+www.cdn77.com utls=HelloRandomizedALPN"
        };
        List<(string Name, System.Net.IPAddress Address)>? writtenHosts = null;
        var (usableBridges, resolvedCount) = BridgeNameResolver.FilterAndWriteResolvedBridges(
            mixedBridges,
            partialResolved,
            entries => { writtenHosts = [.. entries]; return true; });
        Check(usableBridges.Count == 3 &&
              resolvedCount == 6 &&
              writtenHosts is { Count: 6 } &&
              !usableBridges.Any(l => l.Contains("dead.", StringComparison.OrdinalIgnoreCase)) &&
              BridgeNameResolver.HostnamesIn(usableBridges).All(partialResolved.ContainsKey),
            "Single dead custom bridge, front, or STUN domain is stripped while healthy bridges proceed with zero unresolved names");

        // Hosts-file HIPS lock survival for IP-only bridges vs fast-fail HostsFileLockedException for hostname-only stages:
        var (ipOnlySurvived, _) = BridgeNameResolver.FilterAndWriteResolvedBridges(
            [
                "obfs4 198.51.100.50:443 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=example iat-mode=0",
                "webtunnel [2001:db8::2]:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://alive.bridge.example/secret ver=0.0.2"
            ],
            partialResolved,
            _ => false);
        Check(ipOnlySurvived.Count == 1 && ipOnlySurvived[0].StartsWith("obfs4 ", StringComparison.Ordinal),
            "Locked hosts file keeps IP-addressed bridges working without leaking hostname lookups");

        bool hostsLockDetected = false;
        try
        {
            BridgeNameResolver.FilterAndWriteResolvedBridges(
                ["webtunnel [2001:db8::2]:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://alive.bridge.example/secret ver=0.0.2"],
                partialResolved,
                _ => false);
        }
        catch (HostsFileLockedException)
        {
            hostsLockDetected = true;
        }
        Check(hostsLockDetected, "Locked hosts file raises HostsFileLockedException for immediate fallback to IP-based bridges");

        Check(EncryptedDns.NormalizeResolverAddress("https://[2620:fe::fe]/dns-query") == "2620:fe::fe" &&
              EncryptedDns.NormalizeResolverAddress("not-an-ip.example") is null &&
              EncryptedDns.NormalizeResolverAddress("fe80::1%12") is null &&
              EncryptedDns.NormalizeResolverAddress("224.0.0.1") is null &&
              EncryptedDns.FormatUriHost("2620:fe::fe") == "[2620:fe::fe]" &&
              EncryptedDns.SelectDirectResolver(["2620:fe::fe", "9.9.9.11"], allowIpv6: false) == "9.9.9.11",
            "EncryptedDns normalizes IPv6 DoH addresses, rejects zone-ID/link-local/multicast/domain overrides, and keeps IPv4 direct-dns on IPv4-only hosts");

        var servfailPacket = (byte[])response.Clone();
        servfailPacket[3] = 0x82; // RCODE = 2 (SERVFAIL)
        Check(EncryptedDns.ParseWireAnswerRecordsWithRcode(response).Rcode == 0 &&
              EncryptedDns.ParseWireAnswerRecordsWithRcode(servfailPacket).Rcode == 2,
            "DNS wireformat parser distinguishes authoritative NOERROR (0) from SERVFAIL (2) so resolver fallback continues");

        // Leading 'Bridge ' directive stripping + Torrc safety:
        var prefixedCustom = new SettingsValues
        {
            BridgeMode = BridgeMode.Custom,
            CustomBridges = ["Bridge webtunnel 192.0.2.3:1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example/path ver=0.0.2"]
        };
        var resolvedPrefixed = BridgeProvider.ResolveAsync(prefixedCustom, CancellationToken.None).GetAwaiter().GetResult();
        var prefixedTorRc = TorRcBuilder.Build(prefixedCustom, new SessionEndpoints(9250, 9253, 9251), prefixedCustom.CustomBridges, "C:\\Tools\\lyrebird.exe");
        Check(resolvedPrefixed.Lines[0].StartsWith("webtunnel ", StringComparison.Ordinal) &&
              prefixedTorRc.Contains("Bridge webtunnel 192.0.2.3:1", StringComparison.Ordinal) &&
              !prefixedTorRc.Contains("Bridge Bridge ", StringComparison.Ordinal) &&
              VpnService.StallAllowance(["Bridge snowflake 192.0.2.3:80"]) == TimeSpan.FromSeconds(90),
            "Leading 'Bridge ' directives pasted from torrc/Tor Browser are stripped cleanly everywhere");

        // Crack #1: 1 dead WebTunnel bridge emitting BOTH lyrebird dial error AND Tor OR proxy failure
        // (even when sharing placeholder 192.0.2.3:1) must count as 1 failed bridge, never 2, and
        // bracketed IPv6 dial errors + Meek multi-front rotation must be handled accurately:
        Check(TorRunner.TryExtractFailedBridgeKey(
                  "Dec 16 12:00:00.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing [2001:db8::99]:8443: connectex: timeout")
              == "[2001:db8::99]:8443",
            "Lyrebird dial-error parser extracts bracketed IPv6 bridge endpoints");

        var twoWebTunnels = new[]
        {
            "webtunnel 192.0.2.3:1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://dead.bridge.example/secret ver=0.0.2",
            "webtunnel 192.0.2.3:1 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://alive.bridge.example/secret ver=0.0.2"
        };
        var singleDeadLogs = new[]
        {
            "Dec 16 12:00:01.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing dead.bridge.example:443: dial tcp 198.51.100.9:443: connectex: timeout",
            "Dec 16 12:00:01.100 [warn] Proxy Client: unable to connect OR connection (handshaking (proxy)) with 192.0.2.3:1 ID=<none> RSA_ID=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        };
        var failedWebTunnelSet = TorRunner.MatchFailedBridgeIndices(twoWebTunnels, singleDeadLogs);
        Check(failedWebTunnelSet.SetEquals([0]),
            "One dead WebTunnel bridge logging both lyrebird dial error and Tor OR failure counts as 1 failed bridge (index 0), never aborting healthy sibling");

        var meekMixedLines = MeekFronts.ApplyTo(
            ["meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net"],
            MeekFronts.Mixed);
        Check(meekMixedLines[0].StartsWith("meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE targets=", StringComparison.Ordinal),
            "MeekFronts.ApplyTo preserves position-2 bridge fingerprint ahead of targets= argument");
        var singleFrontDialFail = TorRunner.MatchFailedBridgeIndices(
            meekMixedLines,
            ["Dec 16 12:00:02.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing www.phpmyadmin.net:443: timeout"]);
        var fullMeekOrFail = TorRunner.MatchFailedBridgeIndices(
            meekMixedLines,
            ["Dec 16 12:00:15.000 [warn] Proxy Client: unable to connect OR connection (handshaking (proxy)) with 192.0.2.20:80 ID=97700DFE9F483596DDA6264C4D7DF7641E1E39CE"]);
        Check(singleFrontDialFail.Count == 0 && fullMeekOrFail.SetEquals([0]),
            "Multi-front Meek bridge ignores single-front lyrebird dial rotation errors and only marks line failed on full OR connection failure");

        // Stealth User-Agent, anti-unbridged TorRcBuilder invariant, positional hostname & Snowflake ampcache/sqsqueue DoH resolution,
        // dual-stack A+AAAA hosts mapping, EarlyBridgeFailureMaxProgress >= 15, and single-front targets= correlation:
        Check(!AppConstants.NeutralHttpUserAgent.Contains("tor", StringComparison.OrdinalIgnoreCase) &&
              !AppConstants.HttpUserAgent.Contains("tor", StringComparison.OrdinalIgnoreCase),
            "Outgoing HTTP User-Agent carries zero Tor or application-identifying tokens");

        bool rejectedEmptyBridgedTorRc = false;
        try
        {
            _ = TorRcBuilder.Build(
                new SettingsValues { BridgeMode = BridgeMode.Obfs4 },
                new SessionEndpoints(9250, 9253, 9251),
                ["# comment only", "   ", "Bridge   "],
                "C:\\Tools\\lyrebird.exe");
        }
        catch (EmptyCustomBridgesException)
        {
            rejectedEmptyBridgedTorRc = true;
        }
        Check(rejectedEmptyBridgedTorRc,
            "TorRcBuilder refuses to emit an unbridged or 0-Bridge torrc whenever BridgeMode != None");

        var positionalAndAmpLines = new[]
        {
            "obfs4 relay.positional.example:8443 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=example iat-mode=0",
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.torproject.net/ ampcache=https://amp.cache.example/ sqsqueue=https://sqs.us-east-1.amazonaws.com/queue ice=stun:stun.voip.blackberry.com:3478"
        };
        var extractedPositionalNames = BridgeNameResolver.HostnamesIn(positionalAndAmpLines);
        Check(extractedPositionalNames.Contains("relay.positional.example", StringComparer.OrdinalIgnoreCase) &&
              extractedPositionalNames.Contains("amp.cache.example", StringComparer.OrdinalIgnoreCase) &&
              extractedPositionalNames.Contains("sqs.us-east-1.amazonaws.com", StringComparer.OrdinalIgnoreCase),
            "BridgeNameResolver extracts positional bridge hostnames plus Snowflake ampcache= and sqsqueue= domains");

        List<(string Name, System.Net.IPAddress Address)>? dualStackWritten = null;
        var multiFamilyMap = new Dictionary<string, IReadOnlyList<System.Net.IPAddress>>(StringComparer.OrdinalIgnoreCase)
        {
            ["relay.positional.example"] = [System.Net.IPAddress.Parse("198.51.100.77"), System.Net.IPAddress.Parse("2001:db8::77")],
            ["snowflake-broker.torproject.net"] = [System.Net.IPAddress.Parse("198.51.100.88"), System.Net.IPAddress.Parse("2001:db8::88")],
            ["amp.cache.example"] = [System.Net.IPAddress.Parse("198.51.100.89")],
            ["sqs.us-east-1.amazonaws.com"] = [System.Net.IPAddress.Parse("198.51.100.90")],
            ["stun.voip.blackberry.com"] = [System.Net.IPAddress.Parse("198.51.100.91")]
        };
        var (rewrittenPositional, _) = BridgeNameResolver.FilterAndWriteResolvedBridgesMulti(
            positionalAndAmpLines,
            multiFamilyMap,
            entries => { dualStackWritten = [.. entries]; return true; });
        Check(rewrittenPositional.Count == 2 &&
              rewrittenPositional[0].StartsWith("obfs4 198.51.100.77:8443 ", StringComparison.Ordinal) &&
              dualStackWritten is not null &&
              dualStackWritten.Any(e => e.Name.Equals("snowflake-broker.torproject.net", StringComparison.OrdinalIgnoreCase) &&
                                        e.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) &&
              dualStackWritten.Any(e => e.Name.Equals("snowflake-broker.torproject.net", StringComparison.OrdinalIgnoreCase) &&
                                        e.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6),
            "Positional bridge hostnames rewrite to numeric IP literals and dual-stack hosts write both A and AAAA entries");

        var singleTargetMeek = MeekFronts.ApplyTo(
            ["meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net"],
            "www.phpmyadmin.net");
        var singleTargetFail = TorRunner.MatchFailedBridgeIndices(
            singleTargetMeek,
            ["Dec 16 12:00:02.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing www.phpmyadmin.net:443: timeout"]);
        Check(TorRunner.EarlyBridgeFailureMaxProgress >= 15 && singleTargetFail.SetEquals([0]),
            "EarlyBridgeFailureMaxProgress sits past local 10% conn_done_pt and single-front targets= dial failures match accurately");

        // Single-label intranet hostname leak prevention + IPv6/bare STUN host extraction:
        var iceAndSingleLabel = new[]
        {
            "webtunnel 192.0.2.3:1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://corpintranet/secret",
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.datapacket.com ice=stun:[2001:db8::1]:3478,stun.telnyx.com:3478"
        };
        var extractedNames = BridgeNameResolver.HostnamesIn(iceAndSingleLabel);
        var (filteredSingleLabel, _) = BridgeNameResolver.FilterAndWriteResolvedBridges(
            iceAndSingleLabel,
            partialResolved,
            _ => true);
        Check(extractedNames.Contains("corpintranet", StringComparer.OrdinalIgnoreCase) &&
              extractedNames.Contains("stun.telnyx.com", StringComparer.OrdinalIgnoreCase) &&
              !extractedNames.Contains("2001:db8::1", StringComparer.OrdinalIgnoreCase) &&
              filteredSingleLabel.Count == 1 &&
              filteredSingleLabel[0].StartsWith("snowflake ", StringComparison.Ordinal),
            "BridgeNameResolver blocks unresolved single-label hostnames from leaking to corporate DNS/LLMNR and parses bare/IPv6 STUN endpoints");
    }

    static string? FindRepoSingBox()
    {
        if (File.Exists(AppPaths.BundledSingBoxExe)) return AppPaths.BundledSingBoxExe;
        foreach (var start in new[] { AppContext.BaseDirectory, Environment.CurrentDirectory })
        {
            for (var dir = new DirectoryInfo(start); dir is not null; dir = dir.Parent)
            {
                string candidate = Path.Combine(dir.FullName, "AppData", "Tools", "sing-box", "sing-box.exe");
                if (File.Exists(candidate)) return candidate;
            }
        }
        return null;
    }

    /// <summary>Fails on a false assertion instead of converting an exception into a passing result.</summary>
    static void Check(bool condition, string message)
    { if (!condition) throw new InvalidOperationException(message); Console.WriteLine($"PASS {message}"); }

    /// <summary>Checks PATH precedence, canonical path spelling and typed Windows shortcut creation.</summary>
    static void Paths(string folder)
    {
        string originalPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        string originalDirectory = Environment.CurrentDirectory;
        string pathDirectory = Path.Combine(folder, "path");
        string decoyDirectory = Path.Combine(folder, "decoy");
        Directory.CreateDirectory(pathDirectory); Directory.CreateDirectory(decoyDirectory);
        string helper = Path.Combine(pathDirectory, "helper.exe");
        string fallback = Path.Combine(folder, "helper.exe");
        File.WriteAllText(helper, "path candidate"); File.WriteAllText(fallback, "fallback");
        File.WriteAllText(Path.Combine(decoyDirectory, "helper.exe"), "decoy");
        try
        {
            Environment.CurrentDirectory = decoyDirectory;
            Environment.SetEnvironmentVariable("PATH", pathDirectory);
            var resolved = Binaries.Resolve("helper.exe", fallback);
            Check(resolved.Path == helper && resolved.Source == BinarySource.SystemPath, "Only actual PATH entries win over the bundled fallback");
            Binaries.MarkFaulty(resolved);
            Check(Binaries.Resolve("helper.exe", fallback).Path == fallback, "A faulty PATH binary automatically falls back to the bundled binary");
            Binaries.ClearFaulty();
            string shimFile = Path.Combine(pathDirectory, "helper.shim");
            File.WriteAllText(shimFile, "path = C:\\scoop\\apps\\tor\\current\\tor.exe");
            Check(Binaries.Resolve("helper.exe", fallback).Path == fallback, "Package-manager .shim wrappers on PATH are skipped in favour of the bundled binary");
            File.Delete(shimFile);
            Environment.SetEnvironmentVariable("PATH", ".");
            Check(Binaries.Resolve("helper.exe", fallback).Path == fallback, "Relative PATH entries and current-directory decoys are ignored");
            Environment.SetEnvironmentVariable("PATH", @"C:RelativeOnDrive");
            Check(Binaries.Resolve("helper.exe", fallback).Path == fallback, "Drive-relative PATH entries (C:Folder) are ignored");
            string spacedDir = Path.Combine(folder, "Folder With Spaces");
            Directory.CreateDirectory(spacedDir);
            string spacedTransport = Path.Combine(spacedDir, "lyrebird.exe");
            File.WriteAllText(spacedTransport, "MZ-transport");
            string torSafeExec = TorRcBuilder.ExecutablePathForTor(spacedTransport);
            Check(!torSafeExec.Contains(' ') && File.Exists(torSafeExec),
                $"TorRcBuilder resolves space-containing transport path to space-free executable ({torSafeExec})");
            Check(ExecutablePaths.SameFile(helper, helper.ToUpperInvariant()), "Case differences identify the same executable");
            string link = Path.Combine(folder, "junction");
            Directory.CreateSymbolicLink(link, pathDirectory);
            Check(ExecutablePaths.SameFile(helper, Path.Combine(link, "helper.exe")), "Linked directories resolve to the real executable");
            Check(string.Equals(ExecutablePaths.NormalizeForList(Path.Combine(link, "helper.exe")), Path.Combine(link, "helper.exe"), StringComparison.OrdinalIgnoreCase),
                "Program-list normalization preserves an explicitly chosen directory link");
            string scoopApp = Path.Combine(folder, "scoop-app");
            string versionDir = Path.Combine(scoopApp, "1.2.3", "bin");
            Directory.CreateDirectory(versionDir);
            string versionExe = Path.Combine(versionDir, "tool.exe");
            File.WriteAllText(versionExe, "tool");
            string currentLink = Path.Combine(scoopApp, "current");
            Directory.CreateSymbolicLink(currentLink, Path.Combine(scoopApp, "1.2.3"));
            Check(string.Equals(ExecutablePaths.NormalizeForList(versionExe), Path.Combine(currentLink, "bin", "tool.exe"), StringComparison.OrdinalIgnoreCase),
                "Program-list normalization prefers a sibling current link over a versioned directory");
            string staleVersionExe = Path.Combine(scoopApp, "1.0.0", "bin", "tool.exe");
            Check(ProgramListRules.SpellingsOf([staleVersionExe]).Contains(ExecutablePaths.Canonicalize(versionExe)!, StringComparer.OrdinalIgnoreCase),
                "Stale versioned package entry resolves through sibling current link after upgrade");

            string windowsApps = Path.Combine(folder, "WindowsApps");
            string msixNewDir = Path.Combine(windowsApps, "Vendor.App_4.0.2.65535_x64__2vrhnee42bhxm", "app");
            string msixDecoyDir = Path.Combine(windowsApps, "Vendor.App_4.0.2.65535_x64__0000000000000", "app");
            Directory.CreateDirectory(msixNewDir);
            Directory.CreateDirectory(msixDecoyDir);
            string msixNewExe = Path.Combine(msixNewDir, "App.exe");
            string msixDecoyExe = Path.Combine(msixDecoyDir, "App.exe");
            File.WriteAllText(msixNewExe, "new-msix");
            File.WriteAllText(msixDecoyExe, "decoy-msix");
            string msixOldEntry = Path.Combine(windowsApps, "Vendor.App_4.0.1.65535_x64__2vrhnee42bhxm", "app", "App.exe");
            var msixResolved = ProgramListRules.SpellingsOf([msixOldEntry]);
            Check(msixResolved.Contains(ExecutablePaths.Canonicalize(msixNewExe)!, StringComparer.OrdinalIgnoreCase) &&
                  !msixResolved.Contains(ExecutablePaths.Canonicalize(msixDecoyExe)!, StringComparer.OrdinalIgnoreCase),
                "Upgraded WindowsApps MSIX package resolves only within the exact publisher identity");
            string shortcut = Path.Combine(folder, "typed.lnk");
            TorVpnForWindows.Ui.WindowChromeHelper.CreateShortcut(shortcut, Environment.ProcessPath!, "--profile \"Work\"");
            Check(new FileInfo(shortcut).Length > 0, "Typed shell interface creates a real shortcut");

            // >= 260-char extended path emits unprefixed Win32 spelling for sing-box process_path_regex matching:
            string veryLongWin32 = @"C:\" + string.Join(@"\", Enumerable.Repeat("LongDirectorySegmentName12345", 10)) + @"\App.exe";
            string extendedLong = @"\\?\" + veryLongWin32;
            var longSpellings = ProgramListRules.SpellingsOf([extendedLong]);
            Check(longSpellings.Contains(veryLongWin32, StringComparer.OrdinalIgnoreCase) &&
                  NetworkPolicy.PathPatterns(longSpellings).Any(p => Regex.IsMatch(veryLongWin32, p, RegexOptions.CultureInvariant)),
                "Long (>= 260-char) \\\\?\\ executable spellings also emit unprefixed Win32 path regexes for sing-box");

            // Tray tooltip truncation, embedded state icons, and embedded English fallback:
            Check(TorVpnForWindows.Ui.TrayIcon.TruncateTooltip(new string('A', 120)).Length == TorVpnForWindows.Ui.TrayIcon.MaxTooltipLength,
                "TrayIcon truncates >= 64-character localized tooltips safely below WinForms NotifyIcon limit");
            foreach (var state in Enum.GetValues<VpnState>())
            {
                Check(TorVpnForWindows.Ui.StateIcons.ForTray(state) is not null &&
                      TorVpnForWindows.Ui.StateIcons.ForWindow(state) is not null,
                    $"Embedded icon loads cleanly for VpnState.{state}");
            }
        }
        finally { Environment.SetEnvironmentVariable("PATH", originalPath); Environment.CurrentDirectory = originalDirectory; }
    }

    /// <summary>Checks Windows connectivity guard registry snapshot, crash recovery and exact cleanup.</summary>
    static void ConnectivityGuard(string folder)
    {
        string subKeyName = @"Software\TorVpnForWindowsVerification\" + Guid.NewGuid().ToString("N");
        string stateFile = Path.Combine(folder, "connectivity-guard.json");
        using var root = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(subKeyName, writable: true)!;
        try
        {
            using (var nla = root.CreateSubKey(@"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet", writable: true)!)
            {
                nla.SetValue("EnableActiveProbing", 1, Microsoft.Win32.RegistryValueKind.DWord);
                nla.SetValue("WebTimeout", 35, Microsoft.Win32.RegistryValueKind.DWord);
            }

            using (var wlan = root.CreateSubKey(@"SOFTWARE\Microsoft\Wlansvc", writable: true)!)
            {
                wlan.SetValue("ExistingUnrelatedSetting", 42, Microsoft.Win32.RegistryValueKind.DWord);
            }

            var crashedRun = new WindowsConnectivityGuard(root, ownsRootKey: false, stateFile);
            Check(crashedRun.Engage() && crashedRun.Engage(), "Connectivity guard engages idempotently");
            Check(File.Exists(stateFile), "Connectivity guard persists baseline before applying overrides");

            using (var nla = root.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet")!)
                Check((int)nla.GetValue("EnableActiveProbing")! == 0, "NCSI EnableActiveProbing is suppressed while engaged");
            using (var ncsi = root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator")!)
                Check((int)ncsi.GetValue("NoActiveProbe")! == 1, "NCSI NoActiveProbe policy is set while engaged");
            using (var wcmLocal = root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\Local")!)
                Check((int)wcmLocal.GetValue("fMinimizeConnections")! == 0 && (int)wcmLocal.GetValue("fSoftDisconnectConnections")! == 0,
                    "WcmSvc Local soft-disconnect and connection-minimization overrides are set");
            using (var wcmGp = root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy")!)
                Check((int)wcmGp.GetValue("fMinimizeConnections")! == 0, "WcmSvc GroupPolicy connection-minimization override is set");
            using (var wlan = root.OpenSubKey(@"SOFTWARE\Microsoft\Wlansvc")!)
                Check((int)wlan.GetValue("NoDisableEnableForLimitDetection")! == 1 &&
                      (int)wlan.GetValue("NoDisconnectForLimitDetection")! == 1 &&
                      (int)wlan.GetValue("NoWdiRoamForLimitDetection")! == 1 &&
                      (int)wlan.GetValue("DisableDisconnectOnCapabilityNotAchieved")! == 1,
                    "WlanSvc limit-detection overrides are set");

            // Simulate an unclean exit (no Release/Dispose on crashedRun) followed by a new process
            // engaging and then releasing: the new run must recover the original baseline (1), not 0.
            using (var nextRun = new WindowsConnectivityGuard(root, ownsRootKey: false, stateFile))
            {
                Check(nextRun.Engage(), "Next run recovers leftover crash state before capturing baseline");
                nextRun.Release();
            }

            Check(!File.Exists(stateFile), "Releasing connectivity guard removes state file");
            using (var nla = root.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet")!)
                Check((int)nla.GetValue("EnableActiveProbing")! == 1 && (int)nla.GetValue("WebTimeout")! == 35,
                    "Original NCSI registry values are restored after crash recovery and release");
            Check(root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc") is null &&
                  root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator") is null,
                "Empty policy subkeys created solely by the guard are removed on release");
            using (var wlan = root.OpenSubKey(@"SOFTWARE\Microsoft\Wlansvc")!)
                Check(wlan.GetValue("NoDisableEnableForLimitDetection") is null &&
                      (int)wlan.GetValue("ExistingUnrelatedSetting")! == 42,
                    "Guard values are removed while unrelated settings in shared subkeys remain intact");
        }
        finally
        {
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(@"Software\TorVpnForWindowsVerification", throwOnMissingSubKey: false);
        }
    }
}
