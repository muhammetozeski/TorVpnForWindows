using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Threading;
using System.Xml.Linq;
using Microsoft.Win32;
using TorVpnForWindows.Config;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;
using TorVpnForWindows.Ui;

namespace TorVpnForWindows.Verification;

/// <summary>Exercises the real application contracts without changing its implementation for tests.</summary>
internal static class Program
{
    /// <summary>Runs the full verification suite against a caller-supplied empty temporary directory.</summary>
    /// <param name="arguments">Fixture directory path and optional <c>--settings-only</c> switch.</param>
    /// <returns><c>0</c> on full pass; <c>1</c> on any failure.</returns>
    static int Main(string[] arguments)
    {
        try
        {
            bool settingsOnly = arguments.Length == 2 && arguments[1] == "--settings-only";
            if (arguments.Length != 1 && !settingsOnly)
            {
                throw new ArgumentException("Supply an empty, disposable fixture directory; optionally --settings-only.");
            }

            string folder = Path.GetFullPath(arguments[0]);
            if (!Directory.Exists(folder) || Directory.EnumerateFileSystemEntries(folder).Any())
            {
                throw new ArgumentException("The fixture directory must already exist and be empty.");
            }

            Profiles(folder);
            SparseAndAdvancedSettings(folder);
            LocalizationAndThemeContracts();
            MainWindowLogAndTrafficPipeline(folder);
            WebsiteCases.RunAll(folder);
            if (settingsOnly)
            {
                Console.WriteLine("Settings verification passed.");
                return 0;
            }

            Routing(folder);
            Bridges();
            Paths(folder);
            ConnectivityGuard(folder);
            Check(
                ControlCases.RunAsync(Path.Combine(folder, "control")).GetAwaiter().GetResult() == 0,
                "Control protocol and entry-address cases");
            Console.WriteLine("All verification cases passed.");
            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception);
            return 1;
        }
    }

    /// <summary>Verifies multi-profile creation, case-insensitive uniqueness, read-only Default protection, atomic save failure rollback, and legacy migration.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    static void Profiles(string folder)
    {
        string file = Path.Combine(folder, "settings.json");
        AppSettings settings = AppSettings.Load(file);
        Check(settings.Profiles.Count == 2 && settings.ActiveProfileName == "Profile 1", "First start includes protected Default and selects Profile 1");
        settings.Set(SettingDefinitions.Mtu, 1300);
        Check(ReferenceEquals(settings.Values, settings.CurrentProfile.Settings), "Live preferences are the selected profile, not a second copy");
        settings.Set(SettingDefinitions.CustomBridges, ["obfs4 192.0.2.1:443 example-cert"]);
        settings.RenameActiveProfile("Work");
        SettingsValues work = settings.Values;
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

        using (JsonDocument document = JsonDocument.Parse(File.ReadAllText(file)))
        {
            Check(
                document.RootElement.EnumerateObject().Select(static property => property.Name).Order().SequenceEqual(["Profiles", "SelectedProfileName"]),
                "Stored document contains only profiles and selected name");
            Check(!document.RootElement.GetProperty("Profiles")[0].TryGetProperty("Id", out _), "Profiles do not serialize redundant IDs");
        }

        AppSettings persisted = AppSettings.Load(file);
        Check(
            persisted.ActiveProfileName == "Work" && JsonSerializer.Serialize(persisted.Values) == JsonSerializer.Serialize(settings.Values),
            "Named profile survives serialization");
        Directory.CreateDirectory(file + ".tmp");
        rejected = false;
        try { settings.SelectProfile("work 2"); } catch (UnauthorizedAccessException) { rejected = true; }
        Check(
            rejected && settings.ActiveProfileName == "Work" && AppSettings.Load(file).ActiveProfileName == "Work",
            "Failed selection preserves both memory and saved selection");
        Directory.Delete(file + ".tmp");

        File.WriteAllText(file, """
            {"ActiveProfileId":"second","Mtu":999,"Profiles":[
              {"Id":"default","Name":"Default","Settings":{"Mtu":1200}},
              {"Id":"first","Name":"Work","Settings":{"Mtu":1300}},
              {"Id":"second","Name":"work","Settings":{"Mtu":1310}},
              {"Id":"third","Name":"Work 2","Settings":{"Mtu":1320}}]}
            """);
        AppSettings migrated = AppSettings.Load(file);
        Check(migrated.ActiveProfileName == "work 3" && migrated.Values.Mtu == 1310, "Legacy selection migrates by name without stealing another existing name");
        Check(
            migrated.Profiles.Select(static profile => profile.Name).SequenceEqual(["Default", "Work", "work 3", "Work 2"]),
            "Migration retains every named profile and discards only the obsolete default copy");
        migrated.Save();
        Check(Directory.GetFiles(folder, "settings.json*").SequenceEqual([file]), "Repeated saves retain only the settings document");

        File.WriteAllText(file, "invalid");
        rejected = false;
        try { AppSettings.Load(file); } catch (JsonException) { rejected = true; }
        Check(
            rejected && File.ReadAllText(file) == "invalid" && Directory.GetFiles(folder, "settings.json*").SequenceEqual([file]),
            "Invalid settings are reported without creating copies or changing the original");

        string recoveryFile = Path.Combine(folder, "session", "recovery-settings.json");
        AppSettings recoveryFallback = AppSettings.CreateRecoveryFallback(recoveryFile);
        recoveryFallback.Set(SettingDefinitions.Mtu, 1360);
        Check(
            File.ReadAllText(file) == "invalid" && File.Exists(recoveryFile) && recoveryFallback.Values.Mtu == 1360,
            "Isolated startup recovery fallback allows session edits without overwriting corrupt UserData settings.json");

        Check(migrated.SelectProfile("  Work  ") && migrated.ActiveProfileName == "Work", "SelectProfile trims surrounding whitespace");
        migrated.Set(SettingDefinitions.ExitCountry, "12");
        Check(migrated.Values.ExitCountry is null, "Non-alphabetic two-character ExitCountry codes are rejected");
        migrated.Set(SettingDefinitions.ExitCountry, "NL");
        Check(migrated.Values.ExitCountry == "nl", "Valid ISO ExitCountry codes normalize to lowercase");
        migrated.Set(SettingDefinitions.ExitCountry, null);

        int atomicEvents = 0;
        SettingsEffect atomicEffect = SettingsEffect.None;
        void CountAtomic(SettingsEffect currentEffect) { atomicEvents++; atomicEffect |= currentEffect; }
        migrated.Set(SettingDefinitions.BridgeMode, BridgeMode.Obfs4);
        migrated.Changed += CountAtomic;
        migrated.SetCustomBridgesAndMode(
            ["Bridge webtunnel 192.0.2.3:1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example/p"],
            activateCustomMode: true);
        migrated.Changed -= CountAtomic;
        Check(
            atomicEvents == 1 && atomicEffect == SettingsEffect.Connection && migrated.Values.BridgeMode == BridgeMode.Custom,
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
        AppSettings reloadedForBridgeEquality = AppSettings.Load(file);
        reloadedForBridgeEquality.SelectProfile("Work");
        reloadedForBridgeEquality.Set(SettingDefinitions.AutoConnect, true);
        SettingsEffect profileSwitchEffect = SettingsEffect.All;
        reloadedForBridgeEquality.Changed += value => profileSwitchEffect = value;
        reloadedForBridgeEquality.SelectProfile("Work 2");
        Check(
            profileSwitchEffect == SettingsEffect.None,
            "Switching between deserialized profiles with identical CustomBridges emits no false Connection reconnect");
    }

    /// <summary>Verifies <see cref="ShowInUIAttribute"/> reflection discovery, sparse JSON persistence, unit clamping, and profile isolation.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    static void SparseAndAdvancedSettings(string folder)
    {
        try
        {
            SparseAndAdvancedSettingsCore(folder);
        }
        finally
        {
            ShowInUIRegistry.Apply(AdvancedSettings.Empty);
        }
    }

    /// <summary>Executes the body of <see cref="SparseAndAdvancedSettings"/> while global <see cref="ShowInUIRegistry"/> restoration is guaranteed by the caller.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    static void SparseAndAdvancedSettingsCore(string folder)
    {
        IReadOnlyList<ShowInUIEntry> entries = ShowInUIRegistry.Entries;
        Check(entries.Count >= 65, $"[ShowInUI] reflection discovers all {entries.Count} central settings across classes");
        Check(
            entries.All(static entry => !string.IsNullOrWhiteSpace(entry.DisplayTitle) && entry.DisplayTitle != entry.FallbackTitle),
            "Every [ShowInUI] entry resolves an explicit localized Turkish label");
        Check(
            entries.All(static entry => !string.IsNullOrWhiteSpace(entry.DisplayDescription)),
            "Every [ShowInUI] entry resolves an explicit localized Turkish tooltip description (AdvTip*)");

        // Verify unique positive Order values per declaring type across all [ShowInUI] fields (including VpnService).
        bool allOrdersUniquePerType = entries
            .GroupBy(static entry => entry.TypeName, StringComparer.Ordinal)
            .All(static group =>
            {
                int[] orders = group.Select(static entry => entry.Attribute.Order).ToArray();
                return orders.All(static order => order > 0) && orders.Distinct().Count() == orders.Length;
            });
        Check(allOrdersUniquePerType, "Every [ShowInUI] declaring type assigns unique positive Order values to all its members");

        Type[] sectionTypes = typeof(App).Assembly.GetTypes()
            .Where(static type => type.GetCustomAttribute<ShowInUISectionAttribute>() is not null)
            .ToArray();
        Check(
            sectionTypes.Length >= 10 && sectionTypes.Any(static type => type == typeof(VpnService)),
            $"[ShowInUISection] attributes decorate {sectionTypes.Length} configuration-owning classes including VpnService");

        using (Stream englishStream = OpenRequiredResource(AppConstants.EnglishLanguageResourceName))
        {
            XDocument englishDocument = XDocument.Load(englishStream);
            XElement englishRoot = englishDocument.Root
                ?? throw new InvalidOperationException("Embedded lang.en.xml has no root element.");
            HashSet<string> englishNames = englishRoot.Elements("s")
                .Select(static element => element.Attribute("name")?.Value ?? string.Empty)
                .ToHashSet(StringComparer.Ordinal);
            Check(
                entries.All(entry => englishNames.Contains("Adv" + entry.TypeName + entry.MemberName) &&
                                     englishNames.Contains("AdvTip" + entry.TypeName + entry.MemberName)),
                "Every [ShowInUI] entry has matching English title and tooltip description in lang.en.xml");
        }

        string file = Path.Combine(folder, "sparse-settings.json");
        AppSettings settings = AppSettings.Load(file);
        settings.Save();

        using (JsonDocument initialDocument = JsonDocument.Parse(File.ReadAllText(file)))
        {
            JsonElement profileSettings = initialDocument.RootElement.GetProperty("Profiles")[0].GetProperty("Settings");
            Check(!profileSettings.EnumerateObject().Any(), "Untouched profile serializes an empty Settings object with zero default bloat");
        }

        settings.Set(SettingDefinitions.KillSwitch, false);
        using (JsonDocument killSwitchOffDocument = JsonDocument.Parse(File.ReadAllText(file)))
        {
            JsonElement profileSettings = killSwitchOffDocument.RootElement.GetProperty("Profiles")[0].GetProperty("Settings");
            Check(
                profileSettings.TryGetProperty("KillSwitch", out JsonElement killSwitchProperty) &&
                !killSwitchProperty.GetBoolean() &&
                profileSettings.EnumerateObject().Count() == 1,
                "Sparse JSON writes only the single non-default preference (KillSwitch=false)");
        }

        settings.Set(SettingDefinitions.KillSwitch, true);
        using (JsonDocument killSwitchRestoredDocument = JsonDocument.Parse(File.ReadAllText(file)))
        {
            JsonElement profileSettings = killSwitchRestoredDocument.RootElement.GetProperty("Profiles")[0].GetProperty("Settings");
            Check(!profileSettings.TryGetProperty("KillSwitch", out _), "Restoring a preference to its compiled default deletes it from settings.json");
        }

        ShowInUIEntry settleEntry = RequireEntry("NetworkWatcher.SettleTime");
        ShowInUIEntry asyncDelayEntry = RequireEntry("Resilience.AsyncRetryDelay");
        ShowInUIEntry cacheLifeEntry = RequireEntry("BridgeProvider.CacheLifetime");
        ShowInUIEntry backoffEntry = RequireEntry("VpnService.RetryBackoffSeconds");
        ShowInUIEntry tunIpv4Entry = RequireEntry("SingBoxConfigBuilder.TunIpv4");

        SettingsEffect observedEffect = SettingsEffect.None;
        settings.Changed += currentEffect => observedEffect = currentEffect;

        Check(settleEntry.TryParseInput("7.5", out object settleParsed), "TimeSpan seconds entry parses float seconds");
        settings.SetAdvanced(settleEntry, settleParsed);
        Check(
            NetworkWatcher.SettleTime == TimeSpan.FromSeconds(7.5) && observedEffect == SettingsEffect.None,
            "[ShowInUI] updates live static TimeSpan (seconds) immediately without unnecessary connection restart");

        Check(asyncDelayEntry.TryParseInput("450", out object millisecondsParsed), "TimeSpan FromMilliseconds entry parses milliseconds");
        settings.SetAdvanced(asyncDelayEntry, millisecondsParsed);
        Check(
            (TimeSpan)asyncDelayEntry.GetLiveValue() == TimeSpan.FromMilliseconds(450) &&
            BridgeProvider.CacheLifetime == TimeSpan.FromDays(3),
            "[ShowInUI] FromMilliseconds updates live TimeSpan while unchanged entries keep compiled defaults");

        Check(cacheLifeEntry.TryParseInput("5", out object daysParsed), "TimeSpan FromDays entry parses days");
        settings.SetAdvanced(cacheLifeEntry, daysParsed);
        Check(BridgeProvider.CacheLifetime == TimeSpan.FromDays(5), "[ShowInUI] FromDays updates live TimeSpan in days");

        Check(backoffEntry.TryParseInput("1, 3, 9", out object backoffParsed), "Array [ShowInUI] entry parses comma-separated numbers");
        settings.SetAdvanced(backoffEntry, backoffParsed);
        Check(VpnService.RetryBackoffSeconds.SequenceEqual([1d, 3d, 9d]), "[ShowInUI] updates live static array");

        observedEffect = SettingsEffect.None;
        settings.SetAdvanced(tunIpv4Entry, "172.19.0.5/30");
        Check(
            SingBoxConfigBuilder.TunIpv4 == "172.19.0.5/30" && observedEffect == SettingsEffect.Connection,
            "[ShowInUI] entry with Connection effect signals connection refresh");

        using (JsonDocument advancedDocument = JsonDocument.Parse(File.ReadAllText(file)))
        {
            JsonElement advancedObject = advancedDocument.RootElement.GetProperty("Profiles")[0].GetProperty("Settings").GetProperty("Advanced");
            Check(
                advancedObject.GetProperty("NetworkWatcher.SettleTime").GetDouble() == 7.5 &&
                advancedObject.GetProperty("Resilience.AsyncRetryDelay").GetDouble() == 450 &&
                advancedObject.GetProperty("BridgeProvider.CacheLifetime").GetDouble() == 5 &&
                advancedObject.GetProperty("SingBoxConfigBuilder.TunIpv4").GetString() == "172.19.0.5/30" &&
                advancedObject.EnumerateObject().Count() == 5,
                "Sparse Advanced JSON stores only overridden keys in their declared units");
        }

        settings.SetAdvanced(settleEntry, TimeSpan.FromSeconds(3));
        using (JsonDocument afterDefaultDocument = JsonDocument.Parse(File.ReadAllText(file)))
        {
            JsonElement advancedObject = afterDefaultDocument.RootElement.GetProperty("Profiles")[0].GetProperty("Settings").GetProperty("Advanced");
            Check(
                !advancedObject.TryGetProperty("NetworkWatcher.SettleTime", out _) && NetworkWatcher.SettleTime == TimeSpan.FromSeconds(3),
                "Assigning the compiled default value removes the key from Advanced JSON");
        }

        settings.CreateProfile();
        Check(
            BridgeProvider.CacheLifetime == TimeSpan.FromDays(3) &&
            SingBoxConfigBuilder.TunIpv4 == "172.19.0.1/30" &&
            VpnService.RetryBackoffSeconds.SequenceEqual([2d, 5d, 10d, 20d, 30d]),
            "Switching to a clean profile restores live [ShowInUI] static fields to compiled defaults");

        settings.SelectProfile("Profile 1");
        AppSettings reloaded = AppSettings.Load(file);
        Check(
            reloaded.ActiveProfileName == "Profile 1" &&
            BridgeProvider.CacheLifetime == TimeSpan.FromDays(5) &&
            SingBoxConfigBuilder.TunIpv4 == "172.19.0.5/30" &&
            VpnService.RetryBackoffSeconds.SequenceEqual([1d, 3d, 9d]),
            "Reloading from disk restores active profile's [ShowInUI] overrides into live static fields");

        reloaded.ResetAllAdvanced();
        using (JsonDocument clearedDocument = JsonDocument.Parse(File.ReadAllText(file)))
        {
            JsonElement profileSettings = clearedDocument.RootElement.GetProperty("Profiles")[0].GetProperty("Settings");
            Check(
                !profileSettings.TryGetProperty("Advanced", out _) &&
                BridgeProvider.CacheLifetime == TimeSpan.FromDays(3) &&
                SingBoxConfigBuilder.TunIpv4 == "172.19.0.1/30" &&
                VpnService.RetryBackoffSeconds.SequenceEqual([2d, 5d, 10d, 20d, 30d]),
                "ResetAllAdvanced restores every live static field and omits the Advanced block from settings.json");
        }

        ShowInUIEntry attemptTimeoutEntry = RequireEntry("Resilience.DefaultAttemptTimeout");
        var clampedMinTimeout = (TimeSpan)attemptTimeoutEntry.NormalizeObject(TimeSpan.FromSeconds(-5));
        using JsonDocument hugeJson = JsonDocument.Parse("1e100");
        bool parsedHuge = attemptTimeoutEntry.TryDeserializeJson(hugeJson.RootElement, out object clampedMaxTimeout);
        using JsonDocument hugeDaysJson = JsonDocument.Parse("1e100");
        bool parsedHugeDays = cacheLifeEntry.TryDeserializeJson(hugeDaysJson.RootElement, out object clampedMaxDays);
        Check(
            clampedMinTimeout >= TimeSpan.FromSeconds(1) &&
            parsedHuge && (TimeSpan)clampedMaxTimeout <= TimeSpan.FromDays(365) &&
            parsedHugeDays && (TimeSpan)clampedMaxDays == TimeSpan.FromDays(90),
            "[ShowInUI] out-of-range TimeSpan normalization honours Attribute.Min/Max across seconds and days without overflow");
    }

    /// <summary>Verifies TR/EN key and placeholder parity, live <see cref="VpnNotice"/> translation, and <see cref="UiTheme"/> XAML single-source-of-truth invariants.</summary>
    static void LocalizationAndThemeContracts()
    {
        try
        {
            LocalizationAndThemeContractsCore();
        }
        finally
        {
            LocManager.Apply(LocManager.SystemLanguage);
        }
    }

    /// <summary>Executes the body of <see cref="LocalizationAndThemeContracts"/> while <see cref="LocManager"/> restoration is guaranteed by the caller.</summary>
    static void LocalizationAndThemeContractsCore()
    {
        // 1. Verify 100% key and format-placeholder parity between Strings.cs and embedded lang.en.xml.
        FieldInfo[] stringFields = typeof(Strings).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(static field => field.FieldType == typeof(string) && !field.IsLiteral && !field.IsInitOnly)
            .ToArray();
        Dictionary<string, string> turkishDefaults = stringFields.ToDictionary(
            static field => field.Name,
            static field => field.GetValue(null) as string ?? string.Empty,
            StringComparer.Ordinal);

        using Stream englishStream = OpenRequiredResource(AppConstants.EnglishLanguageResourceName);
        XDocument englishDocument = XDocument.Load(englishStream);
        XElement englishRoot = englishDocument.Root
            ?? throw new InvalidOperationException("Embedded lang.en.xml has no root element.");
        Dictionary<string, string> englishEntries = [];
        foreach (XElement element in englishRoot.Elements("s"))
        {
            if (element.Attribute("name")?.Value is { Length: > 0 } keyName)
            {
                englishEntries[keyName] = element.Value;
            }
        }

        string[] missingInEnglish = turkishDefaults.Keys.Where(key => !englishEntries.ContainsKey(key)).ToArray();
        string[] extraInEnglish = englishEntries.Keys.Where(key => !turkishDefaults.ContainsKey(key)).ToArray();
        Check(
            missingInEnglish.Length == 0 && extraInEnglish.Length == 0,
            $"Strings.cs and lang.en.xml have exact 100% key parity ({turkishDefaults.Count} keys)");
        Check(
            turkishDefaults.All(static pair => !string.IsNullOrWhiteSpace(pair.Value) && !pair.Value.Contains("[TOOLTIP_PENDING]", StringComparison.Ordinal)) &&
            englishEntries.All(static pair => !string.IsNullOrWhiteSpace(pair.Value) && !pair.Value.Contains("[TOOLTIP_PENDING]", StringComparison.Ordinal)),
            "All Turkish and English localization strings (including all Tip* and AdvTip* tooltips) are populated with real text");

        bool placeholdersMatch = turkishDefaults.All(pair =>
        {
            string[] turkishPlaceholders = Regex.Matches(pair.Value, @"\{\d+[^}]*\}").Select(static match => match.Value).Order().ToArray();
            string[] englishPlaceholders = Regex.Matches(englishEntries[pair.Key], @"\{\d+[^}]*\}").Select(static match => match.Value).Order().ToArray();
            return turkishPlaceholders.SequenceEqual(englishPlaceholders);
        });
        Check(placeholdersMatch, "Every localized format string keeps identical placeholder tokens across Turkish and English");

        // 2. Verify VpnNotice live re-translation across TR <-> EN while FormatTechnical stays neutral English.
        var clientConflictNotice = new VpnNotice(
            VpnNoticeKind.TunnelBlockedByClients,
            Clients: [new ConflictReport("Mullvad VPN", "mullvad-vpn", IsAdapterActive: true)]);
        var unexpectedExitNotice = new VpnNotice(VpnNoticeKind.TorStoppedUnexpectedly, ExitCode: 42);

        LocManager.Apply("tr");
        string turkishConflict = clientConflictNotice.FormatLocalized();
        string turkishExit = unexpectedExitNotice.FormatLocalized();
        string technicalInTurkish = clientConflictNotice.FormatTechnical();

        LocManager.Apply("en");
        string englishConflict = clientConflictNotice.FormatLocalized();
        string englishExit = unexpectedExitNotice.FormatLocalized();
        string technicalInEnglish = clientConflictNotice.FormatTechnical();

        LocManager.Apply("tr");
        Check(
            turkishConflict != englishConflict &&
            turkishConflict.Contains("Mullvad VPN", StringComparison.Ordinal) &&
            englishConflict.Contains("Mullvad VPN", StringComparison.Ordinal) &&
            turkishExit.Contains("42", StringComparison.Ordinal) &&
            englishExit.Contains("42", StringComparison.Ordinal) &&
            technicalInTurkish == technicalInEnglish &&
            technicalInEnglish.Contains("(connected)", StringComparison.Ordinal),
            "VpnNotice re-translates immediately on live TR/EN language switches while keeping FormatTechnical neutral English");

        // 3. Verify ThemeResourceDictionary publishes UiTheme as the sole color/brush source and no XAML file contains hex/literal colors.
        var resources = new ThemeResourceDictionary();
        Check(
            UiTheme.PaletteColors.All(pair => resources.Contains(pair.Key) && Equals(resources[pair.Key], pair.Value)) &&
            UiTheme.PaletteBrushes.All(pair => resources.Contains(pair.Key) && ReferenceEquals(resources[pair.Key], pair.Value)) &&
            UiTheme.PaletteBrushes.Values.All(static brush => brush.IsFrozen) &&
            UiTheme.AccentSoftTintColor.R == UiTheme.AccentColor.R &&
            UiTheme.ModifiedRowTintColor.G == UiTheme.AccentColor.G &&
            UiTheme.ModifiedRowBorderColor.B == UiTheme.AccentColor.B,
            $"ThemeResourceDictionary publishes all {UiTheme.PaletteColors.Count} colors and {UiTheme.PaletteBrushes.Count} frozen UiTheme brushes with AccentColor-derived tints");

        string? appXamlPath = FindRepoFile("App.xaml");
        if (appXamlPath is not null)
        {
            string repoRoot = Path.GetDirectoryName(appXamlPath)
                ?? throw new InvalidOperationException("Repository root directory unavailable.");
            string[] xamlFiles = Directory.GetFiles(repoRoot, "*.xaml", SearchOption.AllDirectories)
                .Where(static path => !path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase) &&
                                      !path.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase))
                .ToArray();
            string appXamlText = File.ReadAllText(appXamlPath);
            bool usesThemeDictionary = appXamlText.Contains("<ui:ThemeResourceDictionary", StringComparison.Ordinal);
            bool allXamlClean = xamlFiles.All(static path =>
            {
                string content = File.ReadAllText(path);
                return !Regex.IsMatch(content, @"#[0-9A-Fa-f]{6,8}\b") &&
                       !Regex.IsMatch(content, @"\b(Foreground|Background|BorderBrush|Stroke|Fill|Color)=""(White|Black)""");
            });
            Check(
                usesThemeDictionary && allXamlClean,
                $"All {xamlFiles.Length} XAML files resolve every color and brush exclusively through UiTheme/ThemeResourceDictionary");
        }
    }

    /// <summary>Verifies <see cref="MainWindow"/> log-event draining and traffic updates never recurse or flood <see cref="Logger"/>, and that synchronous subscriber re-entrancy is suppressed.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    static void MainWindowLogAndTrafficPipeline(string folder)
    {
        Exception? staFailure = null;
        var thread = new Thread(() =>
        {
            try
            {
                RunMainWindowLogAndTrafficPipelineOnSta(folder);
            }
            catch (Exception exception)
            {
                staFailure = exception;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (staFailure is not null)
        {
            throw new InvalidOperationException("MainWindow WPF log/traffic pipeline check failed.", staFailure);
        }
    }

    /// <summary>Executes <see cref="MainWindowLogAndTrafficPipeline"/> on a dedicated STA thread with a plain WPF <see cref="Application"/>.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    static void RunMainWindowLogAndTrafficPipelineOnSta(string folder)
    {
        string appXamlPath = FindRepoFile("App.xaml")
            ?? throw new InvalidOperationException("App.xaml was not found for WPF verification.");

        XDocument appDocument = XDocument.Load(appXamlPath);
        XNamespace presentation = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
        XNamespace xaml = "http://schemas.microsoft.com/winfx/2006/xaml";
        XNamespace localUi = "clr-namespace:TorVpnForWindows.Ui";
        XNamespace assemblyUi = "clr-namespace:TorVpnForWindows.Ui;assembly=TorVpnForWindows";
        XElement resourceElement = appDocument.Descendants(presentation + "ResourceDictionary").FirstOrDefault()
            ?? throw new InvalidOperationException("App.xaml does not contain a ResourceDictionary.");
        var standaloneDictionary = new XElement(resourceElement);
        foreach (XElement element in standaloneDictionary.DescendantsAndSelf())
        {
            if (element.Name.Namespace == localUi)
            {
                element.Name = assemblyUi + element.Name.LocalName;
            }
        }

        standaloneDictionary.SetAttributeValue(XNamespace.Xmlns + "x", xaml.NamespaceName);
        standaloneDictionary.SetAttributeValue(XNamespace.Xmlns + "ui", assemblyUi.NamespaceName);

        Application application = Application.Current ?? new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        application.Resources = (ResourceDictionary)XamlReader.Parse(standaloneDictionary.ToString());

        string settingsPath = Path.Combine(folder, "mainwindow-log-settings.json");
        AppSettings settings = AppSettings.Load(settingsPath);
        VpnService vpn = new(settings);
        MainWindow window = new(settings, vpn);
        try
        {
            PumpDispatcher(window.Dispatcher);

            var sampleOption = new SelectionOption<bool>(true, "Alt alan adları dahil", "Örnek seçenek açıklaması");
            object? comboCard = ComboTooltip.BuildTooltipContent("Örnek menü açıklaması", sampleOption);
            Check(
                sampleOption.ToString() == "Alt alan adları dahil" &&
                comboCard is System.Windows.Controls.StackPanel cardPanel &&
                cardPanel.Children.Count == 4,
                "SelectionOption.ToString returns clean Label and ComboTooltip composes two-part menu+option tooltip card");

            const int burstCount = 150;
            int observedEntries = 0;
            bool sawOnLogEntryOperation = false;
            void ObserveEntry(LogEntry entry)
            {
                Interlocked.Increment(ref observedEntries);
                if (entry.Message.Contains("operation=OnLogEntry", StringComparison.Ordinal))
                {
                    sawOnLogEntryOperation = true;
                }
            }

            Logger.Entry += ObserveEntry;
            try
            {
                for (int index = 0; index < burstCount; index++)
                {
                    char first = (char)('a' + (index / 26));
                    char second = (char)('a' + (index % 26));
                    Logger.Log($"ui-burst-probe-{first}{second}");
                }

                for (int pass = 0; pass < 4; pass++)
                {
                    PumpDispatcher(window.Dispatcher);
                }
            }
            finally
            {
                Logger.Entry -= ObserveEntry;
            }

            Check(
                observedEntries == burstCount &&
                !sawOnLogEntryOperation &&
                window.LogEntries.Any(static entry => entry.Message == "ui-burst-probe-ft"),
                $"MainWindow.OnLogEntry drains {burstCount} distinct entries with exact 1:1 emission and zero recursive amplification");

            MethodInfo onTrafficChanged = typeof(MainWindow).GetMethod(
                "OnTrafficChanged",
                BindingFlags.Instance | BindingFlags.NonPublic)
                ?? throw new InvalidOperationException("MainWindow.OnTrafficChanged method not found.");
            int trafficLogCount = 0;
            void CountTrafficLogs(LogEntry _) => Interlocked.Increment(ref trafficLogCount);
            Logger.Entry += CountTrafficLogs;
            try
            {
                for (int tick = 1; tick <= 5; tick++)
                {
                    onTrafficChanged.Invoke(window, [new TrafficSnapshot(tick * 1024, tick * 512, tick * 4096, tick * 2048)]);
                }

                PumpDispatcher(window.Dispatcher);
            }
            finally
            {
                Logger.Entry -= CountTrafficLogs;
            }

            Check(
                trafficLogCount == 0,
                "MainWindow.OnTrafficChanged updates throughput controls without emitting per-tick diagnostic log spam");

            int synchronousNotifications = 0;
            void ReentrantSubscriber(LogEntry entry)
            {
                if (entry.Message.StartsWith("reentrant-probe-", StringComparison.Ordinal))
                {
                    synchronousNotifications++;
                    Logger.Log("reentrant-probe-child");
                }
            }

            Logger.Entry += ReentrantSubscriber;
            try
            {
                Logger.Log("reentrant-probe-parent");
            }
            finally
            {
                Logger.Entry -= ReentrantSubscriber;
            }

            Check(
                synchronousNotifications == 1,
                "Logger.PublishEntry suppresses synchronous recursive subscriber notifications");
        }
        finally
        {
            window.ShutdownUiForExit();
            window.Close();
            vpn.DisposeAsync().AsTask().GetAwaiter().GetResult();
            PumpDispatcher(window.Dispatcher);
            Dispatcher.CurrentDispatcher.InvokeShutdown();
        }
    }

    /// <summary>Pumps all pending work items down to <see cref="DispatcherPriority.ApplicationIdle"/> on <paramref name="dispatcher"/>.</summary>
    /// <param name="dispatcher">Target WPF dispatcher.</param>
    static void PumpDispatcher(Dispatcher dispatcher)
    {
        var frame = new DispatcherFrame();
        _ = dispatcher.BeginInvoke(
            DispatcherPriority.ApplicationIdle,
            new DispatcherOperationCallback(static state =>
            {
                ((DispatcherFrame)state).Continue = false;
                return null;
            }),
            frame);
        Dispatcher.PushFrame(frame);
    }

    /// <summary>Verifies <c>torrc</c> and <c>sing-box</c> configuration generation, <c>.onion</c> route precedence, and dynamic conflict-free TUN subnet selection.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    static void Routing(string folder)
    {
        var endpoints = new SessionEndpoints(9250, 9253, 9251);
        string torrc = TorRcBuilder.Build(new SettingsValues(), endpoints, [], @"C:\Tools\lyrebird.exe");
        Check(torrc.Contains("ConfluxEnabled 0", StringComparison.Ordinal), "torrc disables Conflux to prevent dead-bridge unlinked circuit loops");

        var binaries = new Binaries(
            new(@"C:\Tools\tor.exe", BinarySource.Bundled, null),
            new(@"C:\Tools\lyrebird.exe", BinarySource.Bundled, null),
            new(@"C:\Tools\sing-box.exe", BinarySource.Bundled, null));
        string? singBoxExe = FindRepoSingBox();
        foreach (ProgramListMode mode in Enum.GetValues<ProgramListMode>())
        {
            var values = new SettingsValues
            {
                TunnelLists = new()
                {
                    Mode = mode,
                    Whitelist = [@"C:\Programs\browser.exe"],
                    Blacklist = [@"C:\Programs\direct.exe"]
                }
            };
            var policy = new NetworkPolicy(values, binaries);
            Check(
                policy.InfrastructurePaths.Any(static path => path.EndsWith("sing-box.exe", StringComparison.OrdinalIgnoreCase)) &&
                policy.SingBoxPaths.Any(static path => path.EndsWith("sing-box.exe", StringComparison.OrdinalIgnoreCase)) &&
                !policy.TunnelInfrastructurePaths.Any(static path => path.EndsWith("sing-box.exe", StringComparison.OrdinalIgnoreCase)) &&
                policy.TunnelInfrastructurePaths.Any(static path => path.EndsWith("tor.exe", StringComparison.OrdinalIgnoreCase)),
                $"{mode}: WFP infrastructure retains sing-box.exe while TUN direct-out infrastructure excludes sing-box.exe");

            string json = SingBoxConfigBuilder.Build(
                values,
                endpoints,
                policy,
                ["10.227.120.82"],
                defaultInterface: "Wi-Fi",
                hasUsableIpv6: true,
                hasGlobalIpv6: false);
            using JsonDocument document = JsonDocument.Parse(json);
            Check(!json.Contains("process_name") && json.Contains("process_path_regex"), $"{mode}: routing is based only on exact image locations");
            JsonElement[] routeRules = document.RootElement.GetProperty("route").GetProperty("rules").EnumerateArray().ToArray();
            JsonElement selfDropRule = routeRules[0];
            Check(
                selfDropRule.GetProperty("action").GetString() == "reject" &&
                selfDropRule.GetProperty("method").GetString() == "drop" &&
                selfDropRule.GetProperty("process_path_regex").EnumerateArray()
                    .Any(static item => item.GetString() is string pattern &&
                                        Regex.IsMatch(@"C:\Tools\sing-box.exe", pattern, RegexOptions.CultureInvariant)),
                $"{mode}: first route rule drops any self-routed sing-box.exe packet entering tun-in");
            int multicastDropIndex = Array.FindIndex(routeRules, static rule =>
                rule.GetProperty("action").GetString() == "reject" &&
                rule.TryGetProperty("method", out JsonElement methodElement) && methodElement.GetString() == "drop" &&
                rule.TryGetProperty("ip_cidr", out JsonElement cidrs) &&
                cidrs.EnumerateArray().Select(static cidr => cidr.GetString()).SequenceEqual(["224.0.0.0/4", "255.255.255.255/32", "ff00::/8"]));
            int hijackDnsIndex = Array.FindIndex(routeRules, static rule => rule.GetProperty("action").GetString() == "hijack-dns");
            Check(
                multicastDropIndex == 1 && hijackDnsIndex > multicastDropIndex,
                $"{mode}: multicast and broadcast ranges are dropped BEFORE sniff/hijack-dns so mDNS/LLMNR never leak into DNS");
            Check(
                !routeRules.Where(static rule => rule.TryGetProperty("outbound", out JsonElement outbound) && outbound.GetString() == "direct-out" && rule.TryGetProperty("process_path_regex", out _))
                    .SelectMany(static rule => rule.GetProperty("process_path_regex").EnumerateArray())
                    .Any(static item => item.GetString() is string pattern &&
                                        Regex.IsMatch(@"C:\Tools\sing-box.exe", pattern, RegexOptions.CultureInvariant)),
                $"{mode}: sing-box.exe never matches a direct-out route rule");
            Check(
                routeRules.Any(static rule => rule.GetProperty("action").GetString() == "reject" &&
                                              rule.TryGetProperty("ip_cidr", out JsonElement ipv6Element) &&
                                              ipv6Element.EnumerateArray().Select(static cidr => cidr.GetString()).SequenceEqual(["::/0"])),
                $"{mode}: direct IPv6 is rejected when TUN holds ::/0 without physical global IPv6");

            string ipv4OnlyJson = SingBoxConfigBuilder.Build(
                values with { AllowLan = true },
                endpoints,
                policy,
                ["10.227.120.82"],
                defaultInterface: "Wi-Fi",
                hasUsableIpv6: false,
                hasGlobalIpv6: false);
            using JsonDocument ipv4Document = JsonDocument.Parse(ipv4OnlyJson);
            JsonElement ipv4Tun = ipv4Document.RootElement.GetProperty("inbounds")[0];
            Check(
                ipv4Tun.GetProperty("address").EnumerateArray().Select(static address => address.GetString()).SequenceEqual(["172.19.0.1/30"]),
                $"{mode}: TUN omits IPv6 address when no physical gateway adapter has IPv6 bound");
            Check(
                ipv4Tun.GetProperty("route_exclude_address").EnumerateArray().Any(static address => address.GetString() == "ff00::/8"),
                $"{mode}: AllowLan excludes IPv6 multicast ff00::/8 alongside private ranges");

            string dualStackJson = SingBoxConfigBuilder.Build(
                values,
                endpoints,
                policy,
                ["10.227.120.82"],
                defaultInterface: "Wi-Fi",
                hasUsableIpv6: true,
                hasGlobalIpv6: true);
            using JsonDocument dualDocument = JsonDocument.Parse(dualStackJson);
            Check(
                !dualDocument.RootElement.GetProperty("route").GetProperty("rules").EnumerateArray()
                    .Any(static rule => rule.GetProperty("action").GetString() == "reject" &&
                                        rule.TryGetProperty("ip_cidr", out JsonElement ipv6Element) &&
                                        ipv6Element.EnumerateArray().Select(static cidr => cidr.GetString()).SequenceEqual(["::/0"])),
                $"{mode}: direct IPv6 is permitted when physical global IPv6 connectivity is present");

            JsonElement dns = document.RootElement.GetProperty("dns");
            Check(dns.GetProperty("final").GetString() == "tor-dns", $"{mode}: default DNS resolver stays inside Tor");
            JsonElement[] servers = dns.GetProperty("servers").EnumerateArray().ToArray();
            JsonElement torDns = servers.Single(static server => server.GetProperty("tag").GetString() == "tor-dns");
            JsonElement onionDns = servers.Single(static server => server.GetProperty("tag").GetString() == "onion-dns");
            JsonElement directDns = servers.Single(static server => server.GetProperty("tag").GetString() == "direct-dns");
            Check(
                torDns.GetProperty("type").GetString() == "https" &&
                torDns.GetProperty("detour").GetString() == "tor-out" &&
                torDns.GetProperty("server").GetString() == "9.9.9.9",
                $"{mode}: tor-dns uses Quad9 encrypted DoH detoured through Tor SOCKS");
            Check(
                onionDns.GetProperty("type").GetString() == "udp" &&
                onionDns.GetProperty("server").GetString() == "127.0.0.1" &&
                onionDns.GetProperty("server_port").GetInt32() == 9253,
                $"{mode}: onion-dns stays on loopback Tor DNSPort");
            Check(
                directDns.GetProperty("type").GetString() == "https" &&
                directDns.GetProperty("server").GetString() == "9.9.9.9",
                $"{mode}: direct-dns defaults to Quad9 DoH and never falls back to plaintext gateway UDP 53");
            JsonElement firstDnsRule = dns.GetProperty("rules")[0];
            Check(
                firstDnsRule.GetProperty("server").GetString() == "onion-dns" &&
                firstDnsRule.GetProperty("domain_suffix").EnumerateArray().Select(static suffix => suffix.GetString()).SequenceEqual([".onion", ".exit"]),
                $"{mode}: .onion and .exit names route to onion-dns");
            Check(
                document.RootElement.GetProperty("route").GetProperty("default_interface").GetString() == "Wi-Fi",
                $"{mode}: physical default interface is recorded in route configuration");
            Check(
                !NetworkPolicy.PathPatterns(policy.InfrastructurePaths).Any(static pattern => Regex.IsMatch(@"C:\Untrusted\tor.exe", pattern)),
                $"{mode}: a copied tor.exe name grants no permission");

            int onionRouteIndex = Array.FindIndex(routeRules, static rule =>
                rule.TryGetProperty("outbound", out JsonElement outbound) && outbound.GetString() == "tor-out" &&
                rule.TryGetProperty("ip_cidr", out JsonElement cidrs) &&
                cidrs.EnumerateArray().Select(static cidr => cidr.GetString()).SequenceEqual(["198.18.0.0/15"]));
            int firstUserDirectOutIndex = Array.FindIndex(routeRules, static rule =>
                rule.TryGetProperty("outbound", out JsonElement outbound) && outbound.GetString() == "direct-out" &&
                rule.TryGetProperty("process_path_regex", out JsonElement regexes) &&
                regexes.EnumerateArray().Any(static item => item.GetString() is string pattern &&
                    Regex.IsMatch(@"C:\Programs\direct.exe", pattern, RegexOptions.CultureInvariant)));
            Check(
                onionRouteIndex >= 0 && (firstUserDirectOutIndex < 0 || onionRouteIndex < firstUserDirectOutIndex),
                $"{mode}: .onion virtual CIDR route precedes user direct-out process rules so .onion addresses never leak directly");

            if (singBoxExe is not null)
            {
                (string VariantName, string VariantJson)[] variants =
                [
                    ("linklocal6", json),
                    ("ipv4only", ipv4OnlyJson),
                    ("dualstack", dualStackJson)
                ];
                foreach ((string variantName, string variantJson) in variants)
                {
                    string configPath = Path.Combine(folder, $"sing-box-{mode}-{variantName}.json");
                    File.WriteAllText(configPath, variantJson);
                    VerifySingBoxConfig(singBoxExe, configPath, $"{mode} ({variantName}): sing-box check accepted generated configuration");
                }
            }
        }

        Check(
            !NetworkProbe.TryParseIpv4Cidr("198.18/15", out _, out _, out _, out _) &&
            !NetworkProbe.TryParseIpv4Cidr("172.19.1/30", out _, out _, out _, out _) &&
            !NetworkProbe.IsValidTunIpv4HostCidr("172.19.0.0/30", out _, out _, out _, out _) &&
            !NetworkProbe.IsValidTunIpv4HostCidr("172.19.0.3/30", out _, out _, out _, out _) &&
            !NetworkProbe.IsValidTunIpv4HostCidr("169.254.1.1/30", out _, out _, out _, out _) &&
            !NetworkProbe.IsValidOnionMapRange("10.0.0.0/15", out _, out _, out _),
            "Strict CIDR validators reject inet_aton shorthand, /30 network/broadcast addresses, link-local TUNs, and RFC 1918 OnionMapRanges");
        Check(
            NetworkProbe.TrySplitHostPort("[2001:db8::42]:8443", out string splitIpv6Host, out int splitIpv6Port) &&
            splitIpv6Host == "2001:db8::42" && splitIpv6Port == 8443 &&
            NetworkProbe.TrySplitHostPort("bridge.example.com:443", out string splitDnsHost, out int splitDnsPort) &&
            splitDnsHost == "bridge.example.com" && splitDnsPort == 443 &&
            !NetworkProbe.TrySplitHostPort("2001:db8::42", out _, out _),
            "Centralized NetworkProbe.TrySplitHostPort parses bracketed IPv6 and host:port while rejecting unbracketed IPv6");
        Check(NetworkProbe.TryParseIpv4Cidr("172.19.0.1/20", out _, out _, out uint hyperVStart, out uint hyperVEnd), "CIDR parser computes Hyper-V /20 network bounds");
        Check(NetworkProbe.TryParseIpv4Cidr("10.240.137.70/24", out _, out _, out uint lanStart, out uint lanEnd), "CIDR parser computes physical LAN /24 network bounds");
        NetworkProbe.OccupiedIpv4Range[] nonConflictingOccupied =
        [
            new(lanStart, lanEnd, "Wi-Fi", "10.240.137.70/24")
        ];
        Check(
            NetworkProbe.SelectConflictFreeTunIpv4Cidr("172.19.0.1/30", occupiedOverride: nonConflictingOccupied) == "172.19.0.1/30",
            "Preferred TUN IPv4 CIDR is preserved when no adapter subnet overlaps it");

        NetworkProbe.OccupiedIpv4Range[] hyperVConflict =
        [
            new(lanStart, lanEnd, "Wi-Fi", "10.240.137.70/24"),
            new(hyperVStart, hyperVEnd, "vEthernet (Default Switch)", "172.19.0.1/20")
        ];
        string relocated = NetworkProbe.SelectConflictFreeTunIpv4Cidr("172.19.0.1/30", occupiedOverride: hyperVConflict);
        Check(
            relocated != "172.19.0.1/30" &&
            NetworkProbe.TryParseIpv4Cidr(relocated, out _, out int relocatedPrefix, out uint relocatedStart, out uint relocatedEnd) &&
            relocatedPrefix == 30 &&
            (relocatedStart > hyperVEnd || relocatedEnd < hyperVStart),
            $"Hyper-V 172.19.0.1/20 collision automatically relocates TUN IPv4 to non-overlapping /30 ({relocated})");

        NetworkProbe.TryParseIpv4Cidr("172.16.0.0/12", out _, out _, out uint rfc172Start, out uint rfc172End);
        NetworkProbe.TryParseIpv4Cidr("10.0.0.0/8", out _, out _, out uint rfc10Start, out uint rfc10End);
        NetworkProbe.TryParseIpv4Cidr("192.168.0.0/16", out _, out _, out uint rfc192Start, out uint rfc192End);
        NetworkProbe.TryParseIpv4Cidr("198.18.0.0/15", out _, out _, out uint onionRangeStart, out uint onionRangeEnd);
        NetworkProbe.OccupiedIpv4Range[] partialRfc1918 =
        [
            new(rfc172Start, rfc172End, "Corp172", "172.16.0.0/12"),
            new(rfc10Start, rfc10End, "Corp10", "10.0.0.0/8"),
            new(onionRangeStart, onionRangeEnd, "Tor OnionMapRange", "198.18.0.0/15")
        ];
        Check(
            NetworkProbe.SelectConflictFreeTunIpv4Cidr("172.19.0.1/30", occupiedOverride: partialRfc1918) == "192.168.240.1/30",
            "When 172.16/12 and 10/8 are occupied, TUN selects remaining RFC 1918 space (192.168.240.1/30) before CGNAT");

        NetworkProbe.OccupiedIpv4Range[] saturatedRfc1918 =
        [
            new(rfc172Start, rfc172End, "Corp172", "172.16.0.0/12"),
            new(rfc10Start, rfc10End, "Corp10", "10.0.0.0/8"),
            new(rfc192Start, rfc192End, "Corp192", "192.168.0.0/16"),
            new(onionRangeStart, onionRangeEnd, "Tor OnionMapRange", "198.18.0.0/15")
        ];
        var rejectedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "100.100.240.1/30" };
        string cgnatFallback = NetworkProbe.SelectConflictFreeTunIpv4Cidr("172.19.0.1/30", rejectedCidrs: rejectedSet, occupiedOverride: saturatedRfc1918);
        Check(
            cgnatFallback.StartsWith("100.", StringComparison.Ordinal) && cgnatFallback != "100.100.240.1/30",
            $"When all RFC 1918 ranges are occupied and a candidate is rejected, TUN falls back cleanly to CGNAT ({cgnatFallback})");

        IReadOnlyList<NetworkProbe.OccupiedIpv4Range> liveOccupied = NetworkProbe.GetOccupiedIpv4Subnets("TorVPN");
        string liveSelected = NetworkProbe.SelectConflictFreeTunIpv4Cidr(SingBoxConfigBuilder.TunIpv4, "TorVPN", occupiedOverride: liveOccupied);
        Check(
            NetworkProbe.TryParseIpv4Cidr(liveSelected, out _, out _, out uint liveStart, out uint liveEnd) &&
            liveOccupied.All(occupied => liveStart > occupied.End || liveEnd < occupied.Start),
            $"Live host adapter scan selects zero-overlap TUN IPv4 ({liveSelected})");

        NetworkProbe.OccupiedIpv4Range[] onionOccupied =
        [
            new(onionRangeStart, onionRangeEnd, "FakeIPAdapter", "198.18.0.0/15")
        ];
        string relocatedOnion = NetworkProbe.SelectConflictFreeOnionMapRange("198.18.0.0/15", occupiedOverride: onionOccupied);
        Check(
            relocatedOnion != "198.18.0.0/15" &&
            NetworkProbe.TryParseIpv4Cidr(relocatedOnion, out _, out int relocatedOnionPrefix, out uint relocatedOnionStart, out uint relocatedOnionEnd) &&
            relocatedOnionPrefix <= 16 &&
            (relocatedOnionStart > onionRangeEnd || relocatedOnionEnd < onionRangeStart),
            $"Conflicting 198.18.0.0/15 adapter relocates OnionMapRange to non-RFC1918 /<=16 block ({relocatedOnion})");
        Check(
            NetworkProbe.SelectConflictFreeOnionMapRange("10.0.0.0/15", occupiedOverride: []) == "198.18.0.0/15" &&
            NetworkProbe.SelectConflictFreeOnionMapRange("224.0.0.0/15", occupiedOverride: []) == "198.18.0.0/15",
            "RFC 1918 and multicast OnionMapRange overrides are rejected so AllowLan and multicast drop rules never affect .onion traffic");

        var lowMtuSettings = new SettingsValues { Mtu = 900 };
        using (JsonDocument ipv6MtuDocument = JsonDocument.Parse(SingBoxConfigBuilder.Build(lowMtuSettings, endpoints, new NetworkPolicy(lowMtuSettings, binaries), ["9.9.9.9"], hasUsableIpv6: true, hasGlobalIpv6: true)))
        using (JsonDocument ipv4MtuDocument = JsonDocument.Parse(SingBoxConfigBuilder.Build(lowMtuSettings, endpoints, new NetworkPolicy(lowMtuSettings, binaries), ["9.9.9.9"], hasUsableIpv6: false, hasGlobalIpv6: false)))
        {
            Check(
                ipv6MtuDocument.RootElement.GetProperty("inbounds")[0].GetProperty("mtu").GetInt32() == 1280 &&
                ipv4MtuDocument.RootElement.GetProperty("inbounds")[0].GetProperty("mtu").GetInt32() == 900,
                "SingBoxConfigBuilder enforces RFC 8200 minimum MTU 1280 when IPv6 is enabled on TUN while preserving custom IPv4-only MTU");
        }

        var pathSingBinaries = new Binaries(
            new(@"C:\Tools\tor.exe", BinarySource.Bundled, null),
            new(@"C:\Tools\lyrebird.exe", BinarySource.Bundled, null),
            new(@"C:\BadPath\sing-box.exe", BinarySource.SystemPath, "1.0"));
        pathSingBinaries.RegisterInfrastructurePath(@"C:\BadPath\sing-box.exe");
        List<string> registeredCallbacks = [];
        pathSingBinaries.InfrastructurePathRegistered = path => registeredCallbacks.Add(path);
        Binaries fallbackSingBinaries = pathSingBinaries.WithBundledSingBoxFallback(@"C:\Bundled\sing-box.exe");
        Check(
            fallbackSingBinaries.SingBox.Source == BinarySource.Bundled &&
            !fallbackSingBinaries.InfrastructurePaths.Any(static path => path.Contains("BadPath", StringComparison.OrdinalIgnoreCase)) &&
            fallbackSingBinaries.InfrastructurePaths.Any(static path => path.EndsWith(@"Bundled\sing-box.exe", StringComparison.OrdinalIgnoreCase)) &&
            registeredCallbacks.Any(static path => path.EndsWith(@"Bundled\sing-box.exe", StringComparison.OrdinalIgnoreCase)),
            "WithBundledSingBoxFallback purges faulty PATH sing-box from infrastructure and synchronously notifies WFP permit listeners");

        var customOnionEndpoints = new SessionEndpoints(9250, 9253, 9251, relocatedOnion);
        string relocatedTorRc = TorRcBuilder.Build(new SettingsValues(), customOnionEndpoints, [], @"C:\Tools\lyrebird.exe");
        Check(
            relocatedTorRc.Contains($"VirtualAddrNetworkIPv4 {relocatedOnion}", StringComparison.Ordinal),
            "torrc uses session-resolved conflict-free OnionMapRange");

        Check(
            !NetworkProbe.IsGlobalUnicastIpv6(IPAddress.Parse("fd00::1")) &&
            NetworkProbe.IsGlobalUnicastIpv6(IPAddress.Parse("2620:fe::fe")),
            "Global IPv6 check excludes fc00::/7 Unique Local Addresses while accepting public IPv6");
        Check(NetworkProbe.TryParseIpv6Cidr("fdfe:dcba:9876::/48", out _, out _, out UInt128 ula48Start, out UInt128 ula48End), "IPv6 CIDR parser computes /48 ULA bounds");
        NetworkProbe.OccupiedIpv6Range[] occupiedIpv6 =
        [
            new(ula48Start, ula48End, "OtherVpnTun", "fdfe:dcba:9876::/48")
        ];
        string relocatedIpv6 = NetworkProbe.SelectConflictFreeTunIpv6Cidr("fdfe:dcba:9876::1/126", occupiedOverride: occupiedIpv6);
        Check(
            !relocatedIpv6.StartsWith("fdfe:dcba:9876:", StringComparison.OrdinalIgnoreCase) &&
            NetworkProbe.TryParseIpv6Cidr(relocatedIpv6, out _, out int relocatedIpv6Length, out UInt128 relocatedIpv6Start, out UInt128 relocatedIpv6End) &&
            relocatedIpv6Length == 126 &&
            (relocatedIpv6Start > ula48End || relocatedIpv6End < ula48Start),
            $"Overlapping /48 IPv6 ULA prefix relocates TUN IPv6 to distinct ULA /48 ({relocatedIpv6})");

        if (singBoxExe is not null)
        {
            string relocatedJson = SingBoxConfigBuilder.Build(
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
            VerifySingBoxConfig(singBoxExe, relocatedPath, "sing-box check accepts relocated TUN subnet + fallback adapter configuration");
        }
    }

    /// <summary>Verifies bridge line parsing, DoH wireformat parsing and validation, conditional fallback plans, and hostname filtering.</summary>
    static void Bridges()
    {
        // Shared TorBridgeLine parser, directive stripping, and transport classification contracts:
        Check(
            TorBridgeLine.TryParse(
                "Bridge webtunnel [2001:db8::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example/p ver=0.0.2",
                out TorBridgeLine? parsedBridge) &&
            parsedBridge is not null &&
            parsedBridge.Transport == "webtunnel" &&
            parsedBridge.Endpoint == "[2001:db8::1]:443" &&
            parsedBridge.Fingerprint == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" &&
            parsedBridge.UsesPlaceholderAddress &&
            parsedBridge.ExtractHostnames().Contains("bridge.example", StringComparer.OrdinalIgnoreCase) &&
            TorBridgeLine.StripDirective("Bridge   obfs4 1.2.3.4:443") == "obfs4 1.2.3.4:443" &&
            TorBridgeLine.TryParse("snowflake 192.0.2.3:80", out TorBridgeLine? snowflakeBridge) &&
            snowflakeBridge is { IsSnowflake: true, IsMeek: false },
            "TorBridgeLine parses transport/endpoint/fingerprint/hostnames, strips leading Bridge, and classifies transports");

        Check(
            EncryptedDns.SelectDirectResolver(["9.9.9.11", "149.112.112.11"]) == "9.9.9.11" &&
            EncryptedDns.SelectTorResolver(["9.9.9.11", "149.112.112.11"]) == "9.9.9.9" &&
            EncryptedDns.SelectDirectResolver(["1.1.1.1"]) == "1.1.1.1" &&
            EncryptedDns.OrderedResolvers(["9.9.9.11"])[0] == "9.9.9.11",
            "Encrypted DNS honours adapter-configured Quad9 ECS (9.9.9.11) directly and uses no-ECS Quad9 (9.9.9.9) inside Tor");

        byte[] query = EncryptedDns.BuildWireQuery("example.com");
        byte[] answerTail = [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34];
        byte[] response = new byte[query.Length + answerTail.Length];
        Buffer.BlockCopy(query, 0, response, 0, query.Length);
        response[2] = 0x81;
        response[3] = 0x80;
        response[6] = 0x00;
        response[7] = 0x01;
        Buffer.BlockCopy(answerTail, 0, response, query.Length, answerTail.Length);
        IReadOnlyList<IPAddress> parsedIps = EncryptedDns.ParseWireAnswerARecords(response);
        Check(parsedIps.Count == 1 && parsedIps[0].ToString() == "93.184.216.34", "RFC 8484 DNS wireformat parser decodes compressed A-record answers");

        var direct = new SettingsValues { BridgeMode = BridgeMode.None };
        Check(BridgeProvider.CandidateModes(direct).SequenceEqual([BridgeMode.None]), "Direct mode never switches to bridges implicitly");
        Check(
            BridgeProvider.ResolveAsync(direct, CancellationToken.None, fallbackAttempt: 3).GetAwaiter().GetResult().Lines.Count == 0,
            "Direct mode stays unbridged across retries");

        var custom = new SettingsValues
        {
            BridgeMode = BridgeMode.Custom,
            CustomBridges = ["webtunnel [2001:db8::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example/path ver=0.0.2"]
        };
        IReadOnlyList<BridgeMode> candidates = BridgeProvider.CandidateModes(custom);
        Check(
            candidates.SequenceEqual([BridgeMode.Custom, BridgeMode.Obfs4, BridgeMode.Meek, BridgeMode.Snowflake]) &&
            !candidates.Contains(BridgeMode.None),
            "Default custom bridge failover rotates through Obfs4, Meek, and Snowflake without ever falling back to unbridged Tor");

        BridgeSet attempt0 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 0).GetAwaiter().GetResult();
        BridgeSet attempt1 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 1).GetAwaiter().GetResult();
        BridgeSet attempt2 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 2).GetAwaiter().GetResult();
        BridgeSet attempt3 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 3).GetAwaiter().GetResult();
        BridgeSet attempt4 = BridgeProvider.ResolveAsync(custom, CancellationToken.None, fallbackAttempt: 4).GetAwaiter().GetResult();

        Check(attempt0.EffectiveMode == BridgeMode.Custom && attempt0.Lines.Count == 1 && attempt0.Lines[0].StartsWith("webtunnel ", StringComparison.Ordinal), "First attempt uses the user's configured custom bridges");
        Check(attempt1.EffectiveMode == BridgeMode.Obfs4 && attempt1.Lines.All(static line => line.StartsWith("obfs4 ", StringComparison.OrdinalIgnoreCase)), "Second attempt falls back to Obfs4 bridges by default when custom bridges fail");
        Check(attempt2.EffectiveMode == BridgeMode.Meek && attempt2.Lines.All(static line => line.Contains("targets=", StringComparison.Ordinal)), "Third attempt falls back to Meek with shuffled mixed fronts");
        Check(attempt3.EffectiveMode == BridgeMode.Snowflake && attempt3.Lines.All(static line => line.StartsWith("snowflake ", StringComparison.OrdinalIgnoreCase)), "Fourth attempt falls back to Snowflake bridges");
        Check(attempt4.EffectiveMode == BridgeMode.Custom, "Full fallback cycle wraps back to re-check the user's primary custom bridges");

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
        BridgeFallbacks multiFallbacks = BridgeFallbacks.Default
            .WithRule(BridgeMode.Meek, meekRule)
            .WithRule(BridgeMode.Custom, customStayRule);

        BridgePlan meekPlan = BridgeProvider.BuildPlan(custom with { BridgeMode = BridgeMode.Meek, BridgeFallbacks = multiFallbacks });
        Check(
            meekPlan.Stages.Count == 2 &&
            meekPlan.Stages[0].Mode == BridgeMode.Meek && meekPlan.Stages[0].Timeout == TimeSpan.FromSeconds(120) &&
            meekPlan.Stages[1].Mode == BridgeMode.Obfs4 && meekPlan.Stages[1].Timeout == TimeSpan.FromSeconds(60) &&
            meekPlan.EndAction == BridgeFallbackEndAction.RestartChain && meekPlan.TerminalStayMode is null,
            "Selection-specific Meek rule ('meek 120s -> obfs4 60s -> restart') executes independently of Custom rules");

        BridgePlan customPlan = BridgeProvider.BuildPlan(custom with { BridgeFallbacks = multiFallbacks });
        Check(
            customPlan.Stages.Count == 2 &&
            customPlan.Stages[0].Mode == BridgeMode.Custom && customPlan.Stages[0].Timeout == TimeSpan.FromSeconds(30) &&
            customPlan.Stages[1].Mode == BridgeMode.Meek && customPlan.Stages[1].Timeout == TimeSpan.FromSeconds(45) &&
            customPlan.EndAction == BridgeFallbackEndAction.StayObfs4 &&
            customPlan.TerminalStayMode == BridgeMode.Obfs4,
            "Selection-specific Custom rule honours disabled steps and terminal Stay-Forever mode");

        var obfs4WithoutCustomLines = new SettingsValues { BridgeMode = BridgeMode.Obfs4, CustomBridges = [] };
        Check(
            BridgeProvider.CandidateModes(obfs4WithoutCustomLines).SequenceEqual([BridgeMode.Obfs4, BridgeMode.Meek, BridgeMode.Snowflake]),
            "Fallback candidate list omits Custom when no custom bridge lines are configured");

        Check(
            VpnService.StallAllowance(attempt0.Lines) == TimeSpan.FromSeconds(30) &&
            VpnService.StallAllowance(attempt3.Lines) == TimeSpan.FromSeconds(90) &&
            VpnService.StallAllowance(attempt2.Lines) == TimeSpan.FromSeconds(45),
            "Stall allowance follows the active attempt's transport lines rather than the static profile setting");

        Check(
            TorRunner.TryExtractFailedBridgeKey(
                "Dec 07 12:05:37.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing bridge.example:443: dial tcp 192.0.2.10:443: connectex: timeout")
            == "bridge.example:443",
            "Lyrebird dial-error parser extracts distinct bridge endpoint");
        Check(
            TorRunner.TryExtractFailedBridgeKey(
                "Dec 07 12:26:47.000 [warn] Proxy Client: unable to connect OR connection (handshaking (proxy)) with 45.145.95.6:27015 ID=<none> RSA_ID=C5B7CD6946FF10C5B3E89691A7D3F2C122D2117C")
            == "45.145.95.6:27015",
            "Tor OR proxy failure parser extracts distinct bridge endpoint");

        var partialResolved = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase)
        {
            ["alive.bridge.example"] = IPAddress.Parse("198.51.100.10"),
            ["1098762253.rsc.cdn77.org"] = IPAddress.Parse("198.51.100.20"),
            ["www.datapacket.com"] = IPAddress.Parse("198.51.100.21"),
            ["stun.telnyx.com"] = IPAddress.Parse("198.51.100.22"),
            ["1603026938.rsc.cdn77.org"] = IPAddress.Parse("198.51.100.30"),
            ["www.cdn77.com"] = IPAddress.Parse("198.51.100.31")
        };
        string[] mixedBridges =
        [
            "webtunnel [2001:db8::1]:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://dead.bridge.example/secret ver=0.0.2",
            "webtunnel [2001:db8::2]:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://alive.bridge.example/secret ver=0.0.2",
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=dead.front.example,www.datapacket.com ice=stun:dead.stun.example:3478,stun:stun.telnyx.com:3478",
            "meek_lite 192.0.2.20:80 targets=https://1603026938.rsc.cdn77.org|dead.cdn.example+www.cdn77.com utls=HelloRandomizedALPN"
        ];
        List<(string Name, IPAddress Address)>? writtenHosts = null;
        (IReadOnlyList<string> usableBridges, int resolvedCount) = BridgeNameResolver.FilterAndWriteResolvedBridges(
            mixedBridges,
            partialResolved,
            entries => { writtenHosts = [.. entries]; return true; });
        Check(
            usableBridges.Count == 3 &&
            resolvedCount == 6 &&
            writtenHosts is { Count: 6 } &&
            !usableBridges.Any(static line => line.Contains("dead.", StringComparison.OrdinalIgnoreCase)) &&
            BridgeNameResolver.HostnamesIn(usableBridges).All(partialResolved.ContainsKey),
            "Single dead custom bridge, front, or STUN domain is stripped while healthy bridges proceed with zero unresolved names");

        (IReadOnlyList<string> ipOnlySurvived, _) = BridgeNameResolver.FilterAndWriteResolvedBridges(
            [
                "obfs4 198.51.100.50:443 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=example iat-mode=0",
                "webtunnel [2001:db8::2]:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://alive.bridge.example/secret ver=0.0.2"
            ],
            partialResolved,
            static _ => false);
        Check(ipOnlySurvived.Count == 1 && ipOnlySurvived[0].StartsWith("obfs4 ", StringComparison.Ordinal), "Locked hosts file keeps IP-addressed bridges working without leaking hostname lookups");

        bool hostsLockDetected = false;
        try
        {
            BridgeNameResolver.FilterAndWriteResolvedBridges(
                ["webtunnel [2001:db8::2]:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://alive.bridge.example/secret ver=0.0.2"],
                partialResolved,
                static _ => false);
        }
        catch (HostsFileLockedException)
        {
            hostsLockDetected = true;
        }

        Check(hostsLockDetected, "Locked hosts file raises HostsFileLockedException for immediate fallback to IP-based bridges");

        Check(
            EncryptedDns.NormalizeResolverAddress("https://[2620:fe::fe]/dns-query") == "2620:fe::fe" &&
            EncryptedDns.NormalizeResolverAddress("not-an-ip.example") is null &&
            EncryptedDns.NormalizeResolverAddress("fe80::1%12") is null &&
            EncryptedDns.NormalizeResolverAddress("224.0.0.1") is null &&
            EncryptedDns.FormatUriHost("2620:fe::fe") == "[2620:fe::fe]" &&
            EncryptedDns.SelectDirectResolver(["2620:fe::fe", "9.9.9.11"], allowIpv6: false) == "9.9.9.11",
            "EncryptedDns normalizes IPv6 DoH addresses, rejects zone-ID/link-local/multicast/domain overrides, and keeps IPv4 direct-dns on IPv4-only hosts");

        byte[] servfailPacket = (byte[])response.Clone();
        servfailPacket[3] = 0x82;
        byte[] queryEchoPacket = (byte[])response.Clone();
        queryEchoPacket[2] = 0x01;
        byte[] truncatedFlagPacket = (byte[])response.Clone();
        truncatedFlagPacket[2] = 0x83;
        byte[] truncatedPayloadPacket = response[..^2];
        Check(
            EncryptedDns.ParseWireAnswerRecordsWithRcode(response).Rcode == 0 &&
            EncryptedDns.ParseWireAnswerRecordsWithRcode(servfailPacket).Rcode == 2 &&
            EncryptedDns.ParseWireAnswerRecordsWithRcode(queryEchoPacket).Rcode == -1 &&
            EncryptedDns.ParseWireAnswerRecordsWithRcode(truncatedFlagPacket).Rcode == -1 &&
            EncryptedDns.ParseWireAnswerRecordsWithRcode(truncatedPayloadPacket).Rcode == -1,
            "DNS wireformat parser distinguishes NOERROR/SERVFAIL and rejects QR=0 query echoes, TC=1 truncation, and truncated RDATA");

        var prefixedCustom = new SettingsValues
        {
            BridgeMode = BridgeMode.Custom,
            CustomBridges = ["Bridge webtunnel 192.0.2.3:1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://bridge.example/path ver=0.0.2"]
        };
        BridgeSet resolvedPrefixed = BridgeProvider.ResolveAsync(prefixedCustom, CancellationToken.None).GetAwaiter().GetResult();
        string prefixedTorRc = TorRcBuilder.Build(prefixedCustom, new SessionEndpoints(9250, 9253, 9251), prefixedCustom.CustomBridges, @"C:\Tools\lyrebird.exe");
        Check(
            resolvedPrefixed.Lines[0].StartsWith("webtunnel ", StringComparison.Ordinal) &&
            prefixedTorRc.Contains("Bridge webtunnel 192.0.2.3:1", StringComparison.Ordinal) &&
            !prefixedTorRc.Contains("Bridge Bridge ", StringComparison.Ordinal) &&
            VpnService.StallAllowance(["Bridge snowflake 192.0.2.3:80"]) == TimeSpan.FromSeconds(90),
            "Leading 'Bridge ' directives pasted from torrc/Tor Browser are stripped cleanly everywhere");

        Check(
            TorRunner.TryExtractFailedBridgeKey(
                "Dec 16 12:00:00.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing [2001:db8::99]:8443: connectex: timeout")
            == "[2001:db8::99]:8443",
            "Lyrebird dial-error parser extracts bracketed IPv6 bridge endpoints");

        string[] twoWebTunnels =
        [
            "webtunnel 192.0.2.3:1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://dead.bridge.example/secret ver=0.0.2",
            "webtunnel 192.0.2.3:1 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB url=https://alive.bridge.example/secret ver=0.0.2"
        ];
        string[] singleDeadLogs =
        [
            "Dec 16 12:00:01.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing dead.bridge.example:443: dial tcp 198.51.100.9:443: connectex: timeout",
            "Dec 16 12:00:01.100 [warn] Proxy Client: unable to connect OR connection (handshaking (proxy)) with 192.0.2.3:1 ID=<none> RSA_ID=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ];
        HashSet<int> failedWebTunnelSet = TorRunner.MatchFailedBridgeIndices(twoWebTunnels, singleDeadLogs);
        Check(
            failedWebTunnelSet.SetEquals([0]),
            "One dead WebTunnel bridge logging both lyrebird dial error and Tor OR failure counts as 1 failed bridge (index 0), never aborting healthy sibling");

        IReadOnlyList<string> meekMixedLines = MeekFronts.ApplyTo(
            ["meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net"],
            MeekFronts.Mixed);
        Check(
            meekMixedLines[0].StartsWith("meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE targets=", StringComparison.Ordinal),
            "MeekFronts.ApplyTo preserves position-2 bridge fingerprint ahead of targets= argument");
        HashSet<int> singleFrontDialFail = TorRunner.MatchFailedBridgeIndices(
            meekMixedLines,
            ["Dec 16 12:00:02.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing www.phpmyadmin.net:443: timeout"]);
        HashSet<int> fullMeekOrFail = TorRunner.MatchFailedBridgeIndices(
            meekMixedLines,
            ["Dec 16 12:00:15.000 [warn] Proxy Client: unable to connect OR connection (handshaking (proxy)) with 192.0.2.20:80 ID=97700DFE9F483596DDA6264C4D7DF7641E1E39CE"]);
        Check(
            singleFrontDialFail.Count == 0 && fullMeekOrFail.SetEquals([0]),
            "Multi-front Meek bridge ignores single-front lyrebird dial rotation errors and only marks line failed on full OR connection failure");

        Check(
            !AppConstants.NeutralHttpUserAgent.Contains("tor", StringComparison.OrdinalIgnoreCase) &&
            !AppConstants.HttpUserAgent.Contains("tor", StringComparison.OrdinalIgnoreCase),
            "Outgoing HTTP User-Agent carries zero Tor or application-identifying tokens");

        bool rejectedEmptyBridgedTorRc = false;
        try
        {
            _ = TorRcBuilder.Build(
                new SettingsValues { BridgeMode = BridgeMode.Obfs4 },
                new SessionEndpoints(9250, 9253, 9251),
                ["# comment only", "   ", "Bridge   "],
                @"C:\Tools\lyrebird.exe");
        }
        catch (EmptyCustomBridgesException)
        {
            rejectedEmptyBridgedTorRc = true;
        }

        Check(rejectedEmptyBridgedTorRc, "TorRcBuilder refuses to emit an unbridged or 0-Bridge torrc whenever BridgeMode != None");

        string[] positionalAndAmpLines =
        [
            "obfs4 relay.positional.example:8443 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=example iat-mode=0",
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.torproject.net/ ampcache=https://amp.cache.example/ sqsqueue=https://sqs.us-east-1.amazonaws.com/queue ice=stun:stun.voip.blackberry.com:3478"
        ];
        IReadOnlyList<string> extractedPositionalNames = BridgeNameResolver.HostnamesIn(positionalAndAmpLines);
        Check(
            extractedPositionalNames.Contains("relay.positional.example", StringComparer.OrdinalIgnoreCase) &&
            extractedPositionalNames.Contains("amp.cache.example", StringComparer.OrdinalIgnoreCase) &&
            extractedPositionalNames.Contains("sqs.us-east-1.amazonaws.com", StringComparer.OrdinalIgnoreCase),
            "BridgeNameResolver extracts positional bridge hostnames plus Snowflake ampcache= and sqsqueue= domains");

        List<(string Name, IPAddress Address)>? dualStackWritten = null;
        var multiFamilyMap = new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase)
        {
            ["relay.positional.example"] = [IPAddress.Parse("198.51.100.77"), IPAddress.Parse("2001:db8::77")],
            ["snowflake-broker.torproject.net"] = [IPAddress.Parse("198.51.100.88"), IPAddress.Parse("2001:db8::88")],
            ["amp.cache.example"] = [IPAddress.Parse("198.51.100.89")],
            ["sqs.us-east-1.amazonaws.com"] = [IPAddress.Parse("198.51.100.90")],
            ["stun.voip.blackberry.com"] = [IPAddress.Parse("198.51.100.91")]
        };
        (IReadOnlyList<string> rewrittenPositional, _) = BridgeNameResolver.FilterAndWriteResolvedBridgesMulti(
            positionalAndAmpLines,
            multiFamilyMap,
            entries => { dualStackWritten = [.. entries]; return true; });
        Check(
            rewrittenPositional.Count == 2 &&
            rewrittenPositional[0].StartsWith("obfs4 198.51.100.77:8443 ", StringComparison.Ordinal) &&
            dualStackWritten is not null &&
            dualStackWritten.Any(static entry => entry.Name.Equals("snowflake-broker.torproject.net", StringComparison.OrdinalIgnoreCase) &&
                                                 entry.Address.AddressFamily == AddressFamily.InterNetwork) &&
            dualStackWritten.Any(static entry => entry.Name.Equals("snowflake-broker.torproject.net", StringComparison.OrdinalIgnoreCase) &&
                                                 entry.Address.AddressFamily == AddressFamily.InterNetworkV6),
            "Positional bridge hostnames rewrite to numeric IP literals and dual-stack hosts write both A and AAAA entries");

        IReadOnlyList<string> singleTargetMeek = MeekFronts.ApplyTo(
            ["meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net"],
            "www.phpmyadmin.net");
        HashSet<int> singleTargetFail = TorRunner.MatchFailedBridgeIndices(
            singleTargetMeek,
            ["Dec 16 12:00:02.000 [err] Managed proxy \"lyrebird.exe\": Error dialing: error dialing www.phpmyadmin.net:443: timeout"]);
        Check(
            TorRunner.EarlyBridgeFailureMaxProgress >= 15 && singleTargetFail.SetEquals([0]),
            "EarlyBridgeFailureMaxProgress sits past local 10% conn_done_pt and single-front targets= dial failures match accurately");

        string[] iceAndSingleLabel =
        [
            "webtunnel 192.0.2.3:1 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://corpintranet/secret",
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.datapacket.com ice=stun:[2001:db8::1]:3478,stun.telnyx.com:3478"
        ];
        IReadOnlyList<string> extractedNames = BridgeNameResolver.HostnamesIn(iceAndSingleLabel);
        (IReadOnlyList<string> filteredSingleLabel, _) = BridgeNameResolver.FilterAndWriteResolvedBridges(
            iceAndSingleLabel,
            partialResolved,
            static _ => true);
        Check(
            extractedNames.Contains("corpintranet", StringComparer.OrdinalIgnoreCase) &&
            extractedNames.Contains("stun.telnyx.com", StringComparer.OrdinalIgnoreCase) &&
            !extractedNames.Contains("2001:db8::1", StringComparer.OrdinalIgnoreCase) &&
            filteredSingleLabel.Count == 1 &&
            filteredSingleLabel[0].StartsWith("snowflake ", StringComparison.Ordinal),
            "BridgeNameResolver blocks unresolved single-label hostnames from leaking to corporate DNS/LLMNR and parses bare/IPv6 STUN endpoints");
    }

    /// <summary>Locates <c>sing-box.exe</c> either alongside the executable or inside the repository's <c>AppData\Tools</c> tree.</summary>
    /// <returns>Full path to <c>sing-box.exe</c>, or <c>null</c> when unavailable.</returns>
    static string? FindRepoSingBox()
    {
        if (File.Exists(AppPaths.BundledSingBoxExe))
        {
            return AppPaths.BundledSingBoxExe;
        }

        return FindRepoFile(Path.Combine("AppData", "Tools", "sing-box", "sing-box.exe"));
    }

    /// <summary>Walks parent directories from the executable and working directories to find <paramref name="relativePath"/>.</summary>
    /// <param name="relativePath">Repository-relative file path.</param>
    /// <returns>Resolved full path when found; otherwise <c>null</c>.</returns>
    static string? FindRepoFile(string relativePath)
    {
        string[] searchRoots = [AppContext.BaseDirectory, Environment.CurrentDirectory];
        foreach (string start in searchRoots)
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

    /// <summary>Validates a generated <c>sing-box</c> JSON configuration file by invoking <c>sing-box check -c</c> with a bounded timeout.</summary>
    /// <param name="singBoxExe">Path to <c>sing-box.exe</c>.</param>
    /// <param name="configPath">Generated configuration JSON path.</param>
    /// <param name="description">Assertion label reported on pass or failure.</param>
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

    /// <summary>Opens a required embedded manifest resource from the main application assembly.</summary>
    /// <param name="resourceName">Logical embedded resource name.</param>
    /// <returns>Readable resource stream.</returns>
    static Stream OpenRequiredResource(string resourceName) =>
        typeof(App).Assembly.GetManifestResourceStream(resourceName)
        ?? throw new InvalidOperationException($"Missing required manifest resource: {resourceName}");

    /// <summary>Looks up a required <see cref="ShowInUIEntry"/> by key or throws if absent.</summary>
    /// <param name="key">Expected <c>TypeName.MemberName</c> setting key.</param>
    /// <returns>Matching <see cref="ShowInUIEntry"/>.</returns>
    static ShowInUIEntry RequireEntry(string key) =>
        ShowInUIRegistry.Find(key)
        ?? throw new InvalidOperationException($"Missing expected [ShowInUI] entry: {key}");

    /// <summary>Canonicalizes <paramref name="path"/> and throws if resolution returns <c>null</c>.</summary>
    /// <param name="path">Target filesystem path.</param>
    /// <returns>Canonicalized filesystem path.</returns>
    static string RequireCanonicalPath(string path) =>
        ExecutablePaths.Canonicalize(path)
        ?? throw new InvalidOperationException($"Could not canonicalize path: {path}");

    /// <summary>Creates or opens a writable subkey under <paramref name="parent"/>, throwing if Windows returns <c>null</c>.</summary>
    /// <param name="parent">Parent registry key.</param>
    /// <param name="subKeyPath">Relative subkey path.</param>
    /// <returns>Writable <see cref="RegistryKey"/> handle.</returns>
    static RegistryKey RequireCreatedSubKey(RegistryKey parent, string subKeyPath) =>
        parent.CreateSubKey(subKeyPath, writable: true)
        ?? throw new InvalidOperationException($"Could not create registry subkey: {subKeyPath}");

    /// <summary>Opens an existing read-only subkey under <paramref name="parent"/>, throwing if missing.</summary>
    /// <param name="parent">Parent registry key.</param>
    /// <param name="subKeyPath">Relative subkey path.</param>
    /// <returns>Opened <see cref="RegistryKey"/> handle.</returns>
    static RegistryKey RequireOpenedSubKey(RegistryKey parent, string subKeyPath) =>
        parent.OpenSubKey(subKeyPath)
        ?? throw new InvalidOperationException($"Expected registry subkey was missing: {subKeyPath}");

    /// <summary>Reads a <c>DWORD</c> value from <paramref name="key"/> and throws if missing or non-integer.</summary>
    /// <param name="key">Opened registry key.</param>
    /// <param name="valueName">Registry value name.</param>
    /// <returns>Integer value stored at <paramref name="valueName"/>.</returns>
    static int RequireIntRegistryValue(RegistryKey key, string valueName) =>
        key.GetValue(valueName) is int intValue
            ? intValue
            : throw new InvalidOperationException($"Missing or non-DWORD registry value: {valueName}");

    /// <summary>Throws <see cref="InvalidOperationException"/> when <paramref name="condition"/> is <c>false</c>; otherwise logs <c>PASS</c>.</summary>
    /// <param name="condition">Evaluated contract condition.</param>
    /// <param name="message">Contract description.</param>
    static void Check(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }

        Console.WriteLine($"PASS {message}");
    }

    /// <summary>Verifies <c>PATH</c> precedence, shim/faulty rejection, symlink/Scoop/MSIX path canonicalization, shell shortcuts, and state icons.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    static void Paths(string folder)
    {
        string originalPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        string originalDirectory = Environment.CurrentDirectory;
        string pathDirectory = Path.Combine(folder, "path");
        string decoyDirectory = Path.Combine(folder, "decoy");
        Directory.CreateDirectory(pathDirectory);
        Directory.CreateDirectory(decoyDirectory);
        string helper = Path.Combine(pathDirectory, "helper.exe");
        string fallback = Path.Combine(folder, "helper.exe");
        File.WriteAllText(helper, "path candidate");
        File.WriteAllText(fallback, "fallback");
        File.WriteAllText(Path.Combine(decoyDirectory, "helper.exe"), "decoy");

        try
        {
            Environment.CurrentDirectory = decoyDirectory;
            Environment.SetEnvironmentVariable("PATH", pathDirectory);
            ResolvedBinary resolved = Binaries.Resolve("helper.exe", fallback);
            Check(resolved.Path == helper && resolved.Source == BinarySource.SystemPath, "Only actual PATH entries win over the bundled fallback");
            Binaries.MarkFaulty(resolved);
            Check(Binaries.Resolve("helper.exe", fallback).Path == fallback, "A faulty PATH binary automatically falls back to the bundled binary");
            Binaries.ClearFaulty();
            string shimFile = Path.Combine(pathDirectory, "helper.shim");
            File.WriteAllText(shimFile, @"path = C:\scoop\apps\tor\current\tor.exe");
            Check(Binaries.Resolve("helper.exe", fallback).Path == fallback, "Package-manager .shim wrappers on PATH are skipped in favour of the bundled binary");
            File.Delete(shimFile);
            Environment.SetEnvironmentVariable("PATH", ".");
            Check(Binaries.Resolve("helper.exe", fallback).Path == fallback, "Relative PATH entries and current-directory decoys are ignored");
            Environment.SetEnvironmentVariable("PATH", @"C:RelativeOnDrive");
            Check(Binaries.Resolve("helper.exe", fallback).Path == fallback, "Drive-relative PATH entries (C:Folder) are ignored");

            string spacedDirectory = Path.Combine(folder, "Folder With Spaces");
            Directory.CreateDirectory(spacedDirectory);
            string spacedTransport = Path.Combine(spacedDirectory, "lyrebird.exe");
            File.WriteAllText(spacedTransport, "MZ-transport");
            string torSafeExecutable = TorRcBuilder.ExecutablePathForTor(spacedTransport);
            Check(
                !torSafeExecutable.Contains(' ') && File.Exists(torSafeExecutable),
                $"TorRcBuilder resolves space-containing transport path to space-free executable ({torSafeExecutable})");

            Check(ExecutablePaths.SameFile(helper, helper.ToUpperInvariant()), "Case differences identify the same executable");
            string link = Path.Combine(folder, "junction");
            Directory.CreateSymbolicLink(link, pathDirectory);
            Check(ExecutablePaths.SameFile(helper, Path.Combine(link, "helper.exe")), "Linked directories resolve to the real executable");
            Check(
                string.Equals(ExecutablePaths.NormalizeForList(Path.Combine(link, "helper.exe")), Path.Combine(link, "helper.exe"), StringComparison.OrdinalIgnoreCase),
                "Program-list normalization preserves an explicitly chosen directory link");

            string scoopApp = Path.Combine(folder, "scoop-app");
            string versionDirectory = Path.Combine(scoopApp, "1.2.3", "bin");
            Directory.CreateDirectory(versionDirectory);
            string versionExecutable = Path.Combine(versionDirectory, "tool.exe");
            File.WriteAllText(versionExecutable, "tool");
            string currentLink = Path.Combine(scoopApp, "current");
            Directory.CreateSymbolicLink(currentLink, Path.Combine(scoopApp, "1.2.3"));
            Check(
                string.Equals(ExecutablePaths.NormalizeForList(versionExecutable), Path.Combine(currentLink, "bin", "tool.exe"), StringComparison.OrdinalIgnoreCase),
                "Program-list normalization prefers a sibling current link over a versioned directory");
            string staleVersionExecutable = Path.Combine(scoopApp, "1.0.0", "bin", "tool.exe");
            Check(
                ProgramListRules.SpellingsOf([staleVersionExecutable]).Contains(RequireCanonicalPath(versionExecutable), StringComparer.OrdinalIgnoreCase),
                "Stale versioned package entry resolves through sibling current link after upgrade");

            string windowsApps = Path.Combine(folder, "WindowsApps");
            string msixNewDirectory = Path.Combine(windowsApps, "Vendor.App_4.0.2.65535_x64__2vrhnee42bhxm", "app");
            string msixDecoyDirectory = Path.Combine(windowsApps, "Vendor.App_4.0.2.65535_x64__0000000000000", "app");
            Directory.CreateDirectory(msixNewDirectory);
            Directory.CreateDirectory(msixDecoyDirectory);
            string msixNewExecutable = Path.Combine(msixNewDirectory, "App.exe");
            string msixDecoyExecutable = Path.Combine(msixDecoyDirectory, "App.exe");
            File.WriteAllText(msixNewExecutable, "new-msix");
            File.WriteAllText(msixDecoyExecutable, "decoy-msix");
            string msixOldEntry = Path.Combine(windowsApps, "Vendor.App_4.0.1.65535_x64__2vrhnee42bhxm", "app", "App.exe");
            IReadOnlyList<string> msixResolved = ProgramListRules.SpellingsOf([msixOldEntry]);
            Check(
                msixResolved.Contains(RequireCanonicalPath(msixNewExecutable), StringComparer.OrdinalIgnoreCase) &&
                !msixResolved.Contains(RequireCanonicalPath(msixDecoyExecutable), StringComparer.OrdinalIgnoreCase),
                "Upgraded WindowsApps MSIX package resolves only within the exact publisher identity");

            string currentExecutable = Environment.ProcessPath
                ?? throw new InvalidOperationException("Current executable path is unavailable.");
            string shortcut = Path.Combine(folder, "typed.lnk");
            WindowChromeHelper.CreateShortcut(shortcut, currentExecutable, "--profile \"Work\"");
            Check(new FileInfo(shortcut).Length > 0, "Typed shell interface creates a real shortcut");

            // Byte-by-byte embedded archive verification without an on-disk SHA-256 stamp file.
            Check(
                typeof(AppPaths).GetField("ToolsStampFile", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static) is null,
                "AppPaths exposes no on-disk ToolsStampFile (tools.sha256) bypass");

            string archiveTargetDir = Path.Combine(folder, "archive-verify");
            byte[] authenticBytes = new byte[140_000];
            for (int i = 0; i < authenticBytes.Length; i++)
            {
                authenticBytes[i] = (byte)((i * 31 + 7) & 0xFF);
            }

            using var archiveBuffer = new MemoryStream();
            using (var writerArchive = new System.IO.Compression.ZipArchive(archiveBuffer, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            {
                System.IO.Compression.ZipArchiveEntry entry = writerArchive.CreateEntry("sub/tool.bin");
                using Stream entryOut = entry.Open();
                entryOut.Write(authenticBytes);
            }

            archiveBuffer.Position = 0;
            Binaries.ExtractEmbeddedArchive(archiveBuffer, archiveTargetDir);
            string extractedTool = Path.Combine(archiveTargetDir, "sub", "tool.bin");
            DateTime untouchedStamp = new(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);
            File.SetLastWriteTimeUtc(extractedTool, untouchedStamp);

            archiveBuffer.Position = 0;
            Binaries.ExtractEmbeddedArchive(archiveBuffer, archiveTargetDir);
            Check(
                File.GetLastWriteTimeUtc(extractedTool) == untouchedStamp,
                "ExtractEmbeddedArchive skips rewriting on-disk tool when streaming byte-by-byte comparison matches");

            byte[] tamperedSameSize = (byte[])authenticBytes.Clone();
            tamperedSameSize[139_999] ^= 0x5A;
            File.WriteAllBytes(extractedTool, tamperedSameSize);
            File.SetLastWriteTimeUtc(extractedTool, untouchedStamp);

            archiveBuffer.Position = 0;
            Binaries.ExtractEmbeddedArchive(archiveBuffer, archiveTargetDir);
            Check(
                File.ReadAllBytes(extractedTool).AsSpan().SequenceEqual(authenticBytes),
                "ExtractEmbeddedArchive detects a single-byte same-length tamper via byte-by-byte comparison and restores authentic bytes");

            var permitBinaries = new Binaries(
                new(helper, BinarySource.Bundled, null),
                new(spacedTransport, BinarySource.Bundled, null),
                new(fallback, BinarySource.Bundled, null));
            IReadOnlyList<string> killSwitchPermits = KillSwitchGuard.BuildPermitList(permitBinaries, [currentExecutable]);
            Check(
                !killSwitchPermits.Any(path => ExecutablePaths.SameFile(path, currentExecutable)),
                "KillSwitchGuard.BuildPermitList excludes the host executable even when present in bypass candidates");

            string veryLongWin32 = @"C:\" + string.Join(@"\", Enumerable.Repeat("LongDirectorySegmentName12345", 10)) + @"\App.exe";
            string extendedLong = @"\\?\" + veryLongWin32;
            Check(
                ExecutablePaths.StripExtendedDevicePrefixUnconditionally(extendedLong) == veryLongWin32 &&
                ExecutablePaths.StripExtendedDevicePrefixUnconditionally(@"\\?\UNC\server\share\App.exe") == @"\\server\share\App.exe",
                "ExecutablePaths.StripExtendedDevicePrefixUnconditionally strips extended prefixes regardless of path length");

            IReadOnlyList<string> longSpellings = ProgramListRules.SpellingsOf([extendedLong]);
            Check(
                longSpellings.Contains(veryLongWin32, StringComparer.OrdinalIgnoreCase) &&
                NetworkPolicy.PathPatterns(longSpellings).Any(pattern => Regex.IsMatch(veryLongWin32, pattern, RegexOptions.CultureInvariant)),
                "Long (>= 260-char) \\\\?\\ executable spellings also emit unprefixed Win32 path regexes for sing-box");

            Check(
                TrayIcon.TruncateTooltip(new string('A', 120)).Length == TrayIcon.MaxTooltipLength,
                "TrayIcon truncates >= 64-character localized tooltips safely below WinForms NotifyIcon limit");
            foreach (VpnState state in Enum.GetValues<VpnState>())
            {
                Check(
                    StateIcons.ForTray(state) is not null && StateIcons.ForWindow(state) is not null,
                    $"Embedded icon loads cleanly for VpnState.{state}");
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
            Environment.CurrentDirectory = originalDirectory;
        }
    }

    /// <summary>Verifies <see cref="WindowsConnectivityGuard"/> baseline persistence, crash-recovery restoration, and shared-subkey value preservation in an isolated <c>HKCU</c> hive.</summary>
    /// <param name="folder">Disposable temporary fixture directory.</param>
    static void ConnectivityGuard(string folder)
    {
        string subKeyName = @"Software\TorVpnForWindowsVerification\" + Guid.NewGuid().ToString("N");
        string stateFile = Path.Combine(folder, "connectivity-guard.json");
        using RegistryKey root = RequireCreatedSubKey(Registry.CurrentUser, subKeyName);
        try
        {
            using (RegistryKey nla = RequireCreatedSubKey(root, @"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet"))
            {
                nla.SetValue("EnableActiveProbing", 1, RegistryValueKind.DWord);
                nla.SetValue("WebTimeout", 35, RegistryValueKind.DWord);
            }

            using (RegistryKey wlan = RequireCreatedSubKey(root, @"SOFTWARE\Microsoft\Wlansvc"))
            {
                wlan.SetValue("ExistingUnrelatedSetting", 42, RegistryValueKind.DWord);
            }

            var crashedRun = new WindowsConnectivityGuard(root, ownsRootKey: false, stateFile);
            Check(crashedRun.Engage() && crashedRun.Engage(), "Connectivity guard engages idempotently");
            Check(File.Exists(stateFile), "Connectivity guard persists baseline before applying overrides");

            using (RegistryKey nla = RequireOpenedSubKey(root, @"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet"))
            {
                Check(RequireIntRegistryValue(nla, "EnableActiveProbing") == 0, "NCSI EnableActiveProbing is suppressed while engaged");
            }

            using (RegistryKey ncsi = RequireOpenedSubKey(root, @"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator"))
            {
                Check(RequireIntRegistryValue(ncsi, "NoActiveProbe") == 1, "NCSI NoActiveProbe policy is set while engaged");
            }

            using (RegistryKey wcmLocal = RequireOpenedSubKey(root, @"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\Local"))
            {
                Check(
                    RequireIntRegistryValue(wcmLocal, "fMinimizeConnections") == 0 &&
                    RequireIntRegistryValue(wcmLocal, "fSoftDisconnectConnections") == 0,
                    "WcmSvc Local soft-disconnect and connection-minimization overrides are set");
            }

            using (RegistryKey wcmGroupPolicy = RequireOpenedSubKey(root, @"SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy"))
            {
                Check(RequireIntRegistryValue(wcmGroupPolicy, "fMinimizeConnections") == 0, "WcmSvc GroupPolicy connection-minimization override is set");
            }

            using (RegistryKey wlan = RequireOpenedSubKey(root, @"SOFTWARE\Microsoft\Wlansvc"))
            {
                Check(
                    RequireIntRegistryValue(wlan, "NoDisableEnableForLimitDetection") == 1 &&
                    RequireIntRegistryValue(wlan, "NoDisconnectForLimitDetection") == 1 &&
                    RequireIntRegistryValue(wlan, "NoWdiRoamForLimitDetection") == 1 &&
                    RequireIntRegistryValue(wlan, "DisableDisconnectOnCapabilityNotAchieved") == 1,
                    "WlanSvc limit-detection overrides are set");
            }

            using (var nextRun = new WindowsConnectivityGuard(root, ownsRootKey: false, stateFile))
            {
                Check(nextRun.Engage(), "Next run recovers leftover crash state before capturing baseline");
                nextRun.Release();
            }

            Check(!File.Exists(stateFile), "Releasing connectivity guard removes state file");
            using (RegistryKey nla = RequireOpenedSubKey(root, @"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet"))
            {
                Check(
                    RequireIntRegistryValue(nla, "EnableActiveProbing") == 1 && RequireIntRegistryValue(nla, "WebTimeout") == 35,
                    "Original NCSI registry values are restored after crash recovery and release");
            }

            Check(
                root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WcmSvc") is null &&
                root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator") is null,
                "Empty policy subkeys created solely by the guard are removed on release");

            using (RegistryKey wlan = RequireOpenedSubKey(root, @"SOFTWARE\Microsoft\Wlansvc"))
            {
                Check(
                    wlan.GetValue("NoDisableEnableForLimitDetection") is null &&
                    RequireIntRegistryValue(wlan, "ExistingUnrelatedSetting") == 42,
                    "Guard values are removed while unrelated settings in shared subkeys remain intact");
            }
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\TorVpnForWindowsVerification", throwOnMissingSubKey: false);
        }
    }
}
