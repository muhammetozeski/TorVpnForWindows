using System.Collections.Immutable;
using System.Linq.Expressions;
using System.Text.Json;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Config;

/// <summary>The selected Tor transport, including an explicitly supplied bridge list.</summary>
public enum BridgeMode { None, Obfs4, Snowflake, Meek, Custom }

/// <summary>Mutually exclusive program-list selection.</summary>
public enum ProgramListMode { Off, Whitelist, Blacklist }

/// <summary>Effects owned by the setting definition rather than by individual UI controls.</summary>
[Flags]
public enum SettingsEffect { None = 0, Language = 1, Internet = 2, Connection = 4, All = Language | Internet | Connection }

/// <summary>What to do once a primary bridge mode and all of its conditional fallback steps have timed out.</summary>
public enum BridgeFallbackEndAction
{
    /// <summary>Restart the connection cycle from the selected primary bridge mode.</summary>
    RestartChain,

    /// <summary>Stay on obfs4 indefinitely, retrying under standard resilience backoff.</summary>
    StayObfs4,

    /// <summary>Stay on meek indefinitely, retrying under standard resilience backoff.</summary>
    StayMeek,

    /// <summary>Stay on Snowflake indefinitely, retrying under standard resilience backoff.</summary>
    StaySnowflake,

    /// <summary>Stay on the custom bridge list indefinitely, retrying under standard resilience backoff.</summary>
    StayCustom
}

/// <summary>One timed fallback step in a primary bridge mode's conditional rule chain.</summary>
public sealed record BridgeFallbackStep(BridgeMode Mode, int TimeoutSeconds = 60, bool Enabled = true)
{
    public const int MinTimeoutSeconds = 10;
    public const int MaxTimeoutSeconds = 3600;

    internal BridgeFallbackStep Normalized() => new(
        BridgeFallbacks.SupportedModes.Contains(Mode) ? Mode : BridgeMode.Obfs4,
        Math.Clamp(TimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds),
        Enabled);
}

/// <summary>
/// Per-selection conditional rule chain: try the selected primary bridge for
/// <see cref="PrimaryTimeoutSeconds"/>, then each enabled step in <see cref="Steps"/> for its own
/// duration, and finally apply <see cref="EndAction"/>.
/// </summary>
public sealed record BridgeFallbackRule
{
    public const int MaxSteps = 8;

    public int PrimaryTimeoutSeconds { get; init; } = 45;
    public ImmutableArray<BridgeFallbackStep> Steps { get; init; } = [];
    public BridgeFallbackEndAction EndAction { get; init; } = BridgeFallbackEndAction.RestartChain;

    public static int DefaultTimeoutFor(BridgeMode mode) => mode switch
    {
        BridgeMode.Custom => 25,
        BridgeMode.Obfs4 => 45,
        BridgeMode.Meek => 60,
        BridgeMode.Snowflake => 90,
        _ => 45
    };

    public static BridgeFallbackRule DefaultFor(BridgeMode primary)
    {
        var primaryMode = BridgeFallbacks.SupportedModes.Contains(primary) ? primary : BridgeMode.Obfs4;
        var steps = BridgeFallbacks.SupportedModes
            .Where(mode => mode != primaryMode)
            .Select(mode => new BridgeFallbackStep(mode, DefaultTimeoutFor(mode), Enabled: true))
            .ToImmutableArray();

        return new BridgeFallbackRule
        {
            PrimaryTimeoutSeconds = DefaultTimeoutFor(primaryMode),
            Steps = steps,
            EndAction = BridgeFallbackEndAction.RestartChain
        };
    }

    internal BridgeFallbackRule Normalized(BridgeMode primary)
    {
        var timeout = Math.Clamp(PrimaryTimeoutSeconds, BridgeFallbackStep.MinTimeoutSeconds, BridgeFallbackStep.MaxTimeoutSeconds);
        var end = Enum.IsDefined(EndAction) ? EndAction : BridgeFallbackEndAction.RestartChain;

        ImmutableArray<BridgeFallbackStep> steps;
        if (Steps.IsDefault)
        {
            steps = DefaultFor(primary).Steps;
        }
        else
        {
            steps = [.. Steps
                .Where(step => step is not null && BridgeFallbacks.SupportedModes.Contains(step.Mode))
                .Take(MaxSteps)
                .Select(step => step.Normalized())];
        }

        return new BridgeFallbackRule
        {
            PrimaryTimeoutSeconds = timeout,
            Steps = steps,
            EndAction = end
        };
    }

    public bool Equals(BridgeFallbackRule? other)
    {
        if (ReferenceEquals(this, other)) return true;
        if (other is null) return false;
        var a = Steps.IsDefault ? ImmutableArray<BridgeFallbackStep>.Empty : Steps;
        var b = other.Steps.IsDefault ? ImmutableArray<BridgeFallbackStep>.Empty : other.Steps;
        return PrimaryTimeoutSeconds == other.PrimaryTimeoutSeconds &&
               EndAction == other.EndAction &&
               a.SequenceEqual(b);
    }

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(PrimaryTimeoutSeconds);
        hash.Add(EndAction);
        if (!Steps.IsDefault)
        {
            foreach (var step in Steps) hash.Add(step);
        }

        return hash.ToHashCode();
    }
}

/// <summary>Selection-specific fallback rule chains owned by one profile, compared by value.</summary>
public sealed record BridgeFallbacks
{
    public static readonly ImmutableArray<BridgeMode> SupportedModes =
        [BridgeMode.Obfs4, BridgeMode.Meek, BridgeMode.Snowflake, BridgeMode.Custom];

    public static BridgeFallbacks Default { get; } = new()
    {
        Custom = BridgeFallbackRule.DefaultFor(BridgeMode.Custom),
        Obfs4 = BridgeFallbackRule.DefaultFor(BridgeMode.Obfs4),
        Meek = BridgeFallbackRule.DefaultFor(BridgeMode.Meek),
        Snowflake = BridgeFallbackRule.DefaultFor(BridgeMode.Snowflake)
    };

    public BridgeFallbackRule? Custom { get; init; }
    public BridgeFallbackRule? Obfs4 { get; init; }
    public BridgeFallbackRule? Meek { get; init; }
    public BridgeFallbackRule? Snowflake { get; init; }

    public BridgeFallbackRule RuleFor(BridgeMode primary) => primary switch
    {
        BridgeMode.Custom => (Custom ?? BridgeFallbackRule.DefaultFor(BridgeMode.Custom)).Normalized(BridgeMode.Custom),
        BridgeMode.Obfs4 => (Obfs4 ?? BridgeFallbackRule.DefaultFor(BridgeMode.Obfs4)).Normalized(BridgeMode.Obfs4),
        BridgeMode.Meek => (Meek ?? BridgeFallbackRule.DefaultFor(BridgeMode.Meek)).Normalized(BridgeMode.Meek),
        BridgeMode.Snowflake => (Snowflake ?? BridgeFallbackRule.DefaultFor(BridgeMode.Snowflake)).Normalized(BridgeMode.Snowflake),
        _ => BridgeFallbackRule.DefaultFor(BridgeMode.Obfs4)
    };

    public BridgeFallbacks WithRule(BridgeMode primary, BridgeFallbackRule rule)
    {
        var normalized = Normalized();
        var clean = rule.Normalized(primary);
        return primary switch
        {
            BridgeMode.Custom => normalized with { Custom = clean },
            BridgeMode.Obfs4 => normalized with { Obfs4 = clean },
            BridgeMode.Meek => normalized with { Meek = clean },
            BridgeMode.Snowflake => normalized with { Snowflake = clean },
            _ => normalized
        };
    }

    internal BridgeFallbacks Normalized() => new()
    {
        Custom = RuleFor(BridgeMode.Custom),
        Obfs4 = RuleFor(BridgeMode.Obfs4),
        Meek = RuleFor(BridgeMode.Meek),
        Snowflake = RuleFor(BridgeMode.Snowflake)
    };

    public bool Equals(BridgeFallbacks? other)
    {
        if (ReferenceEquals(this, other)) return true;
        if (other is null) return false;
        var a = Normalized();
        var b = other.Normalized();
        return Equals(a.Custom, b.Custom) &&
               Equals(a.Obfs4, b.Obfs4) &&
               Equals(a.Meek, b.Meek) &&
               Equals(a.Snowflake, b.Snowflake);
    }

    public override int GetHashCode()
    {
        var n = Normalized();
        return HashCode.Combine(n.Custom, n.Obfs4, n.Meek, n.Snowflake);
    }
}

/// <summary>An immutable pair of exact executable-path lists.</summary>
public sealed record ProgramLists
{
    public ProgramListMode Mode { get; init; }
    public ImmutableArray<string> Whitelist { get; init; } = [];
    public ImmutableArray<string> Blacklist { get; init; } = [];
    [JsonIgnore]
    public IReadOnlyList<string> ActiveEntries => Mode switch
    {
        ProgramListMode.Whitelist => Whitelist.IsDefault ? [] : Whitelist,
        ProgramListMode.Blacklist => Blacklist.IsDefault ? [] : Blacklist,
        _ => []
    };

    /// <summary>Removes malformed/duplicate entries while keeping missing-file locations for reinstalls.</summary>
    /// <returns>A normalized, independent value.</returns>
    internal ProgramLists Normalized() => this with
    {
        Mode = Enum.IsDefined(Mode) ? Mode : ProgramListMode.Off,
        Whitelist = Clean(Whitelist),
        Blacklist = Clean(Blacklist)
    };

    /// <summary>Normalizes executable locations from a serialized list.</summary>
    /// <param name="entries">Possibly missing legacy entries.</param>
    /// <returns>Unique, nonempty locations.</returns>
    static ImmutableArray<string> Clean(ImmutableArray<string> entries) => entries.IsDefault ? [] :
        [.. entries.Select(entry => entry?.Trim() ?? string.Empty).Where(entry => entry.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)];
}

/// <summary>The single set of values belonging to a profile; a connection captures this immutable value.</summary>
public record SettingsValues
{
    public string Language { get; init; } = "system";
    public string? ExitCountry { get; init; }
    public BridgeMode BridgeMode { get; init; }
    public string? MeekFront { get; init; }
    public ImmutableArray<string> CustomBridges { get; init; } = [];
    public BridgeFallbacks BridgeFallbacks { get; init; } = BridgeFallbacks.Default;
    public bool KillSwitch { get; init; } = true;
    public bool StrictRoute { get; init; } = true;
    public bool AllowLan { get; init; } = true;
    public ProgramLists InternetLists { get; init; } = new();
    public ProgramLists TunnelLists { get; init; } = new();
    public bool AutoConnect { get; init; }
    public bool MinimizeToTray { get; init; } = true;
    public bool StartMinimized { get; init; }
    public string TunInterfaceName { get; init; } = "TorVPN";
    public int Mtu { get; init; } = 1420;
    public int TorSocksPort { get; init; } = 9250;
    public int TorDnsPort { get; init; } = 9253;
    public int TorControlPort { get; init; } = 9251;

    /// <summary>Validates data at the file boundary without silently disabling an empty custom bridge mode.</summary>
    /// <returns>Preferences safe to present and apply.</returns>
    internal SettingsValues Normalized()
    {
        var defaults = SettingDefinitions.Defaults;
        string? country = ExitCountry?.Trim().ToLowerInvariant();
        string? front = MeekFront?.Trim();
        return this with
        {
            Language = string.IsNullOrWhiteSpace(Language) ? defaults.Language : Language.Trim(),
            ExitCountry = country?.Length == 2 ? country : null,
            MeekFront = front == MeekFronts.Mixed || MeekFronts.IsKnown(front) ? front : null,
            BridgeMode = Enum.IsDefined(BridgeMode) ? BridgeMode : defaults.BridgeMode,
            CustomBridges = CustomBridges.IsDefault ? [] : [.. CustomBridges.Select(line => line?.Trim() ?? string.Empty)
                .Where(line => line.Length > 0 && !line.StartsWith('#'))],
            BridgeFallbacks = (BridgeFallbacks ?? BridgeFallbacks.Default).Normalized(),
            InternetLists = (InternetLists ?? new()).Normalized(),
            TunnelLists = (TunnelLists ?? new()).Normalized(),
            Mtu = Mtu is >= 576 and <= 9000 ? Mtu : defaults.Mtu,
            TunInterfaceName = string.IsNullOrWhiteSpace(TunInterfaceName) ? defaults.TunInterfaceName : TunInterfaceName.Trim(),
            TorSocksPort = TorSocksPort is > 0 and <= 65535 ? TorSocksPort : defaults.TorSocksPort,
            TorDnsPort = TorDnsPort is > 0 and <= 65535 ? TorDnsPort : defaults.TorDnsPort,
            TorControlPort = TorControlPort is > 0 and <= 65535 ? TorControlPort : defaults.TorControlPort
        };
    }
}

/// <summary>One named profile. Default's protection is enforced by the owner, not by the view.</summary>
public sealed record SettingsProfile(string Name, SettingsValues Settings)
{
    [JsonIgnore] public bool IsReadOnly => Name == AppSettings.DefaultProfileName;
    public override string ToString() => Name;
}

/// <summary>A compile-time checked setting operation and its application effects.</summary>
public abstract class SettingDefinition
{
    static readonly List<SettingDefinition> Registry = [];
    internal static IReadOnlyList<SettingDefinition> Definitions => Registry.AsReadOnly();
    public readonly string Name;
    public readonly SettingsEffect Effect;
    public readonly bool CanReset;
    protected SettingDefinition(string name, SettingsEffect effect, bool canReset)
    { Name = name; Effect = effect; CanReset = canReset; Registry.Add(this); }
    /// <summary>Produces the reset value without changing any other preference.</summary>
    /// <param name="values">The current immutable preferences.</param>
    /// <returns>The preferences with this setting restored.</returns>
    internal abstract SettingsValues Reset(SettingsValues values);
    internal abstract bool Changed(SettingsValues before, SettingsValues after);
}

/// <summary>A typed reader/writer pair; values cannot be assigned through property-name strings.</summary>
/// <typeparam name="T">The setting's value type.</typeparam>
public sealed class SettingDefinition<T> : SettingDefinition
{
    readonly Func<SettingsValues, T> Reader;
    readonly Func<SettingsValues, T, SettingsValues> Writer;

    /// <summary>Associates a real property with its typed update and application effects.</summary>
    /// <param name="reader">A compile-time property selector.</param>
    /// <param name="writer">An immutable update of that same property.</param>
    /// <param name="effect">Actions required after a successful commit.</param>
    /// <param name="canReset">Whether resetting this field may discard personal data.</param>
    internal SettingDefinition(Expression<Func<SettingsValues, T>> reader,
        Func<SettingsValues, T, SettingsValues> writer, SettingsEffect effect = SettingsEffect.None, bool canReset = true)
        : base(((MemberExpression)reader.Body).Member.Name, effect, canReset)
    {
        Reader = reader.Compile(); Writer = writer;
    }

    /// <summary>Reads this preference from an immutable profile value.</summary>
    /// <param name="values">The profile or defaults.</param>
    /// <returns>The correctly typed preference.</returns>
    public T Read(SettingsValues values) => Reader(values);

    /// <summary>Creates and validates the requested update.</summary>
    /// <param name="values">The current profile value.</param>
    /// <param name="value">The correctly typed new value.</param>
    /// <returns>A normalized replacement.</returns>
    internal SettingsValues Write(SettingsValues values, T value) => Writer(values, value).Normalized();
    internal override SettingsValues Reset(SettingsValues values) => Write(values, Reader(SettingDefinitions.Defaults));
    internal override bool Changed(SettingsValues before, SettingsValues after) => !EqualityComparer<T>.Default.Equals(Reader(before), Reader(after));
}

/// <summary>The sole source of setting defaults, typed updates and application effects.</summary>
public static class SettingDefinitions
{
    public static readonly SettingsValues Defaults = new();
    public static readonly SettingDefinition<string> Language = new(v => v.Language, (v, x) => v with { Language = x }, SettingsEffect.Language);
    public static readonly SettingDefinition<string?> ExitCountry = new(v => v.ExitCountry, (v, x) => v with { ExitCountry = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<BridgeMode> BridgeMode = new(v => v.BridgeMode, (v, x) => v with { BridgeMode = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<string?> MeekFront = new(v => v.MeekFront, (v, x) => v with { MeekFront = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<ImmutableArray<string>> CustomBridges = new(v => v.CustomBridges, (v, x) => v with { CustomBridges = x }, SettingsEffect.Connection, false);
    public static readonly SettingDefinition<BridgeFallbacks> BridgeFallbacks = new(v => v.BridgeFallbacks, (v, x) => v with { BridgeFallbacks = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<bool> KillSwitch = new(v => v.KillSwitch, (v, x) => v with { KillSwitch = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<bool> StrictRoute = new(v => v.StrictRoute, (v, x) => v with { StrictRoute = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<bool> AllowLan = new(v => v.AllowLan, (v, x) => v with { AllowLan = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<ProgramLists> InternetLists = new(v => v.InternetLists, (v, x) => v with { InternetLists = x }, SettingsEffect.Internet, false);
    public static readonly SettingDefinition<ProgramLists> TunnelLists = new(v => v.TunnelLists, (v, x) => v with { TunnelLists = x }, SettingsEffect.Connection, false);
    public static readonly SettingDefinition<bool> AutoConnect = new(v => v.AutoConnect, (v, x) => v with { AutoConnect = x });
    public static readonly SettingDefinition<bool> MinimizeToTray = new(v => v.MinimizeToTray, (v, x) => v with { MinimizeToTray = x });
    public static readonly SettingDefinition<bool> StartMinimized = new(v => v.StartMinimized, (v, x) => v with { StartMinimized = x });
    public static readonly SettingDefinition<string> TunInterfaceName = new(v => v.TunInterfaceName, (v, x) => v with { TunInterfaceName = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<int> Mtu = new(v => v.Mtu, (v, x) => v with { Mtu = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<int> TorSocksPort = new(v => v.TorSocksPort, (v, x) => v with { TorSocksPort = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<int> TorDnsPort = new(v => v.TorDnsPort, (v, x) => v with { TorDnsPort = x }, SettingsEffect.Connection);
    public static readonly SettingDefinition<int> TorControlPort = new(v => v.TorControlPort, (v, x) => v with { TorControlPort = x }, SettingsEffect.Connection);

    /// <summary>Computes changes using the same definitions used by every editor.</summary>
    internal static SettingsEffect Effects(SettingsValues before, SettingsValues after) => SettingDefinition.Definitions
        .Where(setting => setting.Changed(before, after)).Aggregate(SettingsEffect.None, (effect, setting) => effect | setting.Effect);
}

/// <summary>Owns profile identity, protected defaults and persist-before-publish settings transactions.</summary>
public sealed class AppSettings
{
    const bool IsLogEnabled = true;
    public const string DefaultProfileName = "Default";
    static readonly JsonSerializerOptions SerializerOptions = new()
    { WriteIndented = true, Converters = { new JsonStringEnumConverter() }, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    readonly Lock Gate = new();
    readonly string FilePath;
    SettingsDocument Document;
    public event Action<SettingsEffect>? Changed;
    public bool IsFirstRun { get; }
    public IReadOnlyList<SettingsProfile> Profiles => [new(DefaultProfileName, SettingDefinitions.Defaults), .. Document.Profiles];
    public SettingsProfile CurrentProfile
    {
        get
        {
            var current = Document;
            return current.SelectedProfileName == DefaultProfileName ? new(DefaultProfileName, SettingDefinitions.Defaults)
                : current.Profiles.First(profile => profile.Name == current.SelectedProfileName);
        }
    }
    public SettingsValues Values => CurrentProfile.Settings;
    public string ActiveProfileName => CurrentProfile.Name;
    public bool IsDefaultProfile => CurrentProfile.IsReadOnly;

    /// <summary>Accepts a validated document without reading the installed program's files.</summary>
    /// <param name="document">The complete profile collection.</param>
    /// <param name="filePath">The source and destination settings file.</param>
    /// <param name="isFirstRun">Whether no previous document existed.</param>
    AppSettings(SettingsDocument document, string filePath, bool isFirstRun = false)
    { Document = document; FilePath = filePath; IsFirstRun = isFirstRun; }

    /// <summary>Loads the only settings document, preserving an unreadable original instead of creating recovery copies.</summary>
    /// <param name="filePath">Optional isolated storage; normally the portable settings file.</param>
    /// <returns>The single profile owner.</returns>
    public static AppSettings Load(string? filePath = null)
    {
        filePath ??= AppPaths.SettingsFile;
        if (!File.Exists(filePath))
            return new(new([new("Profile 1", SettingDefinitions.Defaults)], "Profile 1"), filePath, true);
        SettingsDocument document;
        bool needsMigration = false;
        try { document = ExecuteResiliently(() => Read(filePath, out needsMigration), IsSharingViolation); }
        catch (Exception error)
        {
            Log("Settings could not be loaded; the original file remains unchanged", error, isRun: IsLogEnabled);
            throw;
        }
        var loaded = new AppSettings(document, filePath);
        if (needsMigration) loaded.Save();
        return loaded;
    }

    /// <summary>Validates legacy or current file data and preserves every named profile's preferences.</summary>
    /// <param name="path">The settings or recovery document.</param>
    /// <returns>A normalized document keyed by actual names.</returns>
    static SettingsDocument Read(string path, out bool needsMigration)
    {
        string source = File.ReadAllText(path);
        var stored = JsonSerializer.Deserialize<LegacyDocument>(source, SerializerOptions)
            ?? throw new InvalidDataException("The settings document contains null.");
        needsMigration = stored.SelectedProfileName is null || (!stored.Profiles.IsDefault && stored.Profiles.Any(profile => profile.Id is not null));
        var profiles = new List<SettingsProfile>();
        string? selected = stored.SelectedProfileName;
        if (stored.Profiles.IsDefaultOrEmpty)
            profiles.Add(new("Profile 1", (JsonSerializer.Deserialize<SettingsValues>(source, SerializerOptions)
                ?? throw new InvalidDataException("Legacy settings contain null.")).Normalized()));
        else
            for (int index = 0; index < stored.Profiles.Length; index++)
            {
                var profile = stored.Profiles[index];
                if (profile.Id == "default") { if (stored.ActiveProfileId == profile.Id) selected = DefaultProfileName; continue; }
                string name = UniqueName(profile.Name, profiles.Concat(stored.Profiles.Skip(index + 1)
                    .Where(p => !string.Equals(p.Name, profile.Name, StringComparison.OrdinalIgnoreCase))
                    .Select(p => new SettingsProfile(p.Name ?? "Profile", SettingDefinitions.Defaults))));
                profiles.Add(new(name, (profile.Settings ?? SettingDefinitions.Defaults).Normalized()));
                if (selected is null && profile.Id == stored.ActiveProfileId) selected = name;
            }
        if (profiles.Count == 0) profiles.Add(new("Profile 1", SettingDefinitions.Defaults));
        if (stored.ActiveProfileId == "default" && selected is null) selected = DefaultProfileName;
        selected = selected == DefaultProfileName ? selected : profiles.FirstOrDefault(p => p.Name.Equals(selected, StringComparison.OrdinalIgnoreCase))?.Name ?? profiles[0].Name;
        return new([.. profiles], selected);
    }

    /// <summary>Saves the exact current document; there is no second live copy to synchronize.</summary>
    public void Save() { lock (Gate) Write(Document); }

    /// <summary>Selects an existing profile by its unique name, publishing only after the save succeeds.</summary>
    /// <param name="name">The actual display name.</param>
    /// <returns>Whether a matching profile exists.</returns>
    public bool SelectProfile(string name)
    {
        var profile = Profiles.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (profile is null) return false;
        if (profile.Name == ActiveProfileName) return true;
        Commit(Document with { SelectedProfileName = profile.Name }, SettingDefinitions.Effects(Values, profile.Settings));
        return true;
    }

    /// <summary>Creates and selects a new editable profile from the one protected default value.</summary>
    /// <returns>The newly selected profile.</returns>
    public SettingsProfile CreateProfile()
    {
        int number = 1;
        while (Profiles.Any(p => p.Name.Equals($"Profile {number}", StringComparison.OrdinalIgnoreCase))) number++;
        var profile = new SettingsProfile($"Profile {number}", SettingDefinitions.Defaults);
        Commit(Document with { Profiles = Document.Profiles.Add(profile), SelectedProfileName = profile.Name }, SettingDefinitions.Effects(Values, profile.Settings));
        return profile;
    }

    /// <summary>Renames the profile and selected-name reference in the same transaction.</summary>
    /// <param name="name">The requested nonempty name.</param>
    /// <returns>Whether the name is accepted.</returns>
    public bool RenameActiveProfile(string name)
    {
        EnsureEditable();
        if (string.IsNullOrWhiteSpace(name)) return false;
        var current = CurrentProfile;
        name = UniqueName(name, Document.Profiles.Where(p => p.Name != current.Name));
        Commit(Document with { Profiles = [.. Document.Profiles.Select(p => p.Name == current.Name ? p with { Name = name } : p)], SelectedProfileName = name }, SettingsEffect.None);
        return true;
    }

    /// <summary>Applies one typed setting and centrally announces its required effects.</summary>
    /// <typeparam name="T">The value type checked by the compiler.</typeparam>
    /// <param name="setting">The setting's common definition.</param>
    /// <param name="value">The new value.</param>
    public void Set<T>(SettingDefinition<T> setting, T value) { lock (Gate) Update(setting.Write(Values, value), setting.Effect); }

    /// <summary>Resets one definition while preserving protected personal-data groups.</summary>
    /// <param name="setting">The compile-time checked reset operation.</param>
    /// <returns>Whether this field permits resetting.</returns>
    public bool ResetSetting(SettingDefinition setting)
    {
        EnsureEditable();
        if (!setting.CanReset) return false;
        Update(setting.Reset(Values), setting.Effect);
        return true;
    }

    /// <summary>Replaces only the selected profile's immutable settings.</summary>
    /// <param name="values">The normalized replacement.</param>
    /// <param name="effect">Effects belonging to the requested edit.</param>
    void Update(SettingsValues values, SettingsEffect effect)
    {
        EnsureEditable();
        var current = CurrentProfile;
        if (values == current.Settings) return;
        Commit(Document with { Profiles = [.. Document.Profiles.Select(p => p.Name == current.Name ? p with { Settings = values } : p)] }, effect);
    }

    /// <summary>Rejects edits in the owner so every present and future caller obeys the same rule.</summary>
    void EnsureEditable()
    { if (IsDefaultProfile) throw new InvalidOperationException("The shipped Default profile is read-only."); }

    /// <summary>Writes before changing selection or publishing new application preferences.</summary>
    /// <param name="next">The staged complete document.</param>
    /// <param name="effect">Required consumers' refreshes after persistence.</param>
    void Commit(SettingsDocument next, SettingsEffect effect)
    {
        lock (Gate) { Write(next); Document = next; }
        foreach (Action<SettingsEffect> handler in Changed?.GetInvocationList() ?? [])
            RunSafely(() => handler(effect), operationName: "Settings committed notification");
    }

    /// <summary>Atomically replaces the only settings document and removes the temporary file without retaining a backup.</summary>
    /// <param name="document">The transaction's complete staged state.</param>
    void Write(SettingsDocument document)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        string temporary = FilePath + ".tmp";
        try
        {
            ExecuteResiliently(() =>
            {
                File.WriteAllText(temporary, JsonSerializer.Serialize(document, SerializerOptions));
                if (File.Exists(FilePath)) File.Replace(temporary, FilePath, null); else File.Move(temporary, FilePath);
                return true;
            }, IsSharingViolation);
        }
        finally
        {
            try
            {
                ExecuteResiliently(() => { if (File.Exists(temporary)) File.Delete(temporary); return true; }, IsSharingViolation);
            }
            catch (Exception cleanupError) { Log("Removing the settings temporary file failed", cleanupError, isRun: IsLogEnabled); }
        }
        Log($"Saved profile '{document.SelectedProfileName}' to {FilePath}", isRun: IsLogEnabled);
    }

    /// <summary>Retries only a temporarily locked settings file, not invalid data or missing permissions.</summary>
    /// <param name="error">The failed file operation.</param>
    /// <returns>Whether another bounded attempt can overcome a sharing/lock violation.</returns>
    static bool IsSharingViolation(Exception error) => error is IOException && (error.HResult & 0xffff) is 32 or 33;

    /// <summary>Chooses an unused name without changing existing profiles.</summary>
    /// <param name="name">The requested name.</param>
    /// <param name="profiles">Profiles that reserve existing names.</param>
    /// <returns>The name or its first free numeric suffix.</returns>
    static string UniqueName(string? name, IEnumerable<SettingsProfile> profiles)
    {
        name = string.IsNullOrWhiteSpace(name) ? "Profile" : name.Trim();
        var used = profiles.Select(p => p.Name).Append(DefaultProfileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        string candidate = name;
        for (int number = 2; used.Contains(candidate); number++) candidate = $"{name} {number}";
        return candidate;
    }

    /// <summary>The current wire format has one setting value per profile and one selected name.</summary>
    sealed record SettingsDocument(ImmutableArray<SettingsProfile> Profiles, string SelectedProfileName);

    /// <summary>Read-only migration schema; IDs and root-level values are never written again.</summary>
    sealed record LegacyDocument
    {
        public ImmutableArray<LegacyProfile> Profiles { get; init; } = [];
        public string? ActiveProfileId { get; init; }
        public string? SelectedProfileName { get; init; }
    }

    /// <summary>Reads old IDs only to preserve the selected profile during migration.</summary>
    sealed record LegacyProfile
    {
        public string? Id { get; init; }
        public string? Name { get; init; }
        public SettingsValues? Settings { get; init; }
    }
}
