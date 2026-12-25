using System.Linq.Expressions;
using System.Text.Json.Serialization.Metadata;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Config;

/// <summary>Selected Tor transport strategy, including an explicitly supplied bridge list.</summary>
public enum BridgeMode
{
    /// <summary>Connect directly to public Tor entry guards without bridges.</summary>
    None,

    /// <summary>Connect through built-in <c>obfs4</c> pluggable-transport bridges.</summary>
    Obfs4,

    /// <summary>Connect through built-in <c>snowflake</c> WebRTC bridges.</summary>
    Snowflake,

    /// <summary>Connect through domain-fronted <c>meek_lite</c> bridges.</summary>
    Meek,

    /// <summary>Connect exclusively through user-supplied bridge lines.</summary>
    Custom
}

/// <summary>Mutually exclusive filter mode for internet or tunnel program lists.</summary>
public enum ProgramListMode
{
    /// <summary>No executable list filtering is applied.</summary>
    Off,

    /// <summary>Only listed executables are permitted (internet) or routed through Tor (tunnel).</summary>
    Whitelist,

    /// <summary>Listed executables are blocked (internet) or bypass Tor directly (tunnel).</summary>
    Blacklist
}

/// <summary>Runtime subsystems that must react after a settings transaction commits.</summary>
[Flags]
public enum SettingsEffect
{
    /// <summary>No live subsystem reload is required.</summary>
    None = 0,

    /// <summary>UI language resources must be reapplied.</summary>
    Language = 1,

    /// <summary>System-wide internet firewall rules must be rebuilt.</summary>
    Internet = 2,

    /// <summary>Active Tor or Wintun session settings changed and require a reconnect.</summary>
    Connection = 4,

    /// <summary>All runtime subsystems must be refreshed.</summary>
    All = Language | Internet | Connection
}

/// <summary>Action taken after a primary bridge mode and all enabled fallback steps exhaust their budgets.</summary>
public enum BridgeFallbackEndAction
{
    /// <summary>Restart the connection cycle from the selected primary bridge mode.</summary>
    RestartChain,

    /// <summary>Stay on <c>obfs4</c> indefinitely, retrying under standard resilience backoff.</summary>
    StayObfs4,

    /// <summary>Stay on <c>meek</c> indefinitely, retrying under standard resilience backoff.</summary>
    StayMeek,

    /// <summary>Stay on <c>snowflake</c> indefinitely, retrying under standard resilience backoff.</summary>
    StaySnowflake,

    /// <summary>Stay on the custom bridge list indefinitely, retrying under standard resilience backoff.</summary>
    StayCustom
}

/// <summary>Represents one timed fallback step in a primary bridge mode's conditional rule chain.</summary>
/// <param name="Mode">Bridge transport mode attempted during this step.</param>
/// <param name="TimeoutSeconds">Active connection time budget in seconds before advancing.</param>
/// <param name="Enabled">Whether this step participates in the execution plan.</param>
public sealed record BridgeFallbackStep(BridgeMode Mode, int TimeoutSeconds = 60, bool Enabled = true)
{
    /// <summary>Minimum allowed step duration in seconds.</summary>
    public const int MinTimeoutSeconds = 10;

    /// <summary>Maximum allowed step duration in seconds.</summary>
    public const int MaxTimeoutSeconds = 3600;

    /// <summary>Clamps step bounds and substitutes <see cref="BridgeMode.Obfs4"/> if <see cref="Mode"/> is unsupported.</summary>
    internal BridgeFallbackStep Normalized() => new(
        BridgeFallbacks.SupportedModes.Contains(Mode) ? Mode : BridgeMode.Obfs4,
        Math.Clamp(TimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds),
        Enabled);
}

/// <summary>
/// Defines a primary bridge mode's timed fallback rule chain: try the primary mode for
/// <see cref="PrimaryTimeoutSeconds"/>, run each enabled entry in <see cref="Steps"/>, then apply <see cref="EndAction"/>.
/// </summary>
public sealed record BridgeFallbackRule
{
    /// <summary>Maximum number of fallback steps retained per rule.</summary>
    public const int MaxSteps = 8;

    /// <summary>Active time budget in seconds allotted to the primary bridge selection.</summary>
    public int PrimaryTimeoutSeconds { get; init; } = 45;

    /// <summary>Ordered fallback steps executed after the primary timeout expires.</summary>
    public ImmutableArray<BridgeFallbackStep> Steps { get; init; } = [];

    /// <summary>Terminal behavior once every enabled step has expired.</summary>
    public BridgeFallbackEndAction EndAction { get; init; } = BridgeFallbackEndAction.RestartChain;

    /// <summary>Returns the default stage timeout in seconds for <paramref name="mode"/>.</summary>
    /// <param name="mode">Bridge transport mode.</param>
    /// <returns>Recommended timeout in seconds.</returns>
    public static int DefaultTimeoutFor(BridgeMode mode) => mode switch
    {
        BridgeMode.Custom => 25,
        BridgeMode.Obfs4 => 45,
        BridgeMode.Meek => 60,
        BridgeMode.Snowflake => 90,
        _ => 45
    };

    /// <summary>Constructs the default fallback chain starting from <paramref name="primary"/>.</summary>
    /// <param name="primary">Primary bridge mode selected by the user.</param>
    /// <returns>Default <see cref="BridgeFallbackRule"/> covering the remaining supported modes.</returns>
    public static BridgeFallbackRule DefaultFor(BridgeMode primary)
    {
        BridgeMode primaryMode = BridgeFallbacks.SupportedModes.Contains(primary) ? primary : BridgeMode.Obfs4;
        ImmutableArray<BridgeFallbackStep> steps = BridgeFallbacks.SupportedModes
            .Where(mode => mode != primaryMode)
            .Select(static mode => new BridgeFallbackStep(mode, DefaultTimeoutFor(mode), Enabled: true))
            .ToImmutableArray();

        return new BridgeFallbackRule
        {
            PrimaryTimeoutSeconds = DefaultTimeoutFor(primaryMode),
            Steps = steps,
            EndAction = BridgeFallbackEndAction.RestartChain
        };
    }

    /// <summary>Clamps timeouts, drops invalid modes, and caps the step list length.</summary>
    internal BridgeFallbackRule Normalized(BridgeMode primary)
    {
        int timeout = Math.Clamp(PrimaryTimeoutSeconds, BridgeFallbackStep.MinTimeoutSeconds, BridgeFallbackStep.MaxTimeoutSeconds);
        BridgeFallbackEndAction endAction = Enum.IsDefined(EndAction) ? EndAction : BridgeFallbackEndAction.RestartChain;

        ImmutableArray<BridgeFallbackStep> steps = Steps.IsDefault
            ? DefaultFor(primary).Steps
            : [.. Steps
                .Where(static step => step is not null && BridgeFallbacks.SupportedModes.Contains(step.Mode))
                .Take(MaxSteps)
                .Select(static step => step.Normalized())];

        return new BridgeFallbackRule
        {
            PrimaryTimeoutSeconds = timeout,
            Steps = steps,
            EndAction = endAction
        };
    }

    /// <inheritdoc/>
    public bool Equals(BridgeFallbackRule? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        if (other is null)
        {
            return false;
        }

        ImmutableArray<BridgeFallbackStep> leftSteps = Steps.IsDefault ? [] : Steps;
        ImmutableArray<BridgeFallbackStep> rightSteps = other.Steps.IsDefault ? [] : other.Steps;
        return PrimaryTimeoutSeconds == other.PrimaryTimeoutSeconds &&
               EndAction == other.EndAction &&
               leftSteps.SequenceEqual(rightSteps);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(PrimaryTimeoutSeconds);
        hash.Add(EndAction);
        if (!Steps.IsDefault)
        {
            foreach (BridgeFallbackStep step in Steps)
            {
                hash.Add(step);
            }
        }

        return hash.ToHashCode();
    }
}

/// <summary>Stores per-primary-mode bridge fallback rule chains owned by one profile.</summary>
public sealed record BridgeFallbacks
{
    /// <summary>Bridge modes that participate in fallback chains (excludes direct non-bridge connections).</summary>
    public static readonly ImmutableArray<BridgeMode> SupportedModes =
        [BridgeMode.Obfs4, BridgeMode.Meek, BridgeMode.Snowflake, BridgeMode.Custom];

    /// <summary>Compiled default fallback chains across all supported bridge modes.</summary>
    public static readonly BridgeFallbacks Default = new()
    {
        Custom = BridgeFallbackRule.DefaultFor(BridgeMode.Custom),
        Obfs4 = BridgeFallbackRule.DefaultFor(BridgeMode.Obfs4),
        Meek = BridgeFallbackRule.DefaultFor(BridgeMode.Meek),
        Snowflake = BridgeFallbackRule.DefaultFor(BridgeMode.Snowflake)
    };

    /// <summary>Fallback chain used when <see cref="BridgeMode.Custom"/> is selected.</summary>
    public BridgeFallbackRule? Custom { get; init; }

    /// <summary>Fallback chain used when <see cref="BridgeMode.Obfs4"/> is selected.</summary>
    public BridgeFallbackRule? Obfs4 { get; init; }

    /// <summary>Fallback chain used when <see cref="BridgeMode.Meek"/> is selected.</summary>
    public BridgeFallbackRule? Meek { get; init; }

    /// <summary>Fallback chain used when <see cref="BridgeMode.Snowflake"/> is selected.</summary>
    public BridgeFallbackRule? Snowflake { get; init; }

    /// <summary>Returns the normalized fallback rule for <paramref name="primary"/>.</summary>
    /// <param name="primary">Primary bridge transport mode.</param>
    /// <returns>Normalized <see cref="BridgeFallbackRule"/>.</returns>
    public BridgeFallbackRule RuleFor(BridgeMode primary) => primary switch
    {
        BridgeMode.Custom => (Custom ?? BridgeFallbackRule.DefaultFor(BridgeMode.Custom)).Normalized(BridgeMode.Custom),
        BridgeMode.Obfs4 => (Obfs4 ?? BridgeFallbackRule.DefaultFor(BridgeMode.Obfs4)).Normalized(BridgeMode.Obfs4),
        BridgeMode.Meek => (Meek ?? BridgeFallbackRule.DefaultFor(BridgeMode.Meek)).Normalized(BridgeMode.Meek),
        BridgeMode.Snowflake => (Snowflake ?? BridgeFallbackRule.DefaultFor(BridgeMode.Snowflake)).Normalized(BridgeMode.Snowflake),
        _ => BridgeFallbackRule.DefaultFor(BridgeMode.Obfs4)
    };

    /// <summary>Returns a copy with the fallback rule for <paramref name="primary"/> replaced by <paramref name="rule"/>.</summary>
    /// <param name="primary">Primary bridge transport mode to update.</param>
    /// <param name="rule">Replacement fallback rule.</param>
    /// <returns>Normalized updated <see cref="BridgeFallbacks"/>.</returns>
    public BridgeFallbacks WithRule(BridgeMode primary, BridgeFallbackRule rule)
    {
        BridgeFallbacks normalized = Normalized();
        BridgeFallbackRule cleanRule = rule.Normalized(primary);
        return primary switch
        {
            BridgeMode.Custom => normalized with { Custom = cleanRule },
            BridgeMode.Obfs4 => normalized with { Obfs4 = cleanRule },
            BridgeMode.Meek => normalized with { Meek = cleanRule },
            BridgeMode.Snowflake => normalized with { Snowflake = cleanRule },
            _ => normalized
        };
    }

    /// <summary>Produces a fully populated, normalized copy across every supported mode.</summary>
    internal BridgeFallbacks Normalized() => new()
    {
        Custom = RuleFor(BridgeMode.Custom),
        Obfs4 = RuleFor(BridgeMode.Obfs4),
        Meek = RuleFor(BridgeMode.Meek),
        Snowflake = RuleFor(BridgeMode.Snowflake)
    };

    /// <inheritdoc/>
    public bool Equals(BridgeFallbacks? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        if (other is null)
        {
            return false;
        }

        BridgeFallbacks left = Normalized();
        BridgeFallbacks right = other.Normalized();
        return Equals(left.Custom, right.Custom) &&
               Equals(left.Obfs4, right.Obfs4) &&
               Equals(left.Meek, right.Meek) &&
               Equals(left.Snowflake, right.Snowflake);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        BridgeFallbacks normalized = Normalized();
        return HashCode.Combine(normalized.Custom, normalized.Obfs4, normalized.Meek, normalized.Snowflake);
    }
}

/// <summary>Immutable mode and executable-path collections backing either the internet or tunnel list.</summary>
public sealed record ProgramLists
{
    /// <summary>Active filtering mode for this pair of lists.</summary>
    public ProgramListMode Mode { get; init; }

    /// <summary>Executable paths active when <see cref="Mode"/> is <see cref="ProgramListMode.Whitelist"/>.</summary>
    public ImmutableArray<string> Whitelist { get; init; } = [];

    /// <summary>Executable paths active when <see cref="Mode"/> is <see cref="ProgramListMode.Blacklist"/>.</summary>
    public ImmutableArray<string> Blacklist { get; init; } = [];

    /// <summary>Executable paths currently enforced according to <see cref="Mode"/>.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> ActiveEntries => Mode switch
    {
        ProgramListMode.Whitelist => Whitelist.IsDefault ? [] : Whitelist,
        ProgramListMode.Blacklist => Blacklist.IsDefault ? [] : Blacklist,
        _ => []
    };

    /// <summary>Trims and deduplicates entries while preserving missing-file paths for future reinstalls.</summary>
    internal ProgramLists Normalized() => this with
    {
        Mode = Enum.IsDefined(Mode) ? Mode : ProgramListMode.Off,
        Whitelist = Clean(Whitelist),
        Blacklist = Clean(Blacklist)
    };

    static ImmutableArray<string> Clean(ImmutableArray<string> entries) => entries.IsDefault
        ? []
        : [.. entries
            .Select(static entry => entry?.Trim() ?? string.Empty)
            .Where(static entry => entry.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <inheritdoc/>
    public bool Equals(ProgramLists? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        if (other is null)
        {
            return false;
        }

        ImmutableArray<string> leftWhitelist = Whitelist.IsDefault ? [] : Whitelist;
        ImmutableArray<string> rightWhitelist = other.Whitelist.IsDefault ? [] : other.Whitelist;
        ImmutableArray<string> leftBlacklist = Blacklist.IsDefault ? [] : Blacklist;
        ImmutableArray<string> rightBlacklist = other.Blacklist.IsDefault ? [] : other.Blacklist;
        return Mode == other.Mode &&
               leftWhitelist.SequenceEqual(rightWhitelist, StringComparer.OrdinalIgnoreCase) &&
               leftBlacklist.SequenceEqual(rightBlacklist, StringComparer.OrdinalIgnoreCase);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Mode);
        if (!Whitelist.IsDefault)
        {
            foreach (string item in Whitelist)
            {
                hash.Add(item, StringComparer.OrdinalIgnoreCase);
            }
        }

        if (!Blacklist.IsDefault)
        {
            foreach (string item in Blacklist)
            {
                hash.Add(item, StringComparer.OrdinalIgnoreCase);
            }
        }

        return hash.ToHashCode();
    }
}

/// <summary>
/// Stores sparse per-profile JSON overrides for static <see cref="ShowInUIAttribute"/> members,
/// omitting entries equal to their compiled defaults so code default updates take effect automatically.
/// </summary>
[JsonConverter(typeof(AdvancedSettingsJsonConverter))]
public sealed record AdvancedSettings
{
    /// <summary>Shared empty override map representing all compiled defaults.</summary>
    public static readonly AdvancedSettings Empty =
        new(ImmutableDictionary<string, string>.Empty.WithComparers(StringComparer.Ordinal));

    /// <summary>Map from <c>TypeName.MemberName</c> key to canonical JSON literal.</summary>
    public ImmutableDictionary<string, string> Entries { get; }

    /// <summary>Whether no overrides are currently stored.</summary>
    [JsonIgnore]
    public bool IsEmpty => Entries.Count == 0;

    /// <summary>Number of non-default overrides stored in this profile.</summary>
    [JsonIgnore]
    public int Count => Entries.Count;

    /// <summary>Creates an empty <see cref="AdvancedSettings"/> container.</summary>
    public AdvancedSettings()
        : this(ImmutableDictionary<string, string>.Empty.WithComparers(StringComparer.Ordinal))
    {
    }

    internal AdvancedSettings(ImmutableDictionary<string, string> entries)
    {
        Entries = entries.WithComparers(StringComparer.Ordinal);
    }

    /// <summary>Checks whether <paramref name="key"/> carries a non-default override.</summary>
    /// <param name="key"><c>TypeName.MemberName</c> setting key.</param>
    /// <returns><c>true</c> when overridden; otherwise <c>false</c>.</returns>
    public bool HasOverride(string key) => Entries.ContainsKey(key);

    /// <summary>Resolves the effective typed value for <paramref name="entry"/>, falling back to its compiled default.</summary>
    /// <param name="entry">Reflected setting entry metadata.</param>
    /// <returns>Overridden value when present and valid; otherwise <see cref="ShowInUIEntry.CodeDefault"/>.</returns>
    public object GetEffectiveValue(ShowInUIEntry entry)
    {
        if (Entries.TryGetValue(entry.Key, out string? rawJson))
        {
            using JsonDocument document = JsonDocument.Parse(rawJson);
            if (entry.TryDeserializeJson(document.RootElement, out object parsed))
            {
                return parsed;
            }
        }

        return entry.CodeDefault;
    }

    /// <summary>Returns an updated map storing <paramref name="value"/> for <paramref name="entry"/>, or removing it if default.</summary>
    /// <param name="entry">Target reflected setting entry.</param>
    /// <param name="value">New value to clamp and store.</param>
    /// <returns>Updated <see cref="AdvancedSettings"/> instance.</returns>
    public AdvancedSettings WithValue(ShowInUIEntry entry, object value)
    {
        object normalized = entry.NormalizeObject(value);
        if (entry.IsAtDefault(normalized))
        {
            return WithoutKey(entry.Key);
        }

        string canonicalJson = entry.SerializeCanonicalJson(normalized);
        return Entries.TryGetValue(entry.Key, out string? existing) && existing == canonicalJson
            ? this
            : new AdvancedSettings(Entries.SetItem(entry.Key, canonicalJson));
    }

    /// <summary>Returns a copy with <paramref name="key"/> removed so it reverts to its compiled default.</summary>
    /// <param name="key">Setting key to clear.</param>
    /// <returns>Updated <see cref="AdvancedSettings"/> instance.</returns>
    public AdvancedSettings WithoutKey(string key) =>
        Entries.ContainsKey(key) ? new AdvancedSettings(Entries.Remove(key)) : this;

    internal AdvancedSettings Normalized()
    {
        if (Entries.IsEmpty)
        {
            return Empty;
        }

        ImmutableDictionary<string, string>.Builder builder =
            ImmutableDictionary.CreateBuilder<string, string>(StringComparer.Ordinal);
        foreach ((string key, string rawJson) in Entries)
        {
            ShowInUIEntry? entry = ShowInUIRegistry.Find(key);
            if (entry is null)
            {
                continue;
            }

            try
            {
                using JsonDocument document = JsonDocument.Parse(rawJson);
                if (entry.TryDeserializeJson(document.RootElement, out object parsed) && !entry.IsAtDefault(parsed))
                {
                    builder[entry.Key] = entry.SerializeCanonicalJson(parsed);
                }
            }
            catch (JsonException)
            {
                // Drop unreadable entries rather than corrupting the profile.
            }
        }

        return builder.Count == 0 ? Empty : new AdvancedSettings(builder.ToImmutable());
    }

    internal static SettingsEffect EffectsBetween(AdvancedSettings? before, AdvancedSettings? after)
    {
        AdvancedSettings left = before ?? Empty;
        AdvancedSettings right = after ?? Empty;
        if (left.IsEmpty && right.IsEmpty)
        {
            return SettingsEffect.None;
        }

        SettingsEffect effect = SettingsEffect.None;
        foreach (string key in left.Entries.Keys.Union(right.Entries.Keys, StringComparer.Ordinal))
        {
            string? leftValue = left.Entries.GetValueOrDefault(key);
            string? rightValue = right.Entries.GetValueOrDefault(key);
            if (leftValue != rightValue && ShowInUIRegistry.Find(key) is { } entry)
            {
                effect |= entry.Attribute.Effect;
            }
        }

        return effect;
    }

    /// <inheritdoc/>
    public bool Equals(AdvancedSettings? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        if (other is null || Entries.Count != other.Entries.Count)
        {
            return false;
        }

        foreach ((string key, string value) in Entries)
        {
            if (!other.Entries.TryGetValue(key, out string? otherValue) || value != otherValue)
            {
                return false;
            }
        }

        return true;
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach ((string key, string value) in Entries.OrderBy(static pair => pair.Key, StringComparer.Ordinal))
        {
            hash.Add(key, StringComparer.Ordinal);
            hash.Add(value, StringComparer.Ordinal);
        }

        return hash.ToHashCode();
    }
}

/// <summary>Serializes <see cref="AdvancedSettings"/> as a flat sorted JSON object of sparse overrides.</summary>
internal sealed class AdvancedSettingsJsonConverter : JsonConverter<AdvancedSettings>
{
    /// <inheritdoc/>
    public override AdvancedSettings Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
        {
            return AdvancedSettings.Empty;
        }

        if (reader.TokenType != JsonTokenType.StartObject)
        {
            throw new JsonException("Advanced settings must be a JSON object.");
        }

        using JsonDocument document = JsonDocument.ParseValue(ref reader);
        var entries = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty property in document.RootElement.EnumerateObject())
        {
            entries[property.Name] = property.Value;
        }

        ImmutableDictionary<string, string> normalized = ShowInUIRegistry.NormalizeMap(entries);
        return normalized.IsEmpty ? AdvancedSettings.Empty : new AdvancedSettings(normalized);
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, AdvancedSettings value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        foreach ((string key, string rawJson) in value.Entries.OrderBy(static pair => pair.Key, StringComparer.Ordinal))
        {
            writer.WritePropertyName(key);
            using JsonDocument document = JsonDocument.Parse(rawJson);
            document.RootElement.WriteTo(writer);
        }

        writer.WriteEndObject();
    }
}

/// <summary>Immutable snapshot of all user-configurable settings belonging to a single profile.</summary>
public record SettingsValues
{
    const int MinMtu = 576;
    const int MaxMtu = 9000;
    const int MaxPort = 65535;

    /// <summary>Selected UI language code or <c>"system"</c> for OS auto-detection.</summary>
    public string Language { get; init; } = "system";

    /// <summary>Optional two-letter ISO exit country code, or <c>null</c> for automatic exit selection.</summary>
    public string? ExitCountry { get; init; }

    /// <summary>Selected Tor bridge transport mode.</summary>
    public BridgeMode BridgeMode { get; init; }

    /// <summary>Selected Meek CDN front domain, <see cref="MeekFronts.Mixed"/>, or <c>null</c> for default.</summary>
    public string? MeekFront { get; init; }

    /// <summary>User-supplied custom bridge lines used when <see cref="BridgeMode"/> is <see cref="BridgeMode.Custom"/>.</summary>
    public ImmutableArray<string> CustomBridges { get; init; } = [];

    /// <summary>Per-mode conditional bridge fallback schedules.</summary>
    public BridgeFallbacks BridgeFallbacks { get; init; } = BridgeFallbacks.Default;

    /// <summary>Whether the WFP kill switch blocks outbound traffic outside Tor.</summary>
    public bool KillSwitch { get; init; } = true;

    /// <summary>Whether <c>sing-box</c> enables strict TUN route enforcement.</summary>
    public bool StrictRoute { get; init; } = true;

    /// <summary>Whether private LAN subnets bypass the Tor tunnel.</summary>
    public bool AllowLan { get; init; } = true;

    /// <summary>System-wide executable whitelist/blacklist enforced by <see cref="InternetFirewall"/>.</summary>
    public ProgramLists InternetLists { get; init; } = new();

    /// <summary>Split-tunnel executable whitelist/blacklist enforced by <c>sing-box</c> and <see cref="KillSwitchGuard"/>.</summary>
    public ProgramLists TunnelLists { get; init; } = new();

    /// <summary>Whether the application starts connecting automatically at launch.</summary>
    public bool AutoConnect { get; init; }

    /// <summary>Whether closing the main window hides the application to the notification tray.</summary>
    public bool MinimizeToTray { get; init; } = true;

    /// <summary>Whether the main window starts hidden in the notification tray.</summary>
    public bool StartMinimized { get; init; }

    /// <summary>Preferred Wintun network adapter name.</summary>
    public string TunInterfaceName { get; init; } = "TorVPN";

    /// <summary>Preferred Wintun maximum transmission unit in bytes.</summary>
    public int Mtu { get; init; } = 1420;

    /// <summary>Preferred local loopback port for Tor's SOCKS5 listener.</summary>
    public int TorSocksPort { get; init; } = 9250;

    /// <summary>Preferred local loopback port for Tor's <c>.onion</c>/<c>.exit</c> DNS mapper.</summary>
    public int TorDnsPort { get; init; } = 9253;

    /// <summary>Preferred local loopback port for Tor's control protocol listener.</summary>
    public int TorControlPort { get; init; } = 9251;

    /// <summary>Sparse overrides for reflected <see cref="ShowInUIAttribute"/> operational parameters.</summary>
    public AdvancedSettings Advanced { get; init; } = AdvancedSettings.Empty;

    /// <summary>Validates and clamps deserialized preferences without silently altering an empty custom bridge mode.</summary>
    internal SettingsValues Normalized()
    {
        SettingsValues defaults = SettingDefinitions.Defaults;
        string? country = ExitCountry?.Trim().ToLowerInvariant();
        string? validCountry = country is { Length: 2 } && char.IsAsciiLetter(country[0]) && char.IsAsciiLetter(country[1])
            ? country
            : null;
        string? front = MeekFront?.Trim();
        return this with
        {
            Language = string.IsNullOrWhiteSpace(Language) ? defaults.Language : Language.Trim(),
            ExitCountry = validCountry,
            MeekFront = string.Equals(front, MeekFronts.Mixed, StringComparison.OrdinalIgnoreCase)
                ? MeekFronts.Mixed
                : MeekFronts.IsKnown(front) ? front : null,
            BridgeMode = Enum.IsDefined(BridgeMode) ? BridgeMode : defaults.BridgeMode,
            CustomBridges = CustomBridges.IsDefault ? [] : [.. BridgeProvider.CleanBridgeLines(CustomBridges)],
            BridgeFallbacks = (BridgeFallbacks ?? BridgeFallbacks.Default).Normalized(),
            InternetLists = (InternetLists ?? new()).Normalized(),
            TunnelLists = (TunnelLists ?? new()).Normalized(),
            Mtu = Mtu is >= MinMtu and <= MaxMtu ? Mtu : defaults.Mtu,
            TunInterfaceName = string.IsNullOrWhiteSpace(TunInterfaceName) ? defaults.TunInterfaceName : TunInterfaceName.Trim(),
            TorSocksPort = TorSocksPort is > 0 and <= MaxPort ? TorSocksPort : defaults.TorSocksPort,
            TorDnsPort = TorDnsPort is > 0 and <= MaxPort ? TorDnsPort : defaults.TorDnsPort,
            TorControlPort = TorControlPort is > 0 and <= MaxPort ? TorControlPort : defaults.TorControlPort,
            Advanced = (Advanced ?? AdvancedSettings.Empty).Normalized()
        };
    }

    /// <inheritdoc/>
    public virtual bool Equals(SettingsValues? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        if (other is null)
        {
            return false;
        }

        ImmutableArray<string> leftBridges = CustomBridges.IsDefault ? [] : CustomBridges;
        ImmutableArray<string> rightBridges = other.CustomBridges.IsDefault ? [] : other.CustomBridges;
        return string.Equals(Language, other.Language, StringComparison.Ordinal) &&
               string.Equals(ExitCountry, other.ExitCountry, StringComparison.Ordinal) &&
               BridgeMode == other.BridgeMode &&
               string.Equals(MeekFront, other.MeekFront, StringComparison.Ordinal) &&
               leftBridges.SequenceEqual(rightBridges, StringComparer.Ordinal) &&
               Equals(BridgeFallbacks, other.BridgeFallbacks) &&
               KillSwitch == other.KillSwitch &&
               StrictRoute == other.StrictRoute &&
               AllowLan == other.AllowLan &&
               Equals(InternetLists, other.InternetLists) &&
               Equals(TunnelLists, other.TunnelLists) &&
               AutoConnect == other.AutoConnect &&
               MinimizeToTray == other.MinimizeToTray &&
               StartMinimized == other.StartMinimized &&
               string.Equals(TunInterfaceName, other.TunInterfaceName, StringComparison.Ordinal) &&
               Mtu == other.Mtu &&
               TorSocksPort == other.TorSocksPort &&
               TorDnsPort == other.TorDnsPort &&
               TorControlPort == other.TorControlPort &&
               Equals(Advanced, other.Advanced);
    }

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Language, StringComparer.Ordinal);
        hash.Add(ExitCountry, StringComparer.Ordinal);
        hash.Add(BridgeMode);
        hash.Add(MeekFront, StringComparer.Ordinal);
        if (!CustomBridges.IsDefault)
        {
            foreach (string bridge in CustomBridges)
            {
                hash.Add(bridge, StringComparer.Ordinal);
            }
        }

        hash.Add(BridgeFallbacks);
        hash.Add(KillSwitch);
        hash.Add(StrictRoute);
        hash.Add(AllowLan);
        hash.Add(InternetLists);
        hash.Add(TunnelLists);
        hash.Add(AutoConnect);
        hash.Add(MinimizeToTray);
        hash.Add(StartMinimized);
        hash.Add(TunInterfaceName, StringComparer.Ordinal);
        hash.Add(Mtu);
        hash.Add(TorSocksPort);
        hash.Add(TorDnsPort);
        hash.Add(TorControlPort);
        hash.Add(Advanced);
        return hash.ToHashCode();
    }
}

/// <summary>Associates one unique profile display name with its immutable <see cref="SettingsValues"/>.</summary>
/// <param name="Name">Profile display name.</param>
/// <param name="Settings">Immutable preference snapshot owned by this profile.</param>
public sealed record SettingsProfile(string Name, SettingsValues Settings)
{
    /// <summary>Whether this entry represents the shipped read-only default profile.</summary>
    [JsonIgnore]
    public bool IsReadOnly => Name == AppSettings.DefaultProfileName;

    /// <inheritdoc/>
    public override string ToString() => Name;
}

/// <summary>Base descriptor connecting a setting property to its reset behavior and runtime <see cref="SettingsEffect"/>.</summary>
public abstract class SettingDefinition
{
    static readonly List<SettingDefinition> Registry = [];

    internal static IReadOnlyList<SettingDefinition> Definitions => Registry.AsReadOnly();

    /// <summary>CLR property name on <see cref="SettingsValues"/>.</summary>
    public readonly string Name;

    /// <summary>Subsystems that must reload when this setting changes.</summary>
    public readonly SettingsEffect Effect;

    /// <summary>Whether resetting this setting is permitted without erasing personal data.</summary>
    public readonly bool CanReset;

    /// <summary>Registers a setting definition in the static definition registry.</summary>
    /// <param name="name">Property name on <see cref="SettingsValues"/>.</param>
    /// <param name="effect">Runtime effects triggered by changes.</param>
    /// <param name="canReset">Whether single-field reset is allowed.</param>
    protected SettingDefinition(string name, SettingsEffect effect, bool canReset)
    {
        Name = name;
        Effect = effect;
        CanReset = canReset;
        Registry.Add(this);
    }

    internal abstract SettingsValues Reset(SettingsValues values);

    internal abstract bool Changed(SettingsValues before, SettingsValues after);
}

/// <summary>Compile-time checked reader/writer descriptor for one typed preference on <see cref="SettingsValues"/>.</summary>
/// <typeparam name="T">CLR value type of the preference.</typeparam>
public sealed class SettingDefinition<T> : SettingDefinition
{
    readonly Func<SettingsValues, T> Reader;
    readonly Func<SettingsValues, T, SettingsValues> Writer;
    readonly Func<T, T, bool> AreEqual;

    internal SettingDefinition(
        Expression<Func<SettingsValues, T>> reader,
        Func<SettingsValues, T, SettingsValues> writer,
        SettingsEffect effect = SettingsEffect.None,
        bool canReset = true,
        Func<T, T, bool>? areEqual = null)
        : base(((MemberExpression)reader.Body).Member.Name, effect, canReset)
    {
        Reader = reader.Compile();
        Writer = writer;
        AreEqual = areEqual ?? EqualityComparer<T>.Default.Equals;
    }

    /// <summary>Reads this preference value from <paramref name="values"/>.</summary>
    /// <param name="values">Profile preferences to inspect.</param>
    /// <returns>Current typed value.</returns>
    public T Read(SettingsValues values) => Reader(values);

    internal SettingsValues Write(SettingsValues values, T value) => Writer(values, value).Normalized();

    internal override SettingsValues Reset(SettingsValues values) => Write(values, Reader(SettingDefinitions.Defaults));

    internal override bool Changed(SettingsValues before, SettingsValues after) => !AreEqual(Reader(before), Reader(after));
}

/// <summary>Central registry of setting defaults, typed descriptors, and combined change-effect detection.</summary>
public static class SettingDefinitions
{
    /// <summary>Compiled default preference snapshot shared by the read-only Default profile and sparse serializer.</summary>
    public static readonly SettingsValues Defaults = new();

    /// <summary>UI language setting definition.</summary>
    public static readonly SettingDefinition<string> Language = new(
        static values => values.Language,
        static (values, language) => values with { Language = language },
        SettingsEffect.Language);

    /// <summary>Preferred Tor exit country setting definition.</summary>
    public static readonly SettingDefinition<string?> ExitCountry = new(
        static values => values.ExitCountry,
        static (values, country) => values with { ExitCountry = country },
        SettingsEffect.Connection);

    /// <summary>Primary bridge transport mode setting definition.</summary>
    public static readonly SettingDefinition<BridgeMode> BridgeMode = new(
        static values => values.BridgeMode,
        static (values, mode) => values with { BridgeMode = mode },
        SettingsEffect.Connection);

    /// <summary>Meek CDN domain-fronting selection setting definition.</summary>
    public static readonly SettingDefinition<string?> MeekFront = new(
        static values => values.MeekFront,
        static (values, front) => values with { MeekFront = front },
        SettingsEffect.Connection);

    /// <summary>User-supplied custom bridge lines setting definition.</summary>
    public static readonly SettingDefinition<ImmutableArray<string>> CustomBridges = new(
        static values => values.CustomBridges,
        static (values, lines) => values with { CustomBridges = lines },
        SettingsEffect.Connection,
        canReset: false,
        areEqual: static (left, right) =>
        {
            ImmutableArray<string> normalizedLeft = left.IsDefault ? [] : left;
            ImmutableArray<string> normalizedRight = right.IsDefault ? [] : right;
            return normalizedLeft.SequenceEqual(normalizedRight, StringComparer.Ordinal);
        });

    /// <summary>Bridge fallback schedules setting definition.</summary>
    public static readonly SettingDefinition<BridgeFallbacks> BridgeFallbacks = new(
        static values => values.BridgeFallbacks,
        static (values, fallbacks) => values with { BridgeFallbacks = fallbacks });

    /// <summary>WFP kill-switch toggle setting definition.</summary>
    public static readonly SettingDefinition<bool> KillSwitch = new(
        static values => values.KillSwitch,
        static (values, enabled) => values with { KillSwitch = enabled },
        SettingsEffect.Connection);

    /// <summary>Wintun strict-route toggle setting definition.</summary>
    public static readonly SettingDefinition<bool> StrictRoute = new(
        static values => values.StrictRoute,
        static (values, enabled) => values with { StrictRoute = enabled },
        SettingsEffect.Connection);

    /// <summary>Private LAN bypass toggle setting definition.</summary>
    public static readonly SettingDefinition<bool> AllowLan = new(
        static values => values.AllowLan,
        static (values, enabled) => values with { AllowLan = enabled },
        SettingsEffect.Connection);

    /// <summary>System-wide internet firewall program lists setting definition.</summary>
    public static readonly SettingDefinition<ProgramLists> InternetLists = new(
        static values => values.InternetLists,
        static (values, lists) => values with { InternetLists = lists },
        SettingsEffect.Internet,
        canReset: false);

    /// <summary>Split-tunnel program lists setting definition.</summary>
    public static readonly SettingDefinition<ProgramLists> TunnelLists = new(
        static values => values.TunnelLists,
        static (values, lists) => values with { TunnelLists = lists },
        SettingsEffect.Connection,
        canReset: false);

    /// <summary>Auto-connect on launch toggle setting definition.</summary>
    public static readonly SettingDefinition<bool> AutoConnect = new(
        static values => values.AutoConnect,
        static (values, enabled) => values with { AutoConnect = enabled });

    /// <summary>Minimize-to-tray on close toggle setting definition.</summary>
    public static readonly SettingDefinition<bool> MinimizeToTray = new(
        static values => values.MinimizeToTray,
        static (values, enabled) => values with { MinimizeToTray = enabled });

    /// <summary>Start-minimized toggle setting definition.</summary>
    public static readonly SettingDefinition<bool> StartMinimized = new(
        static values => values.StartMinimized,
        static (values, enabled) => values with { StartMinimized = enabled });

    /// <summary>Wintun adapter name setting definition.</summary>
    public static readonly SettingDefinition<string> TunInterfaceName = new(
        static values => values.TunInterfaceName,
        static (values, name) => values with { TunInterfaceName = name },
        SettingsEffect.Connection);

    /// <summary>Wintun MTU setting definition.</summary>
    public static readonly SettingDefinition<int> Mtu = new(
        static values => values.Mtu,
        static (values, mtu) => values with { Mtu = mtu },
        SettingsEffect.Connection);

    /// <summary>Tor SOCKS5 loopback port setting definition.</summary>
    public static readonly SettingDefinition<int> TorSocksPort = new(
        static values => values.TorSocksPort,
        static (values, port) => values with { TorSocksPort = port },
        SettingsEffect.Connection);

    /// <summary>Tor local DNS loopback port setting definition.</summary>
    public static readonly SettingDefinition<int> TorDnsPort = new(
        static values => values.TorDnsPort,
        static (values, port) => values with { TorDnsPort = port },
        SettingsEffect.Connection);

    /// <summary>Tor control loopback port setting definition.</summary>
    public static readonly SettingDefinition<int> TorControlPort = new(
        static values => values.TorControlPort,
        static (values, port) => values with { TorControlPort = port },
        SettingsEffect.Connection);

    /// <summary>Sparse advanced overrides setting definition.</summary>
    public static readonly SettingDefinition<AdvancedSettings> Advanced = new(
        static values => values.Advanced,
        static (values, advanced) => values with { Advanced = advanced });

    /// <summary>Computes the combined <see cref="SettingsEffect"/> between two preference snapshots.</summary>
    internal static SettingsEffect Effects(SettingsValues before, SettingsValues after) =>
        SettingDefinition.Definitions
            .Where(setting => setting.Changed(before, after))
            .Aggregate(SettingsEffect.None, static (effect, setting) => effect | setting.Effect)
        | AdvancedSettings.EffectsBetween(before.Advanced, after.Advanced);
}

/// <summary>
/// Owns the application's profile collection, enforces read-only protection on the shipped Default
/// profile, and commits atomic write-through <c>settings.json</c> updates before notifying subscribers.
/// </summary>
public sealed class AppSettings
{
    const bool IsLogEnabled = true;
    const string LegacyDefaultProfileId = "default";

    /// <summary>Reserved name of the read-only shipped profile carrying compiled defaults.</summary>
    public const string DefaultProfileName = "Default";

    static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver { Modifiers = { OmitDefaultSettingsProperties } }
    };

    /// <summary>Whether no settings file existed yet when this instance was loaded.</summary>
    public readonly bool IsFirstRun;

    readonly Lock Gate = new();
    readonly string FilePath;
    SettingsDocument Document;

    /// <summary>Raised after a profile selection or preference update has been persisted to disk.</summary>
    public event Action<SettingsEffect>? Changed;

    AppSettings(SettingsDocument document, string filePath, bool isFirstRun = false)
    {
        Document = document;
        FilePath = filePath;
        IsFirstRun = isFirstRun;
    }

    /// <summary>All available profiles with the read-only <see cref="DefaultProfileName"/> profile first.</summary>
    public IReadOnlyList<SettingsProfile> Profiles =>
        [new(DefaultProfileName, SettingDefinitions.Defaults), .. Document.Profiles];

    /// <summary>Currently active profile.</summary>
    public SettingsProfile CurrentProfile
    {
        get
        {
            SettingsDocument current = Document;
            return current.SelectedProfileName == DefaultProfileName
                ? new(DefaultProfileName, SettingDefinitions.Defaults)
                : current.Profiles.First(profile => profile.Name == current.SelectedProfileName);
        }
    }

    /// <summary>Immutable settings snapshot of <see cref="CurrentProfile"/>.</summary>
    public SettingsValues Values => CurrentProfile.Settings;

    /// <summary>Display name of <see cref="CurrentProfile"/>.</summary>
    public string ActiveProfileName => CurrentProfile.Name;

    /// <summary>Whether <see cref="CurrentProfile"/> is the read-only shipped Default profile.</summary>
    public bool IsDefaultProfile => CurrentProfile.IsReadOnly;

    /// <summary>
    /// Creates a session-backed fallback settings store when <c>UserData\settings.json</c> is unreadable,
    /// preserving the original file untouched on disk while letting the application start.
    /// </summary>
    /// <param name="sessionFallbackPath">Optional override file path; defaults to <see cref="AppPaths.RecoverySettingsFile"/>.</param>
    /// <returns>Operational fallback <see cref="AppSettings"/> instance.</returns>
    public static AppSettings CreateRecoveryFallback(string? sessionFallbackPath = null)
    {
        string path = string.IsNullOrWhiteSpace(sessionFallbackPath)
            ? AppPaths.RecoverySettingsFile
            : sessionFallbackPath;
        var fallback = new AppSettings(
            new([new(AppConstants.InitialProfileName, SettingDefinitions.Defaults)], AppConstants.InitialProfileName),
            path,
            isFirstRun: false);
        ShowInUIRegistry.Apply(fallback.Values.Advanced);
        return fallback;
    }

    /// <summary>Loads the profile document from <paramref name="filePath"/> and applies its sparse advanced overrides.</summary>
    /// <param name="filePath">Optional isolated path; defaults to <see cref="AppPaths.SettingsFile"/>.</param>
    /// <returns>Loaded <see cref="AppSettings"/> owner.</returns>
    public static AppSettings Load(string? filePath = null)
    {
        filePath ??= AppPaths.SettingsFile;
        if (!File.Exists(filePath))
        {
            var initial = new AppSettings(
                new([new(AppConstants.InitialProfileName, SettingDefinitions.Defaults)], AppConstants.InitialProfileName),
                filePath,
                isFirstRun: true);
            ShowInUIRegistry.Apply(initial.Values.Advanced);
            return initial;
        }

        SettingsDocument document;
        bool needsMigration = false;
        try
        {
            document = ExecuteResiliently(() => Read(filePath, out needsMigration), AtomicFile.IsSharingViolation);
        }
        catch (Exception error)
        {
            Log("Settings could not be loaded; the original file remains unchanged", error, isRun: IsLogEnabled);
            throw;
        }

        var loaded = new AppSettings(document, filePath);
        ShowInUIRegistry.Apply(loaded.Values.Advanced);
        if (needsMigration)
        {
            loaded.Save();
        }

        return loaded;
    }

    /// <summary>Atomically writes the current profile document to disk.</summary>
    public void Save()
    {
        lock (Gate)
        {
            Write(Document);
        }
    }

    /// <summary>Selects an existing profile by name, persisting the selection before notifying listeners.</summary>
    /// <param name="name">Target profile display name.</param>
    /// <returns><c>true</c> when a matching profile was selected; otherwise <c>false</c>.</returns>
    public bool SelectProfile(string name)
    {
        string trimmed = name?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
        {
            return false;
        }

        SettingsEffect effect;
        lock (Gate)
        {
            SettingsProfile? profile = Profiles.FirstOrDefault(
                item => item.Name.Equals(trimmed, StringComparison.OrdinalIgnoreCase));
            if (profile is null)
            {
                return false;
            }

            if (profile.Name == ActiveProfileName)
            {
                return true;
            }

            effect = SettingDefinitions.Effects(Values, profile.Settings);
            CommitLocked(Document with { SelectedProfileName = profile.Name });
        }

        NotifyChanged(effect);
        return true;
    }

    /// <summary>Creates and selects a new editable profile initialized from compiled defaults.</summary>
    /// <returns>The newly created and selected <see cref="SettingsProfile"/>.</returns>
    public SettingsProfile CreateProfile()
    {
        SettingsProfile profile;
        SettingsEffect effect;
        lock (Gate)
        {
            int number = 1;
            while (Profiles.Any(existing =>
                existing.Name.Equals($"{AppConstants.FallbackProfileBaseName} {number}", StringComparison.OrdinalIgnoreCase)))
            {
                number++;
            }

            profile = new SettingsProfile($"{AppConstants.FallbackProfileBaseName} {number}", SettingDefinitions.Defaults);
            effect = SettingDefinitions.Effects(Values, profile.Settings);
            CommitLocked(Document with { Profiles = Document.Profiles.Add(profile), SelectedProfileName = profile.Name });
        }

        NotifyChanged(effect);
        return profile;
    }

    /// <summary>Renames the active editable profile, disambiguating collisions automatically.</summary>
    /// <param name="name">Requested new profile name.</param>
    /// <returns><c>true</c> when renamed; <c>false</c> if <paramref name="name"/> is blank.</returns>
    public bool RenameActiveProfile(string name)
    {
        lock (Gate)
        {
            EnsureEditable();
            if (string.IsNullOrWhiteSpace(name))
            {
                return false;
            }

            SettingsProfile current = CurrentProfile;
            string uniqueName = UniqueName(name, Document.Profiles.Where(profile => profile.Name != current.Name));
            CommitLocked(Document with
            {
                Profiles = [.. Document.Profiles.Select(profile =>
                    profile.Name == current.Name ? profile with { Name = uniqueName } : profile)],
                SelectedProfileName = uniqueName
            });
        }

        NotifyChanged(SettingsEffect.None);
        return true;
    }

    /// <summary>Commits one typed preference change to the active editable profile and notifies listeners.</summary>
    /// <typeparam name="T">CLR value type of <paramref name="setting"/>.</typeparam>
    /// <param name="setting">Compile-time checked setting descriptor.</param>
    /// <param name="value">Replacement preference value.</param>
    public void Set<T>(SettingDefinition<T> setting, T value)
    {
        SettingsEffect? pendingEffect = null;
        lock (Gate)
        {
            if (UpdateLocked(setting.Write(Values, value)))
            {
                pendingEffect = setting.Effect;
            }
        }

        if (pendingEffect is { } effect)
        {
            NotifyChanged(effect);
        }
    }

    /// <summary>Atomically updates custom bridge lines and optionally activates <see cref="BridgeMode.Custom"/>.</summary>
    /// <param name="lines">Cleaned custom bridge lines.</param>
    /// <param name="activateCustomMode">Whether to switch <see cref="BridgeMode"/> to Custom when non-empty.</param>
    public void SetCustomBridgesAndMode(ImmutableArray<string> lines, bool activateCustomMode)
    {
        SettingsEffect? pendingEffect = null;
        lock (Gate)
        {
            EnsureEditable();
            SettingsValues before = Values;
            SettingsValues next = SettingDefinitions.CustomBridges.Write(before, lines);
            if (activateCustomMode && next.CustomBridges.Length > 0)
            {
                next = SettingDefinitions.BridgeMode.Write(next, BridgeMode.Custom);
            }

            SettingsEffect effect = SettingDefinitions.Effects(before, next);
            if (UpdateLocked(next))
            {
                pendingEffect = effect;
            }
        }

        if (pendingEffect is { } committedEffect)
        {
            NotifyChanged(committedEffect);
        }
    }

    /// <summary>Resets a single resettable preference back to its compiled default.</summary>
    /// <param name="setting">Setting descriptor to reset.</param>
    /// <returns><c>true</c> if the setting permits resetting; otherwise <c>false</c>.</returns>
    public bool ResetSetting(SettingDefinition setting)
    {
        SettingsEffect? pendingEffect = null;
        lock (Gate)
        {
            EnsureEditable();
            if (!setting.CanReset)
            {
                return false;
            }

            SettingsValues nextValues = setting.Reset(Values);
            SettingsEffect effect = setting.Effect | AdvancedSettings.EffectsBetween(Values.Advanced, nextValues.Advanced);
            if (UpdateLocked(nextValues))
            {
                pendingEffect = effect;
            }
        }

        if (pendingEffect is { } committedEffect)
        {
            NotifyChanged(committedEffect);
        }

        return true;
    }

    /// <summary>Updates or clears one reflected <see cref="ShowInUIAttribute"/> override on the active profile.</summary>
    /// <param name="entry">Reflected setting entry.</param>
    /// <param name="value">New value to clamp and persist sparsely.</param>
    public void SetAdvanced(ShowInUIEntry entry, object value)
    {
        SettingsEffect? pendingEffect = null;
        lock (Gate)
        {
            AdvancedSettings nextAdvanced = Values.Advanced.WithValue(entry, value);
            SettingsEffect effect = AdvancedSettings.EffectsBetween(Values.Advanced, nextAdvanced);
            if (UpdateLocked(Values with { Advanced = nextAdvanced }))
            {
                pendingEffect = effect;
            }
        }

        if (pendingEffect is { } committedEffect)
        {
            NotifyChanged(committedEffect);
        }
    }

    /// <summary>Resets one reflected <see cref="ShowInUIAttribute"/> override back to its compiled default.</summary>
    /// <param name="entry">Reflected setting entry to reset.</param>
    public void ResetAdvanced(ShowInUIEntry entry)
    {
        SettingsEffect? pendingEffect = null;
        lock (Gate)
        {
            AdvancedSettings nextAdvanced = Values.Advanced.WithoutKey(entry.Key);
            SettingsEffect effect = AdvancedSettings.EffectsBetween(Values.Advanced, nextAdvanced);
            if (UpdateLocked(Values with { Advanced = nextAdvanced }))
            {
                pendingEffect = effect;
            }
        }

        if (pendingEffect is { } committedEffect)
        {
            NotifyChanged(committedEffect);
        }
    }

    /// <summary>Clears every reflected <see cref="ShowInUIAttribute"/> override on the active profile.</summary>
    public void ResetAllAdvanced()
    {
        SettingsEffect? pendingEffect = null;
        lock (Gate)
        {
            EnsureEditable();
            if (Values.Advanced.IsEmpty)
            {
                return;
            }

            SettingsEffect effect = AdvancedSettings.EffectsBetween(Values.Advanced, AdvancedSettings.Empty);
            if (UpdateLocked(Values with { Advanced = AdvancedSettings.Empty }))
            {
                pendingEffect = effect;
            }
        }

        if (pendingEffect is { } committedEffect)
        {
            NotifyChanged(committedEffect);
        }
    }

    #region Internal Persistence And Serialization

    static void OmitDefaultSettingsProperties(JsonTypeInfo typeInfo)
    {
        if (typeInfo.Type != typeof(SettingsValues))
        {
            return;
        }

        foreach (JsonPropertyInfo property in typeInfo.Properties)
        {
            if (property.Get is null)
            {
                continue;
            }

            object? defaultValue = property.Get(SettingDefinitions.Defaults);
            property.ShouldSerialize = (_, currentValue) => !SettingPropertyValueEquals(currentValue, defaultValue);
        }
    }

    static bool SettingPropertyValueEquals(object? currentValue, object? defaultValue)
    {
        if (ReferenceEquals(currentValue, defaultValue))
        {
            return true;
        }

        if (currentValue is ImmutableArray<string> currentArray && defaultValue is ImmutableArray<string> defaultArray)
        {
            ImmutableArray<string> normalizedCurrent = currentArray.IsDefault ? [] : currentArray;
            ImmutableArray<string> normalizedDefault = defaultArray.IsDefault ? [] : defaultArray;
            return normalizedCurrent.SequenceEqual(normalizedDefault, StringComparer.Ordinal);
        }

        return Equals(currentValue, defaultValue);
    }

    static SettingsDocument Read(string path, out bool needsMigration)
    {
        string source = File.ReadAllText(path);
        LegacyDocument stored = JsonSerializer.Deserialize<LegacyDocument>(source, SerializerOptions)
            ?? throw new InvalidDataException("The settings document contains null.");
        needsMigration = stored.SelectedProfileName is null ||
                         (!stored.Profiles.IsDefault && stored.Profiles.Any(static profile => profile?.Id is not null));

        List<SettingsProfile> profiles = [];
        string? selected = stored.SelectedProfileName?.Trim();

        if (stored.Profiles.IsDefaultOrEmpty)
        {
            SettingsValues legacyValues = JsonSerializer.Deserialize<SettingsValues>(source, SerializerOptions)
                ?? throw new InvalidDataException("Legacy settings contain null.");
            profiles.Add(new(AppConstants.InitialProfileName, legacyValues.Normalized()));
        }
        else
        {
            for (int index = 0; index < stored.Profiles.Length; index++)
            {
                LegacyProfile? legacyProfile = stored.Profiles[index];
                if (legacyProfile is null)
                {
                    needsMigration = true;
                    continue;
                }

                if (legacyProfile.Id == LegacyDefaultProfileId)
                {
                    if (stored.ActiveProfileId == legacyProfile.Id)
                    {
                        selected = DefaultProfileName;
                    }

                    continue;
                }

                string? candidateTrimmed = legacyProfile.Name?.Trim();
                IEnumerable<SettingsProfile> reserved = profiles.Concat(
                    stored.Profiles
                        .Skip(index + 1)
                        .Where(other => other is not null &&
                                        !string.Equals(other.Name?.Trim(), candidateTrimmed, StringComparison.OrdinalIgnoreCase))
                        .Select(static other => new SettingsProfile(
                            other!.Name?.Trim() ?? AppConstants.FallbackProfileBaseName,
                            SettingDefinitions.Defaults)));

                string name = UniqueName(candidateTrimmed, reserved);
                if (!string.Equals(name, legacyProfile.Name, StringComparison.Ordinal))
                {
                    needsMigration = true;
                }

                profiles.Add(new(name, (legacyProfile.Settings ?? SettingDefinitions.Defaults).Normalized()));
                if (selected is null && legacyProfile.Id == stored.ActiveProfileId)
                {
                    selected = name;
                }
            }
        }

        if (profiles.Count == 0)
        {
            profiles.Add(new(AppConstants.InitialProfileName, SettingDefinitions.Defaults));
        }

        if (stored.ActiveProfileId == LegacyDefaultProfileId && selected is null)
        {
            selected = DefaultProfileName;
        }

        selected = string.Equals(selected, DefaultProfileName, StringComparison.OrdinalIgnoreCase)
            ? DefaultProfileName
            : profiles.FirstOrDefault(profile => profile.Name.Equals(selected, StringComparison.OrdinalIgnoreCase))?.Name
              ?? profiles[0].Name;

        return new([.. profiles], selected);
    }

    bool UpdateLocked(SettingsValues values)
    {
        EnsureEditable();
        SettingsProfile current = CurrentProfile;
        if (values == current.Settings)
        {
            return false;
        }

        CommitLocked(Document with
        {
            Profiles = [.. Document.Profiles.Select(profile =>
                profile.Name == current.Name ? profile with { Settings = values } : profile)]
        });
        return true;
    }

    void EnsureEditable()
    {
        if (IsDefaultProfile)
        {
            throw new InvalidOperationException("The shipped Default profile is read-only.");
        }
    }

    void CommitLocked(SettingsDocument nextDocument)
    {
        Write(nextDocument);
        Document = nextDocument;
        ShowInUIRegistry.Apply(Values.Advanced);
    }

    void NotifyChanged(SettingsEffect effect)
    {
        foreach (Action<SettingsEffect> handler in Changed?.GetInvocationList() ?? [])
        {
            RunSafely(() => handler(effect), operationName: "Settings committed notification");
        }
    }

    void Write(SettingsDocument document)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(document, SerializerOptions);
        AtomicFile.WriteAllBytes(FilePath, payload, writeThrough: true);
        Log($"Saved profile '{document.SelectedProfileName}' to {FilePath}", isRun: IsLogEnabled);
    }

    static string UniqueName(string? name, IEnumerable<SettingsProfile> profiles)
    {
        string baseName = string.IsNullOrWhiteSpace(name) ? AppConstants.FallbackProfileBaseName : name.Trim();
        HashSet<string> usedNames = profiles
            .Select(static profile => profile.Name)
            .Append(DefaultProfileName)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        string candidate = baseName;
        for (int number = 2; usedNames.Contains(candidate); number++)
        {
            candidate = $"{baseName} {number}";
        }

        return candidate;
    }

    sealed record SettingsDocument(ImmutableArray<SettingsProfile> Profiles, string SelectedProfileName);

    sealed record LegacyDocument
    {
        public ImmutableArray<LegacyProfile> Profiles { get; init; } = [];
        public string? ActiveProfileId { get; init; }
        public string? SelectedProfileName { get; init; }
    }

    sealed record LegacyProfile
    {
        public string? Id { get; init; }
        public string? Name { get; init; }
        public SettingsValues? Settings { get; init; }
    }

    #endregion
}
