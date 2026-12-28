using System.Linq.Expressions;
using System.Text.Json.Serialization.Metadata;
using TorVpnForWindows.Core;
using TorVpnForWindows.Localization;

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

/// <summary>Filter mode flags for internet or tunnel program and website lists.</summary>
public enum ProgramListMode
{
    /// <summary>Neither whitelist nor blacklist is active.</summary>
    Off,

    /// <summary>Only listed programs/websites are permitted (internet) or routed through Tor (tunnel).</summary>
    Whitelist,

    /// <summary>Listed programs/websites are blocked (internet) or bypass Tor directly (tunnel).</summary>
    Blacklist,

    /// <summary>Whitelist defines the active scope while blacklist carves exceptions out of it.</summary>
    Both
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

    /// <summary>Website/domain filter rules changed and can be hot-swapped live inside <see cref="DomainRouter"/>.</summary>
    Websites = 8,

    /// <summary>All runtime subsystems must be refreshed.</summary>
    All = Language | Internet | Connection | Websites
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
    /// <returns>Normalized <see cref="BridgeFallbackStep"/>.</returns>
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
    /// <param name="primary">Primary bridge mode used when seeding missing default steps.</param>
    /// <returns>Normalized <see cref="BridgeFallbackRule"/>.</returns>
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
    /// <returns>Normalized <see cref="BridgeFallbacks"/> snapshot.</returns>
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

/// <summary>Immutable mode, executable-path, and website-rule collections backing either the internet or tunnel list.</summary>
public sealed record ProgramLists
{
    /// <summary>Active filtering mode for this pair of lists.</summary>
    public ProgramListMode Mode { get; init; }

    /// <summary>Executable paths active when <see cref="WhitelistEnabled"/> is <c>true</c>.</summary>
    public ImmutableArray<string> Whitelist { get; init; } = [];

    /// <summary>Executable paths active when <see cref="BlacklistEnabled"/> is <c>true</c>.</summary>
    public ImmutableArray<string> Blacklist { get; init; } = [];

    /// <summary>Website/domain rules active when <see cref="WhitelistEnabled"/> is <c>true</c>.</summary>
    public ImmutableArray<WebsiteRule> WebsiteWhitelist { get; init; } = [];

    /// <summary>Website/domain rules active when <see cref="BlacklistEnabled"/> is <c>true</c>.</summary>
    public ImmutableArray<WebsiteRule> WebsiteBlacklist { get; init; } = [];

    /// <summary>Whether the whitelist switch is turned on.</summary>
    [JsonIgnore]
    public bool WhitelistEnabled => Mode is ProgramListMode.Whitelist or ProgramListMode.Both;

    /// <summary>Whether the blacklist switch is turned on.</summary>
    [JsonIgnore]
    public bool BlacklistEnabled => Mode is ProgramListMode.Blacklist or ProgramListMode.Both;

    /// <summary>Executable paths currently enforced for the primary active mode (with blacklist exceptions removed in <see cref="ProgramListMode.Both"/>).</summary>
    [JsonIgnore]
    public IReadOnlyList<string> ActiveEntries
    {
        get
        {
            ImmutableArray<string> white = Whitelist.IsDefault ? [] : Whitelist;
            ImmutableArray<string> black = Blacklist.IsDefault ? [] : Blacklist;
            if (WhitelistEnabled)
            {
                return BlacklistEnabled && black.Length > 0
                    ? white.Where(entry => !black.Contains(entry, StringComparer.OrdinalIgnoreCase)).ToArray()
                    : white;
            }

            return BlacklistEnabled ? black : [];
        }
    }

    /// <summary>Combines independent whitelist and blacklist toggle states into a <see cref="ProgramListMode"/>.</summary>
    /// <param name="whitelistEnabled">Whether the whitelist switch is enabled.</param>
    /// <param name="blacklistEnabled">Whether the blacklist switch is enabled.</param>
    /// <returns>Corresponding <see cref="ProgramListMode"/>.</returns>
    public static ProgramListMode ComposeMode(bool whitelistEnabled, bool blacklistEnabled) =>
        (whitelistEnabled, blacklistEnabled) switch
        {
            (true, true) => ProgramListMode.Both,
            (true, false) => ProgramListMode.Whitelist,
            (false, true) => ProgramListMode.Blacklist,
            _ => ProgramListMode.Off
        };

    /// <summary>Trims and deduplicates program and website entries while preserving missing-file paths for future reinstalls.</summary>
    /// <param name="forbidTorOnlyBlacklist">When <c>true</c>, strips <c>.onion</c>/<c>.exit</c> entries from <see cref="WebsiteBlacklist"/>.</param>
    /// <returns>Normalized <see cref="ProgramLists"/> instance.</returns>
    internal ProgramLists Normalized(bool forbidTorOnlyBlacklist = false) => this with
    {
        Mode = Enum.IsDefined(Mode) ? Mode : ProgramListMode.Off,
        Whitelist = Clean(Whitelist),
        Blacklist = Clean(Blacklist),
        WebsiteWhitelist = DomainRules.Clean(WebsiteWhitelist),
        WebsiteBlacklist = DomainRules.Clean(WebsiteBlacklist, forbidTorOnlyBlacklist)
    };

    /// <summary>Checks whether program-level WFP/routing rules differ between <paramref name="before"/> and <paramref name="after"/>.</summary>
    /// <param name="before">Previous normalized list snapshot.</param>
    /// <param name="after">Updated normalized list snapshot.</param>
    /// <param name="emptyWhitelistChangesDefault">Whether toggling an empty program whitelist alters default routing (true for Tunnel, false for WFP when websites exist).</param>
    /// <returns><c>true</c> when program-level enforcement must reload; <c>false</c> when only website rules changed.</returns>
    internal static bool ProgramEnforcementChanged(ProgramLists before, ProgramLists after, bool emptyWhitelistChangesDefault)
    {
        ImmutableArray<string> beforeBlack = before.BlacklistEnabled && !before.Blacklist.IsDefault ? before.Blacklist : [];
        ImmutableArray<string> afterBlack = after.BlacklistEnabled && !after.Blacklist.IsDefault ? after.Blacklist : [];
        if (!beforeBlack.SequenceEqual(afterBlack, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        if (emptyWhitelistChangesDefault && before.WhitelistEnabled != after.WhitelistEnabled)
        {
            return true;
        }

        IReadOnlyList<string> beforeWhite = before.WhitelistEnabled ? before.ActiveEntries : [];
        IReadOnlyList<string> afterWhite = after.WhitelistEnabled ? after.ActiveEntries : [];
        bool beforeEnforcesWfpWhitelist = before.WhitelistEnabled && (beforeWhite.Count > 0 || before.WebsiteWhitelist.IsDefaultOrEmpty);
        bool afterEnforcesWfpWhitelist = after.WhitelistEnabled && (afterWhite.Count > 0 || after.WebsiteWhitelist.IsDefaultOrEmpty);
        return beforeEnforcesWfpWhitelist != afterEnforcesWfpWhitelist ||
               !beforeWhite.SequenceEqual(afterWhite, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Trims entries, drops blank values, and deduplicates case-insensitively while preserving order.</summary>
    /// <param name="entries">Candidate executable path array.</param>
    /// <returns>Cleaned immutable executable path array.</returns>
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
        ImmutableArray<WebsiteRule> leftWebWhite = WebsiteWhitelist.IsDefault ? [] : WebsiteWhitelist;
        ImmutableArray<WebsiteRule> rightWebWhite = other.WebsiteWhitelist.IsDefault ? [] : other.WebsiteWhitelist;
        ImmutableArray<WebsiteRule> leftWebBlack = WebsiteBlacklist.IsDefault ? [] : WebsiteBlacklist;
        ImmutableArray<WebsiteRule> rightWebBlack = other.WebsiteBlacklist.IsDefault ? [] : other.WebsiteBlacklist;
        return Mode == other.Mode &&
               leftWhitelist.SequenceEqual(rightWhitelist, StringComparer.OrdinalIgnoreCase) &&
               leftBlacklist.SequenceEqual(rightBlacklist, StringComparer.OrdinalIgnoreCase) &&
               leftWebWhite.SequenceEqual(rightWebWhite) &&
               leftWebBlack.SequenceEqual(rightWebBlack);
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

        if (!WebsiteWhitelist.IsDefault)
        {
            foreach (WebsiteRule rule in WebsiteWhitelist)
            {
                hash.Add(rule);
            }
        }

        if (!WebsiteBlacklist.IsDefault)
        {
            foreach (WebsiteRule rule in WebsiteBlacklist)
            {
                hash.Add(rule);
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
    public readonly ImmutableDictionary<string, string> Entries;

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

    /// <summary>Creates an <see cref="AdvancedSettings"/> container wrapping <paramref name="entries"/> with ordinal key semantics.</summary>
    /// <param name="entries">Pre-normalized sparse JSON literal map.</param>
    internal AdvancedSettings(ImmutableDictionary<string, string> entries)
    {
        Entries = entries.WithComparers(StringComparer.Ordinal);
    }

    /// <summary>Resolves the effective typed value for <paramref name="entry"/>, falling back to its compiled default.</summary>
    /// <param name="entry">Reflected setting entry metadata.</param>
    /// <returns>Overridden value when present and valid; otherwise <see cref="ShowInUIEntry.CodeDefault"/>.</returns>
    public object GetEffectiveValue(ShowInUIEntry entry)
    {
        if (Entries.TryGetValue(entry.Key, out string? rawJson))
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(rawJson);
                if (entry.TryDeserializeJson(document.RootElement, out object parsed))
                {
                    return parsed;
                }
            }
            catch (JsonException)
            {
                // Fall back to compiled default when an entry contains malformed JSON.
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

    /// <summary>Filters unknown, malformed, or default-equal entries and canonicalizes valid JSON overrides.</summary>
    /// <returns>Sparse normalized <see cref="AdvancedSettings"/> map.</returns>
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

    /// <summary>Computes the union of runtime <see cref="SettingsEffect"/> flags for overrides differing between <paramref name="before"/> and <paramref name="after"/>.</summary>
    /// <param name="before">Previous advanced settings snapshot, or <c>null</c>.</param>
    /// <param name="after">Updated advanced settings snapshot, or <c>null</c>.</param>
    /// <returns>Combined <see cref="SettingsEffect"/> flags for modified entries.</returns>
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

    /// <summary>Selected UI language code or <see cref="LocManager.SystemLanguage"/> for OS auto-detection.</summary>
    public string Language { get; init; } = LocManager.SystemLanguage;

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

    /// <summary>System-wide executable and website whitelist/blacklist enforced by <see cref="InternetFirewall"/> and <see cref="DomainRouter"/>.</summary>
    public ProgramLists InternetLists { get; init; } = new();

    /// <summary>Split-tunnel executable and website whitelist/blacklist enforced by <c>sing-box</c>, <see cref="KillSwitchGuard"/>, and <see cref="DomainRouter"/>.</summary>
    public ProgramLists TunnelLists { get; init; } = new();

    /// <summary>Master switch controlling whether website rules in <see cref="InternetLists"/> and <see cref="TunnelLists"/> are actively enforced.</summary>
    public bool WebsiteFilteringEnabled { get; init; } = true;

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
    /// <returns>Normalized <see cref="SettingsValues"/> snapshot.</returns>
    internal SettingsValues Normalized()
    {
        SettingsValues defaults = SettingDefinitions.Defaults;
        string? country = ExitCountry?.Trim().ToLowerInvariant();
        string? validCountry = country is { Length: 2 } && char.IsAsciiLetter(country[0]) && char.IsAsciiLetter(country[1])
            ? country
            : null;
        return this with
        {
            Language = string.IsNullOrWhiteSpace(Language) ? defaults.Language : Language.Trim(),
            ExitCountry = validCountry,
            MeekFront = MeekFronts.TryGetCanonical(MeekFront),
            BridgeMode = Enum.IsDefined(BridgeMode) ? BridgeMode : defaults.BridgeMode,
            CustomBridges = CustomBridges.IsDefault ? [] : [.. BridgeProvider.CleanBridgeLines(CustomBridges)],
            BridgeFallbacks = (BridgeFallbacks ?? BridgeFallbacks.Default).Normalized(),
            InternetLists = (InternetLists ?? new()).Normalized(),
            TunnelLists = (TunnelLists ?? new()).Normalized(forbidTorOnlyBlacklist: true),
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
               WebsiteFilteringEnabled == other.WebsiteFilteringEnabled &&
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
        hash.Add(WebsiteFilteringEnabled);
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

    /// <summary>Read-only view of all registered setting descriptors in declaration order.</summary>
    internal static readonly IReadOnlyList<SettingDefinition> Definitions = Registry.AsReadOnly();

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

    /// <summary>Returns a copy of <paramref name="values"/> with this setting restored to its compiled default.</summary>
    /// <param name="values">Source preference snapshot.</param>
    /// <returns>Updated <see cref="SettingsValues"/> snapshot.</returns>
    internal abstract SettingsValues Reset(SettingsValues values);

    /// <summary>Determines whether this setting differs between <paramref name="before"/> and <paramref name="after"/>.</summary>
    /// <param name="before">Previous preference snapshot.</param>
    /// <param name="after">Updated preference snapshot.</param>
    /// <returns><c>true</c> when the setting value changed; otherwise <c>false</c>.</returns>
    internal abstract bool Changed(SettingsValues before, SettingsValues after);
}

/// <summary>Compile-time checked reader/writer descriptor for one typed preference on <see cref="SettingsValues"/>.</summary>
/// <typeparam name="T">CLR value type of the preference.</typeparam>
public sealed class SettingDefinition<T> : SettingDefinition
{
    readonly Func<SettingsValues, T> Reader;
    readonly Func<SettingsValues, T, SettingsValues> Writer;
    readonly Func<T, T, bool> AreEqual;

    /// <summary>Creates and registers a typed setting descriptor from a property member expression and updater delegate.</summary>
    /// <param name="reader">Member-access expression selecting the property on <see cref="SettingsValues"/>.</param>
    /// <param name="writer">Delegate producing a copy of <see cref="SettingsValues"/> with the new value.</param>
    /// <param name="effect">Runtime subsystem flags affected by edits.</param>
    /// <param name="canReset">Whether single-setting reset is permitted.</param>
    /// <param name="areEqual">Optional custom equality comparer; defaults to <see cref="EqualityComparer{T}.Default"/>.</param>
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

    /// <summary>Applies <paramref name="value"/> to <paramref name="values"/> and returns the normalized snapshot.</summary>
    /// <param name="values">Source profile preferences.</param>
    /// <param name="value">Replacement preference value.</param>
    /// <returns>Normalized <see cref="SettingsValues"/> carrying <paramref name="value"/>.</returns>
    internal SettingsValues Write(SettingsValues values, T value) => Writer(values, value).Normalized();

    /// <inheritdoc/>
    internal override SettingsValues Reset(SettingsValues values) => Write(values, Reader(SettingDefinitions.Defaults));

    /// <inheritdoc/>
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

    /// <summary>System-wide internet firewall program and website lists setting definition.</summary>
    public static readonly SettingDefinition<ProgramLists> InternetLists = new(
        static values => values.InternetLists,
        static (values, lists) => values with { InternetLists = lists },
        SettingsEffect.Internet | SettingsEffect.Websites,
        canReset: false);

    /// <summary>Split-tunnel program and website lists setting definition.</summary>
    public static readonly SettingDefinition<ProgramLists> TunnelLists = new(
        static values => values.TunnelLists,
        static (values, lists) => values with { TunnelLists = lists },
        SettingsEffect.Connection | SettingsEffect.Websites,
        canReset: false);

    /// <summary>Master website-rule enforcement switch toggled from the UI or Chrome extension context menu.</summary>
    public static readonly SettingDefinition<bool> WebsiteFilteringEnabled = new(
        static values => values.WebsiteFilteringEnabled,
        static (values, enabled) => values with { WebsiteFilteringEnabled = enabled },
        SettingsEffect.Websites);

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

    /// <summary>Computes the combined <see cref="SettingsEffect"/> between two preference snapshots, keeping website-only edits zero-downtime.</summary>
    /// <param name="before">Previous preference snapshot.</param>
    /// <param name="after">Updated preference snapshot.</param>
    /// <returns>Bitwise union of all affected <see cref="SettingsEffect"/> flags.</returns>
    internal static SettingsEffect Effects(SettingsValues before, SettingsValues after)
    {
        SettingsEffect effect = AdvancedSettings.EffectsBetween(before.Advanced, after.Advanced);
        foreach (SettingDefinition setting in SettingDefinition.Definitions)
        {
            if (!setting.Changed(before, after))
            {
                continue;
            }

            if (ReferenceEquals(setting, InternetLists))
            {
                effect |= ProgramLists.ProgramEnforcementChanged(before.InternetLists, after.InternetLists, emptyWhitelistChangesDefault: false)
                    ? SettingsEffect.Internet | SettingsEffect.Websites
                    : SettingsEffect.Websites;
            }
            else if (ReferenceEquals(setting, TunnelLists))
            {
                effect |= ProgramLists.ProgramEnforcementChanged(before.TunnelLists, after.TunnelLists, emptyWhitelistChangesDefault: true)
                    ? SettingsEffect.Connection | SettingsEffect.Websites
                    : SettingsEffect.Websites;
            }
            else
            {
                effect |= setting.Effect;
            }
        }

        return effect;
    }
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
    volatile SettingsDocument Document;

    /// <summary>Initializes an <see cref="AppSettings"/> owner backed by <paramref name="filePath"/>.</summary>
    /// <param name="document">Initial validated profile document.</param>
    /// <param name="filePath">Target JSON settings file path on disk.</param>
    /// <param name="isFirstRun">Whether no prior settings file existed on disk.</param>
    AppSettings(SettingsDocument document, string filePath, bool isFirstRun = false)
    {
        Document = document;
        FilePath = filePath;
        IsFirstRun = isFirstRun;
    }

    /// <summary>Raised after a profile selection or preference update has been persisted to disk.</summary>
    public event Action<SettingsEffect>? Changed;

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
        if (needsMigration)
        {
            loaded.Save();
        }

        ShowInUIRegistry.Apply(loaded.Values.Advanced);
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
            SettingsValues before = Values;
            SettingsValues next = setting.Write(before, value);
            SettingsEffect calculatedEffect = SettingDefinitions.Effects(before, next);
            if (UpdateLocked(next))
            {
                pendingEffect = calculatedEffect;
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

    /// <summary>Configures <see cref="SettingsValues"/> JSON serialization to omit properties equal to <see cref="SettingDefinitions.Defaults"/>.</summary>
    /// <param name="typeInfo">Resolved JSON contract metadata.</param>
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

    /// <summary>Compares a serialized <see cref="SettingsValues"/> property value against its compiled default, normalizing <see cref="ImmutableArray{T}"/>.</summary>
    /// <param name="currentValue">Candidate property value on the profile being serialized.</param>
    /// <param name="defaultValue">Compiled default property value.</param>
    /// <returns><c>true</c> when equal to the default and eligible for sparse omission.</returns>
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

    /// <summary>Reads and migrates a modern or legacy <c>settings.json</c> document from <paramref name="path"/>.</summary>
    /// <param name="path">Settings JSON file path to read.</param>
    /// <param name="needsMigration">Receives <c>true</c> when legacy keys or invalid profile selections were upgraded.</param>
    /// <returns>Normalized <see cref="SettingsDocument"/> ready for active use.</returns>
    static SettingsDocument Read(string path, out bool needsMigration)
    {
        string source = File.ReadAllText(path);
        LegacyDocument stored = JsonSerializer.Deserialize<LegacyDocument>(source, SerializerOptions)
            ?? throw new InvalidDataException("The settings document contains null.");
        needsMigration = string.IsNullOrWhiteSpace(stored.SelectedProfileName) ||
                         (!stored.Profiles.IsDefault && stored.Profiles.Any(static profile => profile?.Id is not null));

        List<SettingsProfile> profiles = [];
        string? selected = string.IsNullOrWhiteSpace(stored.SelectedProfileName)
            ? null
            : stored.SelectedProfileName.Trim();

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
                    if (selected is null && stored.ActiveProfileId == legacyProfile.Id)
                    {
                        selected = DefaultProfileName;
                    }

                    continue;
                }

                string? candidateTrimmed = legacyProfile.Name?.Trim();
                IEnumerable<SettingsProfile> reserved = profiles.Concat(
                    stored.Profiles
                        .Skip(index + 1)
                        .OfType<LegacyProfile>()
                        .Where(other => !string.Equals(other.Name?.Trim(), candidateTrimmed, StringComparison.OrdinalIgnoreCase))
                        .Select(static other => new SettingsProfile(
                            other.Name?.Trim() ?? AppConstants.FallbackProfileBaseName,
                            SettingDefinitions.Defaults)));

                string name = UniqueName(candidateTrimmed, reserved);
                if (!string.Equals(name, legacyProfile.Name, StringComparison.Ordinal))
                {
                    needsMigration = true;
                }

                SettingsValues migratedSettings = (legacyProfile.Settings ?? SettingDefinitions.Defaults).Normalized();
                if (legacyProfile.Settings?.WebsiteFilters is { } legacyWeb)
                {
                    migratedSettings = MigrateLegacyWebsiteFilters(migratedSettings, legacyWeb);
                    needsMigration = true;
                }

                profiles.Add(new(name, migratedSettings));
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

        if (!string.Equals(selected, stored.SelectedProfileName, StringComparison.Ordinal))
        {
            needsMigration = true;
        }

        return new([.. profiles], selected);
    }

    /// <summary>Replaces the active editable profile's settings with <paramref name="values"/> when changed while holding <see cref="Gate"/>.</summary>
    /// <param name="values">Normalized replacement settings snapshot.</param>
    /// <returns><c>true</c> when the profile changed and was persisted; otherwise <c>false</c>.</returns>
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

    /// <summary>Throws <see cref="InvalidOperationException"/> when the active profile is the read-only Default profile.</summary>
    void EnsureEditable()
    {
        if (IsDefaultProfile)
        {
            throw new InvalidOperationException("The shipped Default profile is read-only.");
        }
    }

    /// <summary>Persists <paramref name="nextDocument"/> to disk before updating <see cref="Document"/> and applying <see cref="ShowInUIRegistry"/>.</summary>
    /// <param name="nextDocument">New immutable profile document to commit.</param>
    void CommitLocked(SettingsDocument nextDocument)
    {
        Write(nextDocument);
        Document = nextDocument;
        ShowInUIRegistry.Apply(Values.Advanced);
    }

    /// <summary>Invokes each <see cref="Changed"/> subscriber inside <c>RunSafely</c> so one handler cannot block others.</summary>
    /// <param name="effect">Combined runtime subsystem flags affected by the commit.</param>
    void NotifyChanged(SettingsEffect effect)
    {
        foreach (Action<SettingsEffect> handler in Changed?.GetInvocationList() ?? [])
        {
            RunSafely(() => handler(effect), operationName: "Settings committed notification");
        }
    }

    /// <summary>Serializes <paramref name="document"/> and writes it atomically with <c>writeThrough: true</c> to <see cref="FilePath"/>.</summary>
    /// <param name="document">Profile document to persist.</param>
    void Write(SettingsDocument document)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(document, SerializerOptions);
        AtomicFile.WriteAllBytes(FilePath, payload, writeThrough: true);
        Log($"Saved profile '{document.SelectedProfileName}' to {FilePath}", isRun: IsLogEnabled);
    }

    /// <summary>Produces a unique non-empty profile display name that does not collide with <see cref="DefaultProfileName"/> or <paramref name="profiles"/>.</summary>
    /// <param name="name">Requested profile display name.</param>
    /// <param name="profiles">Existing profiles whose names are already reserved.</param>
    /// <returns>Disambiguated profile display name.</returns>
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

    /// <summary>Immutable in-memory representation of persisted user profiles and the active profile name.</summary>
    /// <param name="Profiles">Editable user-created profiles (excluding the virtual Default profile).</param>
    /// <param name="SelectedProfileName">Display name of the currently active profile.</param>
    sealed record SettingsDocument(ImmutableArray<SettingsProfile> Profiles, string SelectedProfileName);

    /// <summary>Deserialization envelope accepting both current and legacy <c>settings.json</c> profile schemas.</summary>
    sealed record LegacyDocument
    {
        /// <summary>Stored profile array, or empty for single-profile legacy files.</summary>
        public ImmutableArray<LegacyProfile> Profiles { get; init; } = [];

        /// <summary>Legacy GUID/slug profile identifier superseded by <see cref="SelectedProfileName"/>.</summary>
        public string? ActiveProfileId { get; init; }

        /// <summary>Selected profile display name.</summary>
        public string? SelectedProfileName { get; init; }
    }

    /// <summary>Deserialization model for a single profile entry supporting legacy <see cref="Id"/> fields.</summary>
    sealed record LegacyProfile
    {
        /// <summary>Optional legacy profile identifier removed during migration.</summary>
        public string? Id { get; init; }

        /// <summary>Profile display name.</summary>
        public string? Name { get; init; }

        /// <summary>Profile settings payload.</summary>
        public LegacySettingsValues? Settings { get; init; }
    }

    /// <summary>Deserialization subtype capturing transient v2.3.0 <c>WebsiteFilters</c> data for one-time migration into unified lists.</summary>
    sealed record LegacySettingsValues : SettingsValues
    {
        /// <summary>Legacy v2.3.0 separate website filters block, or <c>null</c> when absent.</summary>
        public LegacyWebsiteFilters? WebsiteFilters { get; init; }
    }

    /// <summary>Legacy v2.3.0 website filter envelope migrated into <see cref="SettingsValues.InternetLists"/> and <see cref="SettingsValues.TunnelLists"/>.</summary>
    sealed record LegacyWebsiteFilters
    {
        public bool Enabled { get; init; } = true;
        public ImmutableArray<LegacyWebsiteRule> Rules { get; init; } = [];
    }

    /// <summary>Legacy v2.3.0 website rule entry.</summary>
    sealed record LegacyWebsiteRule(string? Domain, bool IncludeSubdomains = true, string? Action = null);

    /// <summary>Moves rules from a transient v2.3.0 <c>WebsiteFilters</c> block into unified Internet and Tunnel lists.</summary>
    static SettingsValues MigrateLegacyWebsiteFilters(SettingsValues values, LegacyWebsiteFilters legacy)
    {
        ProgramLists internet = values.InternetLists;
        ProgramLists tunnel = values.TunnelLists;

        if (!legacy.Rules.IsDefaultOrEmpty)
        {
            List<WebsiteRule> internetBlack = [.. internet.WebsiteBlacklist];
            List<WebsiteRule> tunnelWhite = [.. tunnel.WebsiteWhitelist];
            List<WebsiteRule> tunnelBlack = [.. tunnel.WebsiteBlacklist];
            bool addedInternetBlack = false;
            bool addedTunnelWhite = false;
            bool addedTunnelBlack = false;

            foreach (LegacyWebsiteRule? rule in legacy.Rules)
            {
                if (rule is null || string.IsNullOrWhiteSpace(rule.Domain))
                {
                    continue;
                }

                var candidate = new WebsiteRule(rule.Domain, rule.IncludeSubdomains);
                if (string.Equals(rule.Action, "Block", StringComparison.OrdinalIgnoreCase))
                {
                    internetBlack.Add(candidate);
                    addedInternetBlack = true;
                }
                else if (string.Equals(rule.Action, "Tor", StringComparison.OrdinalIgnoreCase))
                {
                    tunnelWhite.Add(candidate);
                    addedTunnelWhite = true;
                }
                else
                {
                    tunnelBlack.Add(candidate);
                    addedTunnelBlack = true;
                }
            }

            if (addedInternetBlack)
            {
                internet = internet with
                {
                    Mode = ProgramLists.ComposeMode(internet.WhitelistEnabled, blacklistEnabled: true),
                    WebsiteBlacklist = [.. internetBlack]
                };
            }

            if (addedTunnelWhite || addedTunnelBlack)
            {
                tunnel = tunnel with
                {
                    Mode = ProgramLists.ComposeMode(
                        tunnel.WhitelistEnabled || addedTunnelWhite,
                        tunnel.BlacklistEnabled || addedTunnelBlack),
                    WebsiteWhitelist = [.. tunnelWhite],
                    WebsiteBlacklist = [.. tunnelBlack]
                };
            }
        }

        return (values with
        {
            WebsiteFilteringEnabled = legacy.Enabled,
            InternetLists = internet,
            TunnelLists = tunnel
        }).Normalized();
    }

    #endregion
}
