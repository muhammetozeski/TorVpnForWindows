using System.Collections.Immutable;
using System.Globalization;
using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Core;

/// <summary>Logical sections used by the lazy-loaded Advanced Settings panel.</summary>
public enum AdvancedSection
{
    ConnectionAndResilience,
    TorAndBridges,
    TunnelAndDns,
    ProcessesAndLogging
}

/// <summary>
/// Marks a mutable static central value so it is discovered on demand by reflection, bound to a
/// compact editor row in Advanced Settings, and persisted per profile only when changed from its
/// compiled default.
/// </summary>
[AttributeUsage(AttributeTargets.Field | AttributeTargets.Property, AllowMultiple = false)]
public sealed class ShowInUIAttribute : Attribute
{
    public string? TimeSpanFactory { get; }
    public double Min { get; init; } = double.NaN;
    public double Max { get; init; } = double.NaN;
    public string? UnitKey { get; init; }
    public SettingsEffect Effect { get; init; } = SettingsEffect.None;
    public int Order { get; init; }

    public ShowInUIAttribute(string? timeSpanFactory = null)
    {
        TimeSpanFactory = timeSpanFactory;
    }
}

/// <summary>One reflected static field or property decorated with <see cref="ShowInUIAttribute"/>.</summary>
public sealed partial class ShowInUIEntry
{
    private readonly Func<object> _getter;
    private readonly Action<object> _setter;
    private readonly Func<double, TimeSpan>? _fromTimeUnit;
    private readonly Func<TimeSpan, double>? _toTimeUnit;
    private readonly FieldInfo? _localizedTitleField;
    private readonly FieldInfo? _localizedUnitField;

    public string Key { get; }
    public string TypeName { get; }
    public string MemberName { get; }
    public Type ValueType { get; }
    public ShowInUIAttribute Attribute { get; }
    public AdvancedSection Section { get; }
    public object CodeDefault { get; }
    public string FallbackTitle { get; }

    internal ShowInUIEntry(
        string key,
        string typeName,
        string memberName,
        Type valueType,
        ShowInUIAttribute attribute,
        AdvancedSection section,
        Func<object> getter,
        Action<object> setter)
    {
        Key = key;
        TypeName = typeName;
        MemberName = memberName;
        ValueType = valueType;
        Attribute = attribute;
        Section = section;
        _getter = getter;
        _setter = setter;
        CodeDefault = CloneValue(getter());
        FallbackTitle = HumanizePascalCase(memberName);

        const BindingFlags stringFlags = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;
        _localizedTitleField = typeof(Strings).GetField("Adv" + typeName + memberName, stringFlags);

        if (valueType == typeof(TimeSpan))
        {
            var factory = string.IsNullOrWhiteSpace(attribute.TimeSpanFactory)
                ? nameof(TimeSpan.FromSeconds)
                : attribute.TimeSpanFactory;

            (Func<double, TimeSpan> From, Func<TimeSpan, double> To, string Key) unit = factory switch
            {
                nameof(TimeSpan.FromMilliseconds) => (TimeSpan.FromMilliseconds, t => t.TotalMilliseconds, nameof(Strings.AdvUnitMilliseconds)),
                nameof(TimeSpan.FromMinutes) => (TimeSpan.FromMinutes, t => t.TotalMinutes, nameof(Strings.AdvUnitMinutes)),
                nameof(TimeSpan.FromHours) => (TimeSpan.FromHours, t => t.TotalHours, nameof(Strings.AdvUnitHours)),
                nameof(TimeSpan.FromDays) => (TimeSpan.FromDays, t => t.TotalDays, nameof(Strings.AdvUnitDays)),
                _ => (TimeSpan.FromSeconds, t => t.TotalSeconds, nameof(Strings.AdvUnitSeconds))
            };
            _fromTimeUnit = unit.From;
            _toTimeUnit = unit.To;
            _localizedUnitField = typeof(Strings).GetField(attribute.UnitKey ?? unit.Key, stringFlags);
        }
        else if (!string.IsNullOrWhiteSpace(attribute.UnitKey))
        {
            _localizedUnitField = typeof(Strings).GetField(attribute.UnitKey, stringFlags);
        }
    }

    public string DisplayTitle => (_localizedTitleField?.GetValue(null) as string) ?? FallbackTitle;

    public string UnitLabel => (_localizedUnitField?.GetValue(null) as string) ?? string.Empty;

    public bool IsArray => ValueType.IsArray;

    public object GetLiveValue() => CloneValue(_getter());

    internal void SetLiveValue(object value) => _setter(CloneValue(NormalizeObject(value)));

    public bool IsAtDefault(object value) => ValuesEqual(NormalizeObject(value), CodeDefault);

    public string FormatValue(object value)
    {
        var clean = NormalizeObject(value);
        if (ValueType == typeof(TimeSpan))
        {
            var scalar = Math.Round(_toTimeUnit!((TimeSpan)clean), 6);
            return scalar.ToString("0.###", CultureInfo.InvariantCulture);
        }

        if (ValueType == typeof(double))
        {
            return Math.Round((double)clean, 6).ToString("0.###", CultureInfo.InvariantCulture);
        }

        if (ValueType == typeof(int) || ValueType == typeof(long))
        {
            return Convert.ToString(clean, CultureInfo.InvariantCulture) ?? "0";
        }

        if (ValueType == typeof(bool))
        {
            return (bool)clean ? "true" : "false";
        }

        if (ValueType.IsEnum || ValueType == typeof(string))
        {
            return clean.ToString() ?? string.Empty;
        }

        if (ValueType == typeof(double[]))
        {
            return string.Join(", ", ((double[])clean).Select(v => Math.Round(v, 6).ToString("0.###", CultureInfo.InvariantCulture)));
        }

        if (ValueType == typeof(int[]))
        {
            return string.Join(", ", ((int[])clean).Select(v => v.ToString(CultureInfo.InvariantCulture)));
        }

        if (ValueType == typeof(string[]))
        {
            return string.Join(", ", (string[])clean);
        }

        return clean.ToString() ?? string.Empty;
    }

    public bool TryParseInput(string? text, out object normalized)
    {
        normalized = CodeDefault;
        if (text is null) return false;
        var trimmed = text.Trim();

        if (ValueType == typeof(TimeSpan))
        {
            if (!TryParseDoubleFlexible(trimmed, out var scalar)) return false;
            normalized = SafeFromTimeUnit(ClampScalar(scalar, minFallback: 0));
            return true;
        }

        if (ValueType == typeof(int))
        {
            if (!int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)) return false;
            normalized = (int)Math.Round(ClampScalar(parsed));
            return true;
        }

        if (ValueType == typeof(long))
        {
            if (!long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)) return false;
            normalized = (long)Math.Round(ClampScalar(parsed));
            return true;
        }

        if (ValueType == typeof(double))
        {
            if (!TryParseDoubleFlexible(trimmed, out var parsed)) return false;
            normalized = ClampScalar(parsed);
            return true;
        }

        if (ValueType == typeof(bool))
        {
            if (!bool.TryParse(trimmed, out var parsed)) return false;
            normalized = parsed;
            return true;
        }

        if (ValueType.IsEnum)
        {
            if (!Enum.TryParse(ValueType, trimmed, ignoreCase: true, out var parsed) || parsed is null || !Enum.IsDefined(ValueType, parsed))
                return false;
            normalized = parsed;
            return true;
        }

        if (ValueType == typeof(string))
        {
            if (trimmed.Length == 0) return false;
            normalized = trimmed;
            return true;
        }

        if (ValueType == typeof(double[]))
        {
            var tokens = SplitList(trimmed);
            if (tokens.Length == 0) return false;
            var list = new double[tokens.Length];
            for (var i = 0; i < tokens.Length; i++)
            {
                if (!double.TryParse(tokens[i], NumberStyles.Float, CultureInfo.InvariantCulture, out var item) ||
                    double.IsNaN(item) || double.IsInfinity(item))
                {
                    return false;
                }

                list[i] = ClampScalar(item, minFallback: 0);
            }

            normalized = list;
            return true;
        }

        if (ValueType == typeof(int[]))
        {
            var tokens = SplitList(trimmed);
            if (tokens.Length == 0) return false;
            var list = new int[tokens.Length];
            for (var i = 0; i < tokens.Length; i++)
            {
                if (!int.TryParse(tokens[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out var item))
                    return false;
                list[i] = (int)Math.Round(ClampScalar(item));
            }

            normalized = list;
            return true;
        }

        if (ValueType == typeof(string[]))
        {
            var tokens = SplitList(trimmed);
            if (tokens.Length == 0) return false;
            normalized = tokens;
            return true;
        }

        return false;
    }

    public string SerializeCanonicalJson(object value)
    {
        var clean = NormalizeObject(value);
        if (ValueType == typeof(TimeSpan))
        {
            var scalar = Math.Round(_toTimeUnit!((TimeSpan)clean), 6);
            return JsonSerializer.Serialize(scalar);
        }

        if (ValueType == typeof(double))
        {
            return JsonSerializer.Serialize(Math.Round((double)clean, 6));
        }

        if (ValueType == typeof(int))
        {
            return JsonSerializer.Serialize((int)clean);
        }

        if (ValueType == typeof(long))
        {
            return JsonSerializer.Serialize((long)clean);
        }

        if (ValueType == typeof(bool))
        {
            return JsonSerializer.Serialize((bool)clean);
        }

        if (ValueType.IsEnum || ValueType == typeof(string))
        {
            return JsonSerializer.Serialize(clean.ToString() ?? string.Empty);
        }

        if (ValueType == typeof(double[]))
        {
            return JsonSerializer.Serialize(((double[])clean).Select(v => Math.Round(v, 6)).ToArray());
        }

        if (ValueType == typeof(int[]))
        {
            return JsonSerializer.Serialize((int[])clean);
        }

        if (ValueType == typeof(string[]))
        {
            return JsonSerializer.Serialize((string[])clean);
        }

        throw new NotSupportedException($"Unsupported ShowInUI type: {ValueType.FullName}");
    }

    public bool TryDeserializeJson(JsonElement element, out object normalized)
    {
        normalized = CodeDefault;
        try
        {
            if (ValueType == typeof(TimeSpan))
            {
                if (element.ValueKind == JsonValueKind.Number && element.TryGetDouble(out var scalar) &&
                    !double.IsNaN(scalar) && !double.IsInfinity(scalar))
                {
                    normalized = SafeFromTimeUnit(ClampScalar(scalar, minFallback: 0));
                    return true;
                }

                if (element.ValueKind == JsonValueKind.String)
                {
                    var str = element.GetString();
                    if (TryParseInput(str, out normalized)) return true;
                    if (TimeSpan.TryParse(str, CultureInfo.InvariantCulture, out var ts))
                    {
                        normalized = NormalizeObject(ts);
                        return true;
                    }
                }

                return false;
            }

            if (ValueType == typeof(int))
            {
                if (element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out var v))
                {
                    normalized = (int)Math.Round(ClampScalar(v));
                    return true;
                }

                return element.ValueKind == JsonValueKind.String && TryParseInput(element.GetString(), out normalized);
            }

            if (ValueType == typeof(long))
            {
                if (element.ValueKind == JsonValueKind.Number && element.TryGetInt64(out var v))
                {
                    normalized = (long)Math.Round(ClampScalar(v));
                    return true;
                }

                return element.ValueKind == JsonValueKind.String && TryParseInput(element.GetString(), out normalized);
            }

            if (ValueType == typeof(double))
            {
                if (element.ValueKind == JsonValueKind.Number && element.TryGetDouble(out var v) &&
                    !double.IsNaN(v) && !double.IsInfinity(v))
                {
                    normalized = ClampScalar(v);
                    return true;
                }

                return element.ValueKind == JsonValueKind.String && TryParseInput(element.GetString(), out normalized);
            }

            if (ValueType == typeof(bool))
            {
                if (element.ValueKind is JsonValueKind.True or JsonValueKind.False)
                {
                    normalized = element.GetBoolean();
                    return true;
                }

                return element.ValueKind == JsonValueKind.String && TryParseInput(element.GetString(), out normalized);
            }

            if (ValueType.IsEnum || ValueType == typeof(string))
            {
                return element.ValueKind == JsonValueKind.String && TryParseInput(element.GetString(), out normalized);
            }

            if (ValueType == typeof(double[]))
            {
                if (element.ValueKind != JsonValueKind.Array) return false;
                var list = new List<double>();
                foreach (var item in element.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Number || !item.TryGetDouble(out var d) ||
                        double.IsNaN(d) || double.IsInfinity(d))
                        return false;
                    list.Add(ClampScalar(d, minFallback: 0));
                }

                if (list.Count == 0) return false;
                normalized = list.ToArray();
                return true;
            }

            if (ValueType == typeof(int[]))
            {
                if (element.ValueKind != JsonValueKind.Array) return false;
                var list = new List<int>();
                foreach (var item in element.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Number || !item.TryGetInt32(out var d))
                        return false;
                    list.Add((int)Math.Round(ClampScalar(d)));
                }

                if (list.Count == 0) return false;
                normalized = list.ToArray();
                return true;
            }

            if (ValueType == typeof(string[]))
            {
                if (element.ValueKind != JsonValueKind.Array) return false;
                var list = element.EnumerateArray()
                    .Where(item => item.ValueKind == JsonValueKind.String)
                    .Select(item => item.GetString()?.Trim() ?? string.Empty)
                    .Where(item => item.Length > 0)
                    .ToArray();
                if (list.Length == 0) return false;
                normalized = list;
                return true;
            }
        }
        catch
        {
            return false;
        }

        return false;
    }

    public bool ValuesEqual(object a, object b)
    {
        if (ValueType == typeof(TimeSpan))
        {
            var ua = Math.Round(_toTimeUnit!((TimeSpan)a), 6);
            var ub = Math.Round(_toTimeUnit!((TimeSpan)b), 6);
            return Math.Abs(ua - ub) < 1e-6;
        }

        if (ValueType == typeof(double))
        {
            return Math.Abs(Math.Round((double)a, 6) - Math.Round((double)b, 6)) < 1e-6;
        }

        if (ValueType == typeof(double[]))
        {
            var da = (double[])a;
            var db = (double[])b;
            if (da.Length != db.Length) return false;
            for (var i = 0; i < da.Length; i++)
            {
                if (Math.Abs(Math.Round(da[i], 6) - Math.Round(db[i], 6)) >= 1e-6) return false;
            }

            return true;
        }

        if (ValueType == typeof(int[]))
        {
            return ((int[])a).AsSpan().SequenceEqual((int[])b);
        }

        if (ValueType == typeof(string[]))
        {
            return ((string[])a).SequenceEqual((string[])b, StringComparer.Ordinal);
        }

        return Equals(a, b);
    }

    public object NormalizeObject(object value)
    {
        if (ValueType == typeof(TimeSpan) && value is TimeSpan ts)
        {
            var scalar = ClampScalar(_toTimeUnit!(ts), minFallback: 0);
            return SafeFromTimeUnit(Math.Round(scalar, 6));
        }

        if (ValueType == typeof(int) && value is int i)
        {
            return (int)Math.Round(ClampScalar(i));
        }

        if (ValueType == typeof(long) && value is long l)
        {
            return (long)Math.Round(ClampScalar(l));
        }

        if (ValueType == typeof(double) && value is double d)
        {
            return Math.Round(ClampScalar(d), 6);
        }

        if (ValueType == typeof(string) && value is string s)
        {
            var trimmed = s.Trim();
            return trimmed.Length > 0 ? trimmed : (string)CodeDefault;
        }

        if (ValueType == typeof(double[]) && value is double[] da)
        {
            return da.Length == 0 ? CloneValue(CodeDefault) : da.Select(v => Math.Round(ClampScalar(v, minFallback: 0), 6)).ToArray();
        }

        if (ValueType == typeof(int[]) && value is int[] ia)
        {
            return ia.Length == 0 ? CloneValue(CodeDefault) : ia.Select(v => (int)Math.Round(ClampScalar(v))).ToArray();
        }

        if (ValueType == typeof(string[]) && value is string[] sa)
        {
            var clean = sa.Select(v => v?.Trim() ?? string.Empty).Where(v => v.Length > 0).ToArray();
            return clean.Length == 0 ? CloneValue(CodeDefault) : clean;
        }

        return value;
    }

    private TimeSpan SafeFromTimeUnit(double scalar)
    {
        try
        {
            var clamped = Math.Clamp(scalar, 0, 365 * 24 * 3600);
            var candidate = _fromTimeUnit!(clamped);
            return candidate < TimeSpan.Zero ? TimeSpan.Zero :
                   candidate > TimeSpan.FromDays(365) ? TimeSpan.FromDays(365) : candidate;
        }
        catch (OverflowException)
        {
            return (TimeSpan)CodeDefault;
        }
    }

    private double ClampScalar(double value, double? minFallback = null)
    {
        if (double.IsNaN(value) || double.IsInfinity(value))
        {
            value = !double.IsNaN(Attribute.Min) ? Attribute.Min : (minFallback ?? 0);
        }

        if (!double.IsNaN(Attribute.Min) && value < Attribute.Min)
        {
            value = Attribute.Min;
        }
        else if (minFallback is { } floor && value < floor)
        {
            value = floor;
        }

        if (!double.IsNaN(Attribute.Max) && value > Attribute.Max)
        {
            value = Attribute.Max;
        }

        return value;
    }

    private static bool TryParseDoubleFlexible(string text, out double value)
    {
        var normalized = text.Replace(',', '.');
        if (double.TryParse(normalized, NumberStyles.Float, CultureInfo.InvariantCulture, out value) &&
            !double.IsNaN(value) && !double.IsInfinity(value))
        {
            return true;
        }

        value = 0;
        return false;
    }

    private static string[] SplitList(string text) =>
        text.Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(s => s.Length > 0)
            .ToArray();

    private static object CloneValue(object value) => value switch
    {
        double[] da => (double[])da.Clone(),
        int[] ia => (int[])ia.Clone(),
        string[] sa => (string[])sa.Clone(),
        _ => value
    };

    private static string HumanizePascalCase(string identifier) =>
        PascalBoundaryPattern().Replace(identifier, " $1").Trim();

    [GeneratedRegex(@"(?<=.)([A-Z][a-z]|(?<=[a-z0-9])[A-Z])")]
    private static partial Regex PascalBoundaryPattern();
}

/// <summary>
/// Discovers <see cref="ShowInUIAttribute"/> members once on demand and synchronizes live static
/// values with the active profile's sparse overrides.
/// </summary>
public static class ShowInUIRegistry
{
    private const bool IsLogEnabled = true;
    private static readonly Lock Gate = new();
    private static IReadOnlyList<ShowInUIEntry>? _entries;
    private static Dictionary<string, ShowInUIEntry>? _byKey;
    private static bool _everAppliedOverrides;

    public static IReadOnlyList<ShowInUIEntry> Entries
    {
        get
        {
            EnsureScanned();
            return _entries!;
        }
    }

    public static ShowInUIEntry? Find(string key)
    {
        EnsureScanned();
        return _byKey!.GetValueOrDefault(key);
    }

    /// <summary>
    /// Synchronizes all <see cref="ShowInUIAttribute"/> static values to match <paramref name="advanced"/>,
    /// resetting any non-overridden value back to its compiled default. Avoids scanning on startup when
    /// no overrides exist and none have ever been applied.
    /// </summary>
    public static void Apply(AdvancedSettings? advanced)
    {
        var hasOverrides = advanced is { IsEmpty: false };
        lock (Gate)
        {
            if (!hasOverrides && !_everAppliedOverrides)
            {
                return;
            }
        }

        EnsureScanned();

        lock (Gate)
        {
            foreach (var entry in _entries!)
            {
                if (hasOverrides &&
                    advanced!.Entries.TryGetValue(entry.Key, out var rawJson))
                {
                    using var doc = JsonDocument.Parse(rawJson);
                    if (entry.TryDeserializeJson(doc.RootElement, out var customValue))
                    {
                        entry.SetLiveValue(customValue);
                        continue;
                    }
                }

                entry.SetLiveValue(entry.CodeDefault);
            }

            _everAppliedOverrides = hasOverrides;
        }
    }

    /// <summary>
    /// Validates raw JSON overrides against discovered members, clamping values and stripping any
    /// entry that matches its compiled code default so default values never linger in <c>settings.json</c>.
    /// </summary>
    internal static ImmutableDictionary<string, string> NormalizeMap(IReadOnlyDictionary<string, JsonElement> rawMap)
    {
        if (rawMap.Count == 0)
        {
            return ImmutableDictionary<string, string>.Empty;
        }

        EnsureScanned();
        var builder = ImmutableDictionary.CreateBuilder<string, string>(StringComparer.Ordinal);

        foreach (var (key, element) in rawMap)
        {
            if (!_byKey!.TryGetValue(key, out var entry))
            {
                continue;
            }

            if (!entry.TryDeserializeJson(element, out var parsed) || entry.IsAtDefault(parsed))
            {
                continue;
            }

            builder[entry.Key] = entry.SerializeCanonicalJson(parsed);
        }

        return builder.ToImmutable();
    }

    private static void EnsureScanned()
    {
        lock (Gate)
        {
            if (_entries is not null)
            {
                return;
            }

            var discovered = new List<ShowInUIEntry>();
            const BindingFlags memberFlags = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly;

            foreach (var type in typeof(ShowInUIRegistry).Assembly.GetTypes())
            {
                var section = ClassifySection(type.Name);

                foreach (var field in type.GetFields(memberFlags))
                {
                    var attr = field.GetCustomAttribute<ShowInUIAttribute>();
                    if (attr is null || field.IsInitOnly || field.IsLiteral)
                    {
                        continue;
                    }

                    var key = $"{type.Name}.{field.Name}";
                    discovered.Add(new ShowInUIEntry(
                        key,
                        type.Name,
                        field.Name,
                        field.FieldType,
                        attr,
                        section,
                        () => field.GetValue(null)!,
                        val => field.SetValue(null, val)));
                }

                foreach (var prop in type.GetProperties(memberFlags))
                {
                    var attr = prop.GetCustomAttribute<ShowInUIAttribute>();
                    if (attr is null || !prop.CanRead || !prop.CanWrite)
                    {
                        continue;
                    }

                    var key = $"{type.Name}.{prop.Name}";
                    discovered.Add(new ShowInUIEntry(
                        key,
                        type.Name,
                        prop.Name,
                        prop.PropertyType,
                        attr,
                        section,
                        () => prop.GetValue(null)!,
                        val => prop.SetValue(null, val)));
                }
            }

            var ordered = discovered
                .OrderBy(e => e.Section)
                .ThenBy(e => ClassOrder(e.TypeName))
                .ThenBy(e => e.Attribute.Order)
                .ThenBy(e => e.Key, StringComparer.Ordinal)
                .ToList();

            _entries = ordered;
            _byKey = ordered.ToDictionary(e => e.Key, StringComparer.Ordinal);
            Log($"Discovered {ordered.Count} [ShowInUI] central setting(s)", isRun: IsLogEnabled);
        }
    }

    private static AdvancedSection ClassifySection(string typeName) => typeName switch
    {
        "VpnService" or "NetworkWatcher" or "Resilience" => AdvancedSection.ConnectionAndResilience,
        "TorRunner" or "TorControlClient" or "BridgeProvider" or "BridgeNameResolver" or "SessionEndpoints" or "TorRcBuilder" => AdvancedSection.TorAndBridges,
        "SingBoxRunner" or "SingBoxConfigBuilder" or "EncryptedDns" or "NetworkProbe" or "WfpSession" or "ExitIpChecker" => AdvancedSection.TunnelAndDns,
        _ => AdvancedSection.ProcessesAndLogging
    };

    private static int ClassOrder(string typeName) => typeName switch
    {
        "VpnService" => 1,
        "NetworkWatcher" => 2,
        "Resilience" => 3,
        "TorRunner" => 10,
        "TorControlClient" => 11,
        "BridgeProvider" => 12,
        "BridgeNameResolver" => 13,
        "SessionEndpoints" => 14,
        "SingBoxRunner" => 20,
        "SingBoxConfigBuilder" => 21,
        "EncryptedDns" => 22,
        "NetworkProbe" => 23,
        "WfpSession" => 24,
        "ExitIpChecker" => 25,
        "ChildProcess" => 30,
        "ChildProcessRegistry" => 31,
        "Binaries" => 32,
        "Logger" => 33,
        "App" => 34,
        _ => 99
    };
}
