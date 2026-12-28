using TorVpnForWindows.Config;
using TorVpnForWindows.Localization;

namespace TorVpnForWindows.Core;

/// <summary>Logical category sections rendered inside the lazy-loaded Advanced Settings panel.</summary>
public enum AdvancedSection
{
    /// <summary>Supervisor backoff, health monitoring, and Polly retry/timeout budgets.</summary>
    ConnectionAndResilience,

    /// <summary>Tor bootstrap, control port, pluggable transport, and bridge resolution thresholds.</summary>
    TorAndBridges,

    /// <summary>Wintun adapter startup, sing-box routing, WFP transactions, and encrypted DoH DNS settings.</summary>
    TunnelAndDns,

    /// <summary>Helper process lifecycle, binary probing, log rotation, and shutdown timeouts.</summary>
    ProcessesAndLogging
}

/// <summary>
/// Declares the <see cref="AdvancedSection"/> and display group order owned by a class containing
/// <see cref="ShowInUIAttribute"/> members, avoiding hardcoded class-name tables in the registry.
/// </summary>
/// <param name="section">Category section under which the class's settings appear.</param>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, AllowMultiple = false)]
public sealed class ShowInUISectionAttribute(AdvancedSection section) : Attribute
{
    /// <summary>Category section assigned to the decorated type.</summary>
    public readonly AdvancedSection Section = section;

    /// <summary>Relative sort order of this class within <see cref="Section"/>.</summary>
    public int Order { get; init; }
}

/// <summary>
/// Marks a mutable static field or property for lazy reflection discovery in Advanced Settings and
/// sparse per-profile persistence whenever its value differs from the compiled default.
/// </summary>
/// <param name="timeSpanFactory">
/// <see cref="TimeSpan"/> unit factory name (<c>nameof(TimeSpan.FromSeconds)</c>,
/// <c>nameof(TimeSpan.FromMilliseconds)</c>, <c>nameof(TimeSpan.FromDays)</c>, etc.) when decorating a <see cref="TimeSpan"/>.
/// </param>
[AttributeUsage(AttributeTargets.Field | AttributeTargets.Property, AllowMultiple = false)]
public sealed class ShowInUIAttribute(string? timeSpanFactory = null) : Attribute
{
    /// <summary>Name of the <see cref="TimeSpan"/> factory defining the UI and JSON scalar unit.</summary>
    public readonly string? TimeSpanFactory = timeSpanFactory;

    /// <summary>Inclusive minimum scalar bound enforced during UI parsing and JSON loading.</summary>
    public double Min { get; init; } = double.NaN;

    /// <summary>Inclusive maximum scalar bound enforced during UI parsing and JSON loading.</summary>
    public double Max { get; init; } = double.NaN;

    /// <summary>Optional field name on <see cref="Strings"/> providing the unit suffix label.</summary>
    public string? UnitKey { get; init; }

    /// <summary>Application runtime effects triggered when this setting changes.</summary>
    public SettingsEffect Effect { get; init; } = SettingsEffect.None;

    /// <summary>Relative display order of this member within its declaring type.</summary>
    public int Order { get; init; }
}

/// <summary>
/// Represents one reflected static member decorated with <see cref="ShowInUIAttribute"/>, owning
/// unit conversion, clamping, equality checks, canonical JSON formatting, and localized labels.
/// </summary>
public sealed partial class ShowInUIEntry
{
    const string LocalizedTitlePrefix = "Adv";
    const string LocalizedTipPrefix = "AdvTip";
    const string NumberDisplayFormat = "0.######";
    const int RoundingDigits = 6;
    const double FloatingEqualityTolerance = 1e-6;
    const double MaxTimeSpanDays = 365;
    const BindingFlags StringFieldFlags = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;

    /// <summary>Unique persistence key in <c>TypeName.MemberName</c> form.</summary>
    public readonly string Key;

    /// <summary>Unqualified name of the declaring class.</summary>
    public readonly string TypeName;

    /// <summary>Name of the static field or property.</summary>
    public readonly string MemberName;

    /// <summary>CLR type of the underlying static member.</summary>
    public readonly Type ValueType;

    /// <summary>Metadata declared on the member.</summary>
    public readonly ShowInUIAttribute Attribute;

    /// <summary>UI section resolved from the declaring class's <see cref="ShowInUISectionAttribute"/>.</summary>
    public readonly AdvancedSection Section;

    /// <summary>Relative sort order of the declaring class within <see cref="Section"/>.</summary>
    public readonly int ClassOrder;

    /// <summary>Snapshot of the compiled default value captured before any profile overrides apply.</summary>
    public readonly object CodeDefault;

    /// <summary>Word-separated fallback label derived from <see cref="MemberName"/>.</summary>
    public readonly string FallbackTitle;

    /// <summary>Whether <see cref="ValueType"/> is a one-dimensional array edited as a delimited list.</summary>
    public readonly bool IsArray;

    readonly Func<object> Getter;
    readonly Action<object> Setter;
    readonly Func<double, TimeSpan>? FromTimeUnit;
    readonly Func<TimeSpan, double>? ToTimeUnit;
    readonly FieldInfo? LocalizedTitleField;
    readonly FieldInfo? LocalizedTipField;
    readonly FieldInfo? LocalizedUnitField;

    /// <summary>Captures the compiled default, unit converters, and localization bindings for one reflected setting.</summary>
    /// <param name="key">Unique <c>TypeName.MemberName</c> persistence key.</param>
    /// <param name="typeName">Unqualified name of the declaring class.</param>
    /// <param name="memberName">Static field or property name.</param>
    /// <param name="valueType">CLR type of the static member.</param>
    /// <param name="attribute">Declared <see cref="ShowInUIAttribute"/> metadata.</param>
    /// <param name="section">Resolved Advanced Settings UI section.</param>
    /// <param name="classOrder">Relative sort order of the declaring class within <paramref name="section"/>.</param>
    /// <param name="getter">Delegate reading the current static value.</param>
    /// <param name="setter">Delegate assigning a new static value.</param>
    internal ShowInUIEntry(
        string key,
        string typeName,
        string memberName,
        Type valueType,
        ShowInUIAttribute attribute,
        AdvancedSection section,
        int classOrder,
        Func<object> getter,
        Action<object> setter)
    {
        Key = key;
        TypeName = typeName;
        MemberName = memberName;
        ValueType = valueType;
        IsArray = valueType.IsArray;
        Attribute = attribute;
        Section = section;
        ClassOrder = classOrder;
        Getter = getter;
        Setter = setter;
        CodeDefault = CloneValue(getter());
        FallbackTitle = HumanizePascalCase(memberName);
        LocalizedTitleField = typeof(Strings).GetField(LocalizedTitlePrefix + typeName + memberName, StringFieldFlags);
        LocalizedTipField = typeof(Strings).GetField(LocalizedTipPrefix + typeName + memberName, StringFieldFlags);

        if (valueType == typeof(TimeSpan))
        {
            string factory = string.IsNullOrWhiteSpace(attribute.TimeSpanFactory)
                ? nameof(TimeSpan.FromSeconds)
                : attribute.TimeSpanFactory;

            (Func<double, TimeSpan> From, Func<TimeSpan, double> To, string DefaultUnitKey) unit = factory switch
            {
                nameof(TimeSpan.FromMilliseconds) => (TimeSpan.FromMilliseconds, static span => span.TotalMilliseconds, nameof(Strings.AdvUnitMilliseconds)),
                nameof(TimeSpan.FromMinutes) => (TimeSpan.FromMinutes, static span => span.TotalMinutes, nameof(Strings.AdvUnitMinutes)),
                nameof(TimeSpan.FromHours) => (TimeSpan.FromHours, static span => span.TotalHours, nameof(Strings.AdvUnitHours)),
                nameof(TimeSpan.FromDays) => (TimeSpan.FromDays, static span => span.TotalDays, nameof(Strings.AdvUnitDays)),
                _ => (TimeSpan.FromSeconds, static span => span.TotalSeconds, nameof(Strings.AdvUnitSeconds))
            };

            FromTimeUnit = unit.From;
            ToTimeUnit = unit.To;
            LocalizedUnitField = typeof(Strings).GetField(attribute.UnitKey ?? unit.DefaultUnitKey, StringFieldFlags);
        }
        else if (!string.IsNullOrWhiteSpace(attribute.UnitKey))
        {
            LocalizedUnitField = typeof(Strings).GetField(attribute.UnitKey, StringFieldFlags);
        }
    }

    /// <summary>Localized display label in the active UI language, or <see cref="FallbackTitle"/> if absent.</summary>
    public string DisplayTitle => (LocalizedTitleField?.GetValue(null) as string) ?? FallbackTitle;

    /// <summary>Optional localized detailed tooltip explanation for this advanced setting.</summary>
    public string? DisplayDescription => LocalizedTipField?.GetValue(null) as string;

    /// <summary>Localized unit suffix in the active UI language, or empty string for dimensionless values.</summary>
    public string UnitLabel => (LocalizedUnitField?.GetValue(null) as string) ?? string.Empty;

    /// <summary>Reads a defensive copy of the current live static member value.</summary>
    /// <returns>Cloned current live value.</returns>
    public object GetLiveValue() => CloneValue(Getter());

    /// <summary>Normalizes and assigns <paramref name="value"/> to the live static member.</summary>
    /// <param name="value">Replacement value to normalize and apply.</param>
    internal void SetLiveValue(object value) => Setter(CloneValue(NormalizeObject(value)));

    /// <summary>Checks whether <paramref name="value"/> equals <see cref="CodeDefault"/> after normalization.</summary>
    /// <param name="value">Candidate value to compare.</param>
    /// <returns><c>true</c> when equal to the compiled default within scalar tolerance.</returns>
    public bool IsAtDefault(object value) => ValuesEqual(NormalizeObject(value), CodeDefault);

    /// <summary>Formats <paramref name="value"/> into invariant editor display text using the declared unit.</summary>
    /// <param name="value">Value to format.</param>
    /// <returns>Human-editable invariant string representation.</returns>
    public string FormatValue(object value)
    {
        object normalized = NormalizeObject(value);
        return normalized switch
        {
            TimeSpan timeSpan => Math.Round(ToTimeUnitValue(timeSpan), RoundingDigits).ToString(NumberDisplayFormat, CultureInfo.InvariantCulture),
            double number => Math.Round(number, RoundingDigits).ToString(NumberDisplayFormat, CultureInfo.InvariantCulture),
            int or long => Convert.ToString(normalized, CultureInfo.InvariantCulture) ?? "0",
            bool flag => flag ? "true" : "false",
            double[] numbers => string.Join(", ", numbers.Select(static item => Math.Round(item, RoundingDigits).ToString(NumberDisplayFormat, CultureInfo.InvariantCulture))),
            int[] integers => string.Join(", ", integers.Select(static item => item.ToString(CultureInfo.InvariantCulture))),
            string[] texts => string.Join(", ", texts),
            _ => normalized.ToString() ?? string.Empty
        };
    }

    /// <summary>Parses and clamps user editor text into a valid value of <see cref="ValueType"/>.</summary>
    /// <param name="text">Raw user input from the Advanced Settings editor.</param>
    /// <param name="normalized">Clamped typed value when parsing succeeds; otherwise <see cref="CodeDefault"/>.</param>
    /// <returns><c>true</c> when <paramref name="text"/> is syntactically valid for <see cref="ValueType"/>.</returns>
    public bool TryParseInput(string? text, out object normalized)
    {
        normalized = CodeDefault;
        if (text is null)
        {
            return false;
        }

        string trimmed = text.Trim();
        if (ValueType == typeof(TimeSpan))
        {
            if (!TryParseDoubleFlexible(trimmed, out double scalar))
            {
                return false;
            }

            normalized = SafeFromTimeUnit(ClampScalar(scalar, minFallback: 0));
            return true;
        }

        if (ValueType == typeof(int))
        {
            if (!int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                return false;
            }

            normalized = (int)Math.Round(ClampScalar(parsed));
            return true;
        }

        if (ValueType == typeof(long))
        {
            if (!long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed))
            {
                return false;
            }

            normalized = ClampLong(parsed);
            return true;
        }

        if (ValueType == typeof(double))
        {
            if (!TryParseDoubleFlexible(trimmed, out double parsed))
            {
                return false;
            }

            normalized = ClampScalar(parsed);
            return true;
        }

        if (ValueType == typeof(bool))
        {
            if (!bool.TryParse(trimmed, out bool parsed))
            {
                return false;
            }

            normalized = parsed;
            return true;
        }

        if (ValueType.IsEnum)
        {
            if (!Enum.TryParse(ValueType, trimmed, ignoreCase: true, out object? parsed) ||
                parsed is null ||
                !Enum.IsDefined(ValueType, parsed))
            {
                return false;
            }

            normalized = parsed;
            return true;
        }

        if (ValueType == typeof(string))
        {
            if (trimmed.Length == 0)
            {
                return false;
            }

            normalized = trimmed;
            return true;
        }

        if (ValueType == typeof(double[]))
        {
            string[] tokens = SplitList(trimmed);
            if (tokens.Length == 0)
            {
                return false;
            }

            var numbers = new double[tokens.Length];
            for (int index = 0; index < tokens.Length; index++)
            {
                if (!double.TryParse(tokens[index], NumberStyles.Float, CultureInfo.InvariantCulture, out double item) ||
                    double.IsNaN(item) ||
                    double.IsInfinity(item))
                {
                    return false;
                }

                numbers[index] = ClampScalar(item, minFallback: 0);
            }

            normalized = numbers;
            return true;
        }

        if (ValueType == typeof(int[]))
        {
            string[] tokens = SplitList(trimmed);
            if (tokens.Length == 0)
            {
                return false;
            }

            var integers = new int[tokens.Length];
            for (int index = 0; index < tokens.Length; index++)
            {
                if (!int.TryParse(tokens[index], NumberStyles.Integer, CultureInfo.InvariantCulture, out int item))
                {
                    return false;
                }

                integers[index] = (int)Math.Round(ClampScalar(item));
            }

            normalized = integers;
            return true;
        }

        if (ValueType == typeof(string[]))
        {
            string[] tokens = SplitList(trimmed);
            if (tokens.Length == 0)
            {
                return false;
            }

            normalized = tokens;
            return true;
        }

        return false;
    }

    /// <summary>Serializes <paramref name="value"/> into its canonical single-value JSON representation.</summary>
    /// <param name="value">Typed setting value to serialize.</param>
    /// <returns>Compact JSON literal stored in sparse profile overrides.</returns>
    public string SerializeCanonicalJson(object value)
    {
        object normalized = NormalizeObject(value);
        return normalized switch
        {
            TimeSpan timeSpan => JsonSerializer.Serialize(Math.Round(ToTimeUnitValue(timeSpan), RoundingDigits)),
            double number => JsonSerializer.Serialize(Math.Round(number, RoundingDigits)),
            int integer => JsonSerializer.Serialize(integer),
            long longInteger => JsonSerializer.Serialize(longInteger),
            bool flag => JsonSerializer.Serialize(flag),
            double[] numbers => JsonSerializer.Serialize(numbers.Select(static item => Math.Round(item, RoundingDigits)).ToArray()),
            int[] integers => JsonSerializer.Serialize(integers),
            string[] texts => JsonSerializer.Serialize(texts),
            _ when ValueType.IsEnum || ValueType == typeof(string) => JsonSerializer.Serialize(normalized.ToString() ?? string.Empty),
            _ => throw new NotSupportedException($"Unsupported ShowInUI type: {ValueType.FullName}")
        };
    }

    /// <summary>Deserializes and clamps a <see cref="JsonElement"/> from <c>settings.json</c> into <see cref="ValueType"/>.</summary>
    /// <param name="element">JSON token read from the profile's <c>Advanced</c> object.</param>
    /// <param name="normalized">Normalized typed value on success; otherwise <see cref="CodeDefault"/>.</param>
    /// <returns><c>true</c> when <paramref name="element"/> converted cleanly.</returns>
    public bool TryDeserializeJson(JsonElement element, out object normalized)
    {
        normalized = CodeDefault;
        try
        {
            if (ValueType == typeof(TimeSpan))
            {
                if (element.ValueKind == JsonValueKind.Number &&
                    element.TryGetDouble(out double scalar) &&
                    !double.IsNaN(scalar) &&
                    !double.IsInfinity(scalar))
                {
                    normalized = SafeFromTimeUnit(ClampScalar(scalar, minFallback: 0));
                    return true;
                }

                if (element.ValueKind == JsonValueKind.String)
                {
                    string? rawText = element.GetString();
                    if (TryParseInput(rawText, out normalized))
                    {
                        return true;
                    }

                    if (TimeSpan.TryParse(rawText, CultureInfo.InvariantCulture, out TimeSpan parsedSpan))
                    {
                        normalized = NormalizeObject(parsedSpan);
                        return true;
                    }
                }

                return false;
            }

            if (ValueType == typeof(int))
            {
                if (element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out int number))
                {
                    normalized = (int)Math.Round(ClampScalar(number));
                    return true;
                }

                return element.ValueKind == JsonValueKind.String && TryParseInput(element.GetString(), out normalized);
            }

            if (ValueType == typeof(long))
            {
                if (element.ValueKind == JsonValueKind.Number && element.TryGetInt64(out long number))
                {
                    normalized = ClampLong(number);
                    return true;
                }

                return element.ValueKind == JsonValueKind.String && TryParseInput(element.GetString(), out normalized);
            }

            if (ValueType == typeof(double))
            {
                if (element.ValueKind == JsonValueKind.Number &&
                    element.TryGetDouble(out double number) &&
                    !double.IsNaN(number) &&
                    !double.IsInfinity(number))
                {
                    normalized = ClampScalar(number);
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
                if (element.ValueKind != JsonValueKind.Array)
                {
                    return false;
                }

                List<double> numbers = [];
                foreach (JsonElement item in element.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Number ||
                        !item.TryGetDouble(out double scalar) ||
                        double.IsNaN(scalar) ||
                        double.IsInfinity(scalar))
                    {
                        return false;
                    }

                    numbers.Add(ClampScalar(scalar, minFallback: 0));
                }

                if (numbers.Count == 0)
                {
                    return false;
                }

                normalized = numbers.ToArray();
                return true;
            }

            if (ValueType == typeof(int[]))
            {
                if (element.ValueKind != JsonValueKind.Array)
                {
                    return false;
                }

                List<int> integers = [];
                foreach (JsonElement item in element.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Number || !item.TryGetInt32(out int number))
                    {
                        return false;
                    }

                    integers.Add((int)Math.Round(ClampScalar(number)));
                }

                if (integers.Count == 0)
                {
                    return false;
                }

                normalized = integers.ToArray();
                return true;
            }

            if (ValueType == typeof(string[]))
            {
                if (element.ValueKind != JsonValueKind.Array)
                {
                    return false;
                }

                List<string> items = [];
                foreach (JsonElement item in element.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                    {
                        return false;
                    }

                    string candidate = item.GetString()?.Trim() ?? string.Empty;
                    if (candidate.Length > 0)
                    {
                        items.Add(candidate);
                    }
                }

                if (items.Count == 0)
                {
                    return false;
                }

                normalized = items.ToArray();
                return true;
            }
        }
        catch
        {
            return false;
        }

        return false;
    }

    /// <summary>Compares two values of <see cref="ValueType"/> using structural array comparison and unit rounding.</summary>
    /// <param name="left">First value.</param>
    /// <param name="right">Second value.</param>
    /// <returns><c>true</c> when both values represent the same effective setting.</returns>
    public bool ValuesEqual(object left, object right)
    {
        if (ValueType == typeof(TimeSpan))
        {
            double leftScalar = Math.Round(ToTimeUnitValue((TimeSpan)left), RoundingDigits);
            double rightScalar = Math.Round(ToTimeUnitValue((TimeSpan)right), RoundingDigits);
            return Math.Abs(leftScalar - rightScalar) < FloatingEqualityTolerance;
        }

        if (ValueType == typeof(double))
        {
            return Math.Abs(Math.Round((double)left, RoundingDigits) - Math.Round((double)right, RoundingDigits)) < FloatingEqualityTolerance;
        }

        if (ValueType == typeof(double[]))
        {
            var leftArray = (double[])left;
            var rightArray = (double[])right;
            if (leftArray.Length != rightArray.Length)
            {
                return false;
            }

            for (int index = 0; index < leftArray.Length; index++)
            {
                if (Math.Abs(Math.Round(leftArray[index], RoundingDigits) - Math.Round(rightArray[index], RoundingDigits)) >= FloatingEqualityTolerance)
                {
                    return false;
                }
            }

            return true;
        }

        if (ValueType == typeof(int[]))
        {
            return ((int[])left).AsSpan().SequenceEqual((int[])right);
        }

        if (ValueType == typeof(string[]))
        {
            return ((string[])left).SequenceEqual((string[])right, StringComparer.Ordinal);
        }

        return Equals(left, right);
    }

    /// <summary>Clamps and normalizes an arbitrary runtime object matching <see cref="ValueType"/>.</summary>
    /// <param name="value">Input value to normalize.</param>
    /// <returns>Clamped value guaranteed to obey <see cref="Attribute"/> bounds.</returns>
    public object NormalizeObject(object value)
    {
        if (ValueType == typeof(TimeSpan) && value is TimeSpan timeSpan)
        {
            double scalar = ClampScalar(ToTimeUnitValue(timeSpan), minFallback: 0);
            return SafeFromTimeUnit(Math.Round(scalar, RoundingDigits));
        }

        if (ValueType == typeof(int) && value is int integer)
        {
            return (int)Math.Round(ClampScalar(integer));
        }

        if (ValueType == typeof(long) && value is long longInteger)
        {
            return ClampLong(longInteger);
        }

        if (ValueType == typeof(double) && value is double number)
        {
            return Math.Round(ClampScalar(number), RoundingDigits);
        }

        if (ValueType == typeof(string) && value is string text)
        {
            string trimmed = text.Trim();
            return trimmed.Length > 0 ? trimmed : (string)CodeDefault;
        }

        if (ValueType == typeof(double[]) && value is double[] numbers)
        {
            return numbers.Length == 0
                ? CloneValue(CodeDefault)
                : numbers.Select(item => Math.Round(ClampScalar(item, minFallback: 0), RoundingDigits)).ToArray();
        }

        if (ValueType == typeof(int[]) && value is int[] integers)
        {
            return integers.Length == 0
                ? CloneValue(CodeDefault)
                : integers.Select(item => (int)Math.Round(ClampScalar(item))).ToArray();
        }

        if (ValueType == typeof(string[]) && value is string[] texts)
        {
            string[] cleaned = texts
                .Select(static item => item?.Trim() ?? string.Empty)
                .Where(static item => item.Length > 0)
                .ToArray();
            return cleaned.Length == 0 ? CloneValue(CodeDefault) : cleaned;
        }

        return value;
    }

    /// <summary>Converts <paramref name="value"/> into its declared scalar time unit.</summary>
    /// <param name="value">Duration to convert.</param>
    /// <returns>Scalar magnitude in the configured unit (defaulting to seconds).</returns>
    double ToTimeUnitValue(TimeSpan value) =>
        ToTimeUnit is { } converter ? converter(value) : value.TotalSeconds;

    /// <summary>Constructs a <see cref="TimeSpan"/> from <paramref name="scalar"/> in the declared time unit.</summary>
    /// <param name="scalar">Duration magnitude in the configured unit.</param>
    /// <returns>Constructed <see cref="TimeSpan"/> value.</returns>
    TimeSpan FromTimeUnitValue(double scalar) =>
        FromTimeUnit is { } converter ? converter(scalar) : TimeSpan.FromSeconds(scalar);

    /// <summary>Converts a scalar in the declared unit into a bounded non-negative <see cref="TimeSpan"/>.</summary>
    /// <param name="scalar">Scalar magnitude in the member's declared unit.</param>
    /// <returns>Bounded <see cref="TimeSpan"/> between zero and 365 days.</returns>
    TimeSpan SafeFromTimeUnit(double scalar)
    {
        try
        {
            TimeSpan maxSpan = TimeSpan.FromDays(MaxTimeSpanDays);
            double maxScalar = ToTimeUnitValue(maxSpan);
            double clamped = Math.Clamp(scalar, 0, maxScalar);
            TimeSpan candidate = FromTimeUnitValue(clamped);
            return candidate < TimeSpan.Zero ? TimeSpan.Zero : candidate > maxSpan ? maxSpan : candidate;
        }
        catch (Exception exception) when (exception is OverflowException or ArgumentOutOfRangeException)
        {
            return (TimeSpan)CodeDefault;
        }
    }

    /// <summary>Clamps <paramref name="value"/> between <see cref="ShowInUIAttribute.Min"/> and <see cref="ShowInUIAttribute.Max"/> without 53-bit double precision loss.</summary>
    /// <param name="value">64-bit integer candidate.</param>
    /// <returns>Clamped 64-bit integer value.</returns>
    long ClampLong(long value)
    {
        if (!double.IsNaN(Attribute.Min) && Attribute.Min >= long.MinValue && Attribute.Min <= long.MaxValue)
        {
            long min = (long)Math.Round(Attribute.Min);
            if (value < min)
            {
                value = min;
            }
        }

        if (!double.IsNaN(Attribute.Max) && Attribute.Max >= long.MinValue && Attribute.Max <= long.MaxValue)
        {
            long max = (long)Math.Round(Attribute.Max);
            if (value > max)
            {
                value = max;
            }
        }

        return value;
    }

    /// <summary>Clamps <paramref name="value"/> between <see cref="ShowInUIAttribute.Min"/> and <see cref="ShowInUIAttribute.Max"/>.</summary>
    /// <param name="value">Input scalar value.</param>
    /// <param name="minFallback">Optional minimum floor applied when <see cref="ShowInUIAttribute.Min"/> is unset.</param>
    /// <returns>Finite scalar value within configured bounds.</returns>
    double ClampScalar(double value, double? minFallback = null)
    {
        if (double.IsNaN(value) || double.IsInfinity(value))
        {
            value = !double.IsNaN(Attribute.Min) ? Attribute.Min : (minFallback ?? 0);
        }

        if (!double.IsNaN(Attribute.Min) && value < Attribute.Min)
        {
            value = Attribute.Min;
        }
        else if (minFallback is double floor && value < floor)
        {
            value = floor;
        }

        if (!double.IsNaN(Attribute.Max) && value > Attribute.Max)
        {
            value = Attribute.Max;
        }

        return value;
    }

    /// <summary>Parses decimal numbers accepting either dot or comma as decimal separator.</summary>
    /// <param name="text">Input text representation.</param>
    /// <param name="value">Parsed finite double value on success; otherwise <c>0</c>.</param>
    /// <returns><c>true</c> when <paramref name="text"/> parsed into a finite number.</returns>
    static bool TryParseDoubleFlexible(string text, out double value)
    {
        string normalized = text.Replace(',', '.');
        if (double.TryParse(normalized, NumberStyles.Float, CultureInfo.InvariantCulture, out value) &&
            !double.IsNaN(value) &&
            !double.IsInfinity(value))
        {
            return true;
        }

        value = 0;
        return false;
    }

    /// <summary>Splits comma-, semicolon-, or newline-delimited editor text into trimmed tokens.</summary>
    /// <param name="text">Raw delimited list text.</param>
    /// <returns>Non-empty trimmed item strings.</returns>
    static string[] SplitList(string text) =>
        text.Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(static token => token.Length > 0)
            .ToArray();

    /// <summary>Clones mutable array values so callers cannot mutate <see cref="CodeDefault"/> or live arrays in place.</summary>
    /// <param name="value">Scalar or array setting value.</param>
    /// <returns>Shallow array clone for array values, or <paramref name="value"/> unchanged for immutable scalars.</returns>
    static object CloneValue(object value) => value switch
    {
        double[] numbers => (double[])numbers.Clone(),
        int[] integers => (int[])integers.Clone(),
        string[] texts => (string[])texts.Clone(),
        _ => value
    };

    /// <summary>Splits a PascalCase identifier into space-separated words.</summary>
    /// <param name="identifier">PascalCase member name.</param>
    /// <returns>Space-separated human-readable title.</returns>
    static string HumanizePascalCase(string identifier) =>
        PascalBoundaryPattern().Replace(identifier, " $1").Trim();

    /// <summary>Compiled pattern matching interior PascalCase word boundaries.</summary>
    /// <returns>Compiled word-boundary regular expression.</returns>
    [GeneratedRegex(@"(?<=.)([A-Z][a-z]|(?<=[a-z0-9])[A-Z])")]
    private static partial Regex PascalBoundaryPattern();
}

/// <summary>
/// Lazily discovers <see cref="ShowInUIAttribute"/> members using compile-time <see cref="ShowInUISectionAttribute"/>
/// metadata and synchronizes live static values with the active profile's sparse overrides.
/// </summary>
public static class ShowInUIRegistry
{
    const bool IsLogEnabled = true;
    const int UnclassifiedClassOrder = 99;
    const BindingFlags DiscoveredMemberFlags =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.DeclaredOnly;

    static readonly Lock Gate = new();
    static IReadOnlyList<ShowInUIEntry>? DiscoveredEntries;
    static Dictionary<string, ShowInUIEntry>? EntriesByKey;
    static bool EverAppliedOverrides;

    /// <summary>All discovered <see cref="ShowInUIEntry"/> items ordered by section, class order, and member order.</summary>
    public static IReadOnlyList<ShowInUIEntry> Entries => EnsureScanned().Entries;

    /// <summary>Looks up a discovered entry by its <c>TypeName.MemberName</c> key.</summary>
    /// <param name="key">Exact <c>TypeName.MemberName</c> identifier.</param>
    /// <returns>Matching <see cref="ShowInUIEntry"/>, or <c>null</c> when unknown.</returns>
    public static ShowInUIEntry? Find(string key) => EnsureScanned().ByKey.GetValueOrDefault(key);

    /// <summary>
    /// Synchronizes all discovered static members with <paramref name="advanced"/>, restoring any
    /// non-overridden member to its compiled default and skipping reflection entirely on startup when no overrides exist.
    /// </summary>
    /// <param name="advanced">Sparse overrides of the newly selected profile, or <c>null</c>.</param>
    public static void Apply(AdvancedSettings? advanced)
    {
        bool hasOverrides = advanced is { IsEmpty: false };
        lock (Gate)
        {
            if (!hasOverrides && !EverAppliedOverrides)
            {
                return;
            }
        }

        IReadOnlyList<ShowInUIEntry> entries = EnsureScanned().Entries;

        lock (Gate)
        {
            if (!hasOverrides && !EverAppliedOverrides)
            {
                return;
            }

            foreach (ShowInUIEntry entry in entries)
            {
                if (advanced is { IsEmpty: false } && advanced.Entries.TryGetValue(entry.Key, out string? rawJson))
                {
                    try
                    {
                        using var document = JsonDocument.Parse(rawJson);
                        if (entry.TryDeserializeJson(document.RootElement, out object customValue))
                        {
                            entry.SetLiveValue(customValue);
                            continue;
                        }
                    }
                    catch (JsonException jsonException)
                    {
                        Log($"Ignoring malformed [ShowInUI] override '{entry.Key}' ({jsonException.GetType().Name}); restoring default", isRun: IsLogEnabled);
                    }
                }

                entry.SetLiveValue(entry.CodeDefault);
            }

            EverAppliedOverrides = hasOverrides;
        }
    }

    /// <summary>
    /// Validates raw JSON overrides against discovered members, clamping values and omitting any
    /// entry equal to its compiled default so default values are never stored in <c>settings.json</c>.
    /// </summary>
    /// <param name="rawMap">Unvalidated key-to-JSON map read from disk.</param>
    /// <returns>Normalized sparse dictionary containing only non-default canonical JSON literals.</returns>
    internal static ImmutableDictionary<string, string> NormalizeMap(IReadOnlyDictionary<string, JsonElement> rawMap)
    {
        if (rawMap.Count == 0)
        {
            return ImmutableDictionary<string, string>.Empty;
        }

        Dictionary<string, ShowInUIEntry> entriesByKey = EnsureScanned().ByKey;
        ImmutableDictionary<string, string>.Builder builder =
            ImmutableDictionary.CreateBuilder<string, string>(StringComparer.Ordinal);

        foreach ((string key, JsonElement element) in rawMap)
        {
            if (!entriesByKey.TryGetValue(key, out ShowInUIEntry? entry))
            {
                continue;
            }

            if (!entry.TryDeserializeJson(element, out object parsed) || entry.IsAtDefault(parsed))
            {
                continue;
            }

            builder[entry.Key] = entry.SerializeCanonicalJson(parsed);
        }

        return builder.ToImmutable();
    }

    /// <summary>Scans the executing assembly once for mutable static fields and properties carrying <see cref="ShowInUIAttribute"/>.</summary>
    /// <returns>Ordered list of discovered entries together with their <c>TypeName.MemberName</c> lookup table.</returns>
    static (IReadOnlyList<ShowInUIEntry> Entries, Dictionary<string, ShowInUIEntry> ByKey) EnsureScanned()
    {
        lock (Gate)
        {
            if (DiscoveredEntries is not null && EntriesByKey is not null)
            {
                return (DiscoveredEntries, EntriesByKey);
            }

            List<ShowInUIEntry> discovered = [];
            foreach (Type type in typeof(ShowInUIRegistry).Assembly.GetTypes())
            {
                ShowInUISectionAttribute? sectionAttribute = type.GetCustomAttribute<ShowInUISectionAttribute>();
                AdvancedSection section = sectionAttribute?.Section ?? AdvancedSection.ProcessesAndLogging;
                int classOrder = sectionAttribute?.Order ?? UnclassifiedClassOrder;

                foreach (FieldInfo field in type.GetFields(DiscoveredMemberFlags))
                {
                    ShowInUIAttribute? attribute = field.GetCustomAttribute<ShowInUIAttribute>();
                    if (attribute is null || field.IsInitOnly || field.IsLiteral)
                    {
                        continue;
                    }

                    FieldInfo capturedField = field;
                    discovered.Add(new ShowInUIEntry(
                        $"{type.Name}.{capturedField.Name}",
                        type.Name,
                        capturedField.Name,
                        capturedField.FieldType,
                        attribute,
                        section,
                        classOrder,
                        () => capturedField.GetValue(null)
                            ?? throw new InvalidOperationException($"[ShowInUI] field '{type.Name}.{capturedField.Name}' is null."),
                        value => capturedField.SetValue(null, value)));
                }

                foreach (PropertyInfo property in type.GetProperties(DiscoveredMemberFlags))
                {
                    ShowInUIAttribute? attribute = property.GetCustomAttribute<ShowInUIAttribute>();
                    if (attribute is null || !property.CanRead || !property.CanWrite)
                    {
                        continue;
                    }

                    PropertyInfo capturedProperty = property;
                    discovered.Add(new ShowInUIEntry(
                        $"{type.Name}.{capturedProperty.Name}",
                        type.Name,
                        capturedProperty.Name,
                        capturedProperty.PropertyType,
                        attribute,
                        section,
                        classOrder,
                        () => capturedProperty.GetValue(null)
                            ?? throw new InvalidOperationException($"[ShowInUI] property '{type.Name}.{capturedProperty.Name}' is null."),
                        value => capturedProperty.SetValue(null, value)));
                }
            }

            List<ShowInUIEntry> ordered = discovered
                .OrderBy(static entry => entry.Section)
                .ThenBy(static entry => entry.ClassOrder)
                .ThenBy(static entry => entry.Attribute.Order)
                .ThenBy(static entry => entry.Key, StringComparer.Ordinal)
                .ToList();

            Dictionary<string, ShowInUIEntry> byKey = ordered.ToDictionary(static entry => entry.Key, StringComparer.Ordinal);
            DiscoveredEntries = ordered;
            EntriesByKey = byKey;
            Log($"Discovered {ordered.Count} [ShowInUI] central setting(s)", isRun: IsLogEnabled);
            return (ordered, byKey);
        }
    }
}
