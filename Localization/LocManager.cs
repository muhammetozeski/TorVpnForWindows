using System.Globalization;
using System.Reflection;
using System.Text;
using System.Xml.Linq;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Localization;

/// <summary>
/// Drives localization for <see cref="Strings"/>. On startup it ensures <c>lang.tr.xml</c> exists
/// (writing the Turkish defaults so the user can edit them), extracts the shipped
/// <c>lang.en.xml</c>, and — when another language is chosen — loads <c>lang.&lt;code&gt;.xml</c>
/// over the fields via reflection.
///
/// Dropping another <c>lang.&lt;code&gt;.xml</c> into the configuration folder is enough to add a
/// language; it shows up in the picker without a code change.
/// </summary>
internal static class LocManager
{
    const bool IsLogEnabled = true;
    public const string SystemLanguage = "system";
    private const string EnglishResource = "TorVpnForWindows.lang.en.xml";
    static readonly FieldInfo[] Fields = typeof(Strings).GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(field => field.FieldType == typeof(string)).ToArray();
    static readonly IReadOnlyDictionary<FieldInfo, string> Baseline = Fields.ToDictionary(field => field, field => (string)field.GetValue(null)!);

    /// <summary>Fires after the active language changes so open windows can re-apply their text.</summary>
    public static event Action? LanguageChanged;

    public static string Current { get; private set; } = "tr";

    private static string Folder => AppPaths.UserData;

    public static (string Code, string Name)[] Available
    {
        get
        {
            try
            {
                if (!Directory.Exists(Folder))
                {
                    return [("tr", "Türkçe")];
                }

                var found = Directory.GetFiles(Folder, "lang.*.xml")
                    .Select(file =>
                    {
                        var fileName = Path.GetFileName(file);
                        var code = fileName.StartsWith("lang.", StringComparison.OrdinalIgnoreCase) &&
                                   fileName.EndsWith(".xml", StringComparison.OrdinalIgnoreCase) &&
                                   fileName.Length > 9
                            ? fileName[5..^4]
                            : "??";
                        var name = code.ToUpperInvariant();

                        try
                        {
                            var doc = XDocument.Load(file);
                            var languageName = doc.Root?.Element("LanguageName")?.Value;
                            if (!string.IsNullOrWhiteSpace(languageName))
                            {
                                name = languageName;
                            }
                        }
                        catch (Exception ex)
                        {
                            Log($"Could not read the language name from {Path.GetFileName(file)}: {ex.GetType().Name}", isRun: IsLogEnabled);
                        }

                        return (Code: code, Name: name);
                    })
                    .OrderBy(item => item.Name, StringComparer.CurrentCulture)
                    .ToArray();

                return found.Length > 0 ? found : [("tr", "Türkçe")];
            }
            catch (Exception ex)
            {
                Log("Could not list the available languages", ex, isRun: IsLogEnabled);
                return [("tr", "Türkçe")];
            }
        }
    }

    private static FieldInfo[] StringFields() => Fields;

    private static bool IsSafeLanguageCode(string? code) =>
        !string.IsNullOrWhiteSpace(code) &&
        !code.Contains("..", StringComparison.Ordinal) &&
        code.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        !code.Contains(Path.DirectorySeparatorChar) &&
        !code.Contains(Path.AltDirectorySeparatorChar);

    private static string PathFor(string language)
    {
        var safe = IsSafeLanguageCode(language) ? language.Trim() : "tr";
        return Path.Combine(Folder, $"lang.{safe}.xml");
    }

    /// <summary>
    /// Applies embedded English strings in memory without writing to disk when Windows uses a
    /// non-Turkish display language, so early pre-mutex startup dialogs are properly localized.
    /// </summary>
    public static void ApplyInMemoryForSystem()
    {
        try
        {
            var system = CultureInfo.InstalledUICulture.TwoLetterISOLanguageName.ToLowerInvariant();
            if (system == "tr")
            {
                return;
            }

            using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(EnglishResource);
            if (stream is null)
            {
                return;
            }

            var doc = XDocument.Load(stream);
            ApplyDocumentToStrings(doc, "lang.en.xml (embedded)");
            Current = "en";
        }
        catch
        {
            // Keep compiled baseline strings if embedded resource read fails.
        }
    }

    /// <summary>
    /// Prepares the language files and applies the configured language. Pass "system" to follow the
    /// Windows display language, which is what a first run does.
    /// </summary>
    public static void Init(string configuredLanguage)
    {
        try
        {
            Directory.CreateDirectory(Folder);

            // The shipped files are rewritten when the application version changes.
            //
            // They are written once and then loaded over the compiled-in text, so without this a
            // wording change in a new build never reaches the screen: the stale file wins and the
            // interface silently keeps the old version's text. A copy of the previous file is kept
            // alongside so hand edits are not simply thrown away.
            var currentVersion = AppPaths.PayloadVersion;

            RefreshShippedFile(PathFor("tr"), currentVersion, () => WriteXml(PathFor("tr"), "Türkçe", currentVersion));
            RefreshShippedFile(PathFor("en"), currentVersion, () => ExtractEnglish(currentVersion));
        }
        catch (Exception ex)
        {
            Log("Preparing the language files failed", ex, isRun: IsLogEnabled);
        }

        Apply(configuredLanguage);
    }

    private static void RefreshShippedFile(string path, string currentVersion, Action write)
    {
        try
        {
            if (!File.Exists(path))
            {
                write();
                return;
            }

            var stamped = ReadVersion(path);
            if (stamped == currentVersion)
            {
                return;
            }

            XDocument? saved = null;
            try
            {
                saved = XDocument.Load(path);
            }
            catch (Exception corruptEx)
            {
                Log($"Existing {Path.GetFileName(path)} was malformed ({corruptEx.GetType().Name}); rewriting clean baseline", isRun: IsLogEnabled);
            }

            write();
            if (saved is null)
            {
                return;
            }

            var updated = XDocument.Load(path);
            var existing = new Dictionary<string, XElement>(StringComparer.Ordinal);
            foreach (var prevElem in saved.Root?.Elements("s") ?? [])
            {
                var prevName = prevElem.Attribute("name")?.Value;
                if (!string.IsNullOrEmpty(prevName))
                {
                    existing[prevName] = prevElem;
                }
            }

            foreach (var element in updated.Root?.Elements("s") ?? [])
            {
                var key = element.Attribute("name")?.Value ?? string.Empty;
                if (existing.TryGetValue(key, out var previous) &&
                    HasCompatibleFormatPlaceholders(element.Value, previous.Value))
                {
                    element.Value = previous.Value;
                }
            }

            SaveDocumentAtomically(updated, path);
            Log($"Updated {Path.GetFileName(path)} from {stamped ?? "unknown"}; preserved existing translations and added new keys", isRun: IsLogEnabled);
        }
        catch (Exception ex)
        {
            Log($"Could not refresh {Path.GetFileName(path)}", ex, isRun: IsLogEnabled);
        }
    }

    private static string? ReadVersion(string path)
    {
        try
        {
            return XDocument.Load(path).Root?.Element("Version")?.Value;
        }
        catch (Exception ex)
        {
            Log($"Could not read the version stamp from {Path.GetFileName(path)}: {ex.GetType().Name}", isRun: IsLogEnabled);
            return null;
        }
    }

    /// <summary>Loads a language over the <see cref="Strings"/> fields and notifies listeners.</summary>
    public static void Apply(string configuredLanguage)
    {
        var language = Resolve(configuredLanguage);

        try
        {
            foreach (var (field, value) in Baseline) field.SetValue(null, value);
            if (language == "tr")
            {
                // The fields already hold Turkish, but lang.tr.xml is editable, so it is read back
                // whenever it exists. Skipping it would silently discard the user's own wording.
                var turkishPath = PathFor("tr");
                if (File.Exists(turkishPath))
                {
                    ReadInto(turkishPath);
                }
            }
            else
            {
                var path = PathFor(language);
                if (File.Exists(path))
                {
                    ReadInto(path);
                }
                else if (string.Equals(language, "en", StringComparison.OrdinalIgnoreCase) && TryReadEmbeddedEnglish())
                {
                    Log("Loaded embedded English localization fallback because UserData\\lang.en.xml is absent.", isRun: IsLogEnabled);
                }
                else
                {
                    Log($"Language file not found: {path}; keeping the Turkish defaults.", isRun: IsLogEnabled);
                    language = "tr";
                }
            }

            Current = language;

            try
            {
                var culture = CultureInfo.GetCultureInfo(language);
                CultureInfo.CurrentCulture = culture;
                CultureInfo.CurrentUICulture = culture;
                CultureInfo.DefaultThreadCurrentCulture = culture;
                CultureInfo.DefaultThreadCurrentUICulture = culture;
            }
            catch (CultureNotFoundException)
            {
                // Custom language pack code (e.g. lang.custom.xml) keeps the current numeric/date culture.
            }
        }
        catch (Exception ex)
        {
            Log($"Applying the language '{language}' failed", ex, isRun: IsLogEnabled);
        }

        try
        {
            LanguageChanged?.Invoke();
        }
        catch (Exception ex)
        {
            Log("A LanguageChanged handler threw", ex, isRun: IsLogEnabled);
        }
    }

    /// <summary>Turns "system" into a concrete language code against the Windows display language.</summary>
    public static string Resolve(string configuredLanguage)
    {
        var configured = (configuredLanguage ?? string.Empty).Trim().ToLowerInvariant();

        if (configured.Length > 0 && configured != SystemLanguage && IsSafeLanguageCode(configured))
        {
            return configured;
        }

        try
        {
            var system = CultureInfo.InstalledUICulture.TwoLetterISOLanguageName.ToLowerInvariant();
            if (File.Exists(PathFor(system)))
            {
                return system;
            }

            // A first run happens before the files are written, so fall back to the two languages
            // that always exist.
            if (system is "tr" or "en")
            {
                return system;
            }
        }
        catch (Exception ex)
        {
            Log("Could not read the Windows display language", ex, isRun: IsLogEnabled);
        }

        return "en";
    }

    /// <summary>Reflection-writes the current field values to an XML file.</summary>
    private static void WriteXml(string path, string languageName, string version)
    {
        try
        {
            var doc = new XDocument(new XElement("strings",
                new XElement("LanguageName", languageName),
                new XElement("Version", version),
                StringFields().Select(f => new XElement("s",
                    new XAttribute("name", f.Name),
                    Escape(Baseline[f])))));

            SaveDocumentAtomically(doc, path);
            Log($"Wrote the language baseline {Path.GetFileName(path)}", isRun: IsLogEnabled);
        }
        catch (Exception ex)
        {
            Log("Writing the language baseline failed", ex, isRun: IsLogEnabled);
        }
    }

    private static void SaveDocumentAtomically(XDocument doc, string path) =>
        AtomicFile.WriteAllText(path, doc.ToString());

    private static bool TryReadEmbeddedEnglish()
    {
        try
        {
            using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(EnglishResource);
            if (stream is null)
            {
                return false;
            }

            var doc = XDocument.Load(stream);
            _ = ApplyDocumentToStrings(doc, EnglishResource);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Reflection-loads values from an XML file over the matching fields.</summary>
    private static void ReadInto(string path)
    {
        try
        {
            var doc = XDocument.Load(path);
            var count = ApplyDocumentToStrings(doc, Path.GetFileName(path));
            Log($"Loaded {count} localized string(s) from {Path.GetFileName(path)}", isRun: IsLogEnabled);
        }
        catch (Exception ex)
        {
            Log($"Reading {Path.GetFileName(path)} failed", ex, isRun: IsLogEnabled);
        }
    }

    private static int ApplyDocumentToStrings(XDocument doc, string sourceLabel)
    {
        var map = StringFields().ToDictionary(f => f.Name, StringComparer.Ordinal);
        var count = 0;

        foreach (var element in doc.Root?.Elements("s") ?? [])
        {
            var name = element.Attribute("name")?.Value;
            if (name is not null && map.TryGetValue(name, out var field))
            {
                var candidate = Unescape(element.Value);
                if (!HasCompatibleFormatPlaceholders(Baseline[field], candidate))
                {
                    Log($"Ignoring incompatible format placeholders in {sourceLabel} key '{name}'", isRun: IsLogEnabled);
                    continue;
                }

                field.SetValue(null, candidate);
                count++;
            }
        }

        return count;
    }

    private static void ExtractEnglish(string version)
    {
        var path = PathFor("en");

        try
        {
            using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(EnglishResource);
            if (stream is null)
            {
                Log($"The embedded resource {EnglishResource} is missing; English is unavailable.", isRun: IsLogEnabled);
                return;
            }

            var doc = XDocument.Load(stream);

            // The stamp is added on the way out rather than kept in the source file, so it cannot
            // drift from the version that actually shipped it.
            doc.Root?.Element("Version")?.Remove();
            doc.Root?.AddFirst(new XElement("Version", version));

            SaveDocumentAtomically(doc, path);
            Log("Wrote lang.en.xml", isRun: IsLogEnabled);
        }
        catch (Exception ex)
        {
            Log("Extracting lang.en.xml failed", ex, isRun: IsLogEnabled);
        }
    }

    // Multi-line strings are stored single-line with a literal \n so the XML stays clean/indentable.
    private static string Escape(string s) => s.Replace("\r\n", "\n").Replace("\n", "\\n");

    private static string Unescape(string s) => s.Replace("\\n", "\n");

    private static bool HasCompatibleFormatPlaceholders(string baseline, string candidate)
    {
        var maxBaseline = HighestPlaceholderIndex(baseline);
        var maxCandidate = HighestPlaceholderIndex(candidate);
        if (maxCandidate == -2)
        {
            return false; // Unbalanced unescaped braces that would throw FormatException.
        }

        return maxCandidate <= maxBaseline;
    }

    private static int HighestPlaceholderIndex(string text)
    {
        var maxIndex = -1;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '{')
            {
                if (i + 1 < text.Length && text[i + 1] == '{')
                {
                    i++;
                    continue;
                }

                var close = text.IndexOf('}', i + 1);
                if (close < 0)
                {
                    return -2;
                }

                var token = text[(i + 1)..close];
                var colonIndex = token.IndexOf(':');
                var indexAndAlignment = colonIndex >= 0 ? token[..colonIndex] : token;
                var commaIndex = indexAndAlignment.IndexOf(',');
                var indexPart = commaIndex >= 0 ? indexAndAlignment[..commaIndex] : indexAndAlignment;
                if (!int.TryParse(indexPart, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed))
                {
                    return -2;
                }

                if (commaIndex >= 0)
                {
                    var alignPart = indexAndAlignment[(commaIndex + 1)..].Trim();
                    if (!int.TryParse(alignPart, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _))
                    {
                        return -2;
                    }
                }

                if (parsed > maxIndex)
                {
                    maxIndex = parsed;
                }

                i = close;
            }
            else if (text[i] == '}')
            {
                if (i + 1 < text.Length && text[i + 1] == '}')
                {
                    i++;
                    continue;
                }

                return -2;
            }
        }

        return maxIndex;
    }
}
