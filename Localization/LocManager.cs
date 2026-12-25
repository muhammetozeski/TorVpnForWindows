using System.Xml.Linq;
using TorVpnForWindows.Core;

namespace TorVpnForWindows.Localization;

/// <summary>
/// Manages runtime UI localization for <see cref="Strings"/>: writes editable <c>lang.tr.xml</c> and
/// <c>lang.en.xml</c> files under <see cref="AppPaths.UserData"/>, upgrades shipped files across
/// versions while preserving compatible user edits, and applies selected language files via reflection.
/// </summary>
internal static class LocManager
{
    const bool IsLogEnabled = true;
    const string DefaultLanguageCode = "tr";
    const string EnglishLanguageCode = "en";
    const string TurkishDisplayName = "Türkçe";
    const string LanguageFilePrefix = "lang.";
    const string LanguageFileExtension = ".xml";
    const string LanguageFileSearchPattern = "lang.*.xml";
    const int MinimumLanguageFileNameLength = 9;
    const int InvalidPlaceholderIndex = -2;

    /// <summary>Special configured value following the installed Windows UI language.</summary>
    public const string SystemLanguage = "system";

    static readonly FieldInfo[] StringFields = typeof(Strings)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(static field => field.FieldType == typeof(string))
        .ToArray();

    static readonly IReadOnlyDictionary<FieldInfo, string> Baseline =
        StringFields.ToDictionary(static field => field, static field => (string)field.GetValue(null)!);

    /// <summary>Raised after the active language changes so open windows re-apply localized text.</summary>
    public static event Action? LanguageChanged;

    /// <summary>Currently applied language code (for example <c>"tr"</c> or <c>"en"</c>).</summary>
    public static string Current { get; private set; } = DefaultLanguageCode;

    /// <summary>Lists all language packs discovered in <see cref="AppPaths.UserData"/> sorted by display name.</summary>
    public static (string Code, string Name)[] Available
    {
        get
        {
            try
            {
                if (!Directory.Exists(AppPaths.UserData))
                {
                    return [(DefaultLanguageCode, TurkishDisplayName)];
                }

                (string Code, string Name)[] discovered = Directory
                    .GetFiles(AppPaths.UserData, LanguageFileSearchPattern)
                    .Select(static file =>
                    {
                        string fileName = Path.GetFileName(file);
                        string code = fileName.StartsWith(LanguageFilePrefix, StringComparison.OrdinalIgnoreCase) &&
                                      fileName.EndsWith(LanguageFileExtension, StringComparison.OrdinalIgnoreCase) &&
                                      fileName.Length > MinimumLanguageFileNameLength
                            ? fileName[LanguageFilePrefix.Length..^LanguageFileExtension.Length]
                            : "??";
                        string displayName = code.ToUpperInvariant();

                        try
                        {
                            XDocument document = XDocument.Load(file);
                            string? languageName = document.Root?.Element("LanguageName")?.Value;
                            if (!string.IsNullOrWhiteSpace(languageName))
                            {
                                displayName = languageName;
                            }
                        }
                        catch (Exception exception)
                        {
                            Log($"Could not read the language name from {Path.GetFileName(file)}: {exception.GetType().Name}", isRun: IsLogEnabled);
                        }

                        return (Code: code, Name: displayName);
                    })
                    .OrderBy(static item => item.Name, StringComparer.CurrentCulture)
                    .ToArray();

                return discovered.Length > 0 ? discovered : [(DefaultLanguageCode, TurkishDisplayName)];
            }
            catch (Exception exception)
            {
                Log("Could not list the available languages", exception, isRun: IsLogEnabled);
                return [(DefaultLanguageCode, TurkishDisplayName)];
            }
        }
    }

    /// <summary>
    /// Applies embedded English strings purely in memory when Windows uses a non-Turkish UI language,
    /// ensuring early startup dialogs before settings load appear in English.
    /// </summary>
    public static void ApplyInMemoryForSystem()
    {
        try
        {
            string systemLanguage = CultureInfo.InstalledUICulture.TwoLetterISOLanguageName.ToLowerInvariant();
            if (systemLanguage == DefaultLanguageCode)
            {
                return;
            }

            using Stream? stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream(AppConstants.EnglishLanguageResourceName);
            if (stream is null)
            {
                return;
            }

            XDocument document = XDocument.Load(stream);
            _ = ApplyDocumentToStrings(document, "lang.en.xml (embedded)");
            Current = EnglishLanguageCode;
        }
        catch
        {
            // Keep compiled Turkish baseline if embedded resource cannot be read.
        }
    }

    /// <summary>Ensures shipped language XML files are extracted and up to date, then applies <paramref name="configuredLanguage"/>.</summary>
    /// <param name="configuredLanguage">Language code or <see cref="SystemLanguage"/>.</param>
    public static void Init(string configuredLanguage)
    {
        try
        {
            Directory.CreateDirectory(AppPaths.UserData);
            string currentVersion = AppPaths.PayloadVersion;

            RefreshShippedFile(
                PathFor(DefaultLanguageCode),
                currentVersion,
                () => WriteXml(PathFor(DefaultLanguageCode), TurkishDisplayName, currentVersion));
            RefreshShippedFile(
                PathFor(EnglishLanguageCode),
                currentVersion,
                () => ExtractEnglish(currentVersion));
        }
        catch (Exception exception)
        {
            Log("Preparing the language files failed", exception, isRun: IsLogEnabled);
        }

        Apply(configuredLanguage);
    }

    /// <summary>Applies <paramref name="configuredLanguage"/> to <see cref="Strings"/> and notifies listeners.</summary>
    /// <param name="configuredLanguage">Explicit language code or <see cref="SystemLanguage"/>.</param>
    public static void Apply(string configuredLanguage)
    {
        string language = Resolve(configuredLanguage);

        try
        {
            foreach ((FieldInfo field, string value) in Baseline)
            {
                field.SetValue(null, value);
            }

            if (language == DefaultLanguageCode)
            {
                string turkishPath = PathFor(DefaultLanguageCode);
                if (File.Exists(turkishPath))
                {
                    ReadInto(turkishPath);
                }
            }
            else
            {
                string languagePath = PathFor(language);
                if (File.Exists(languagePath))
                {
                    ReadInto(languagePath);
                }
                else if (string.Equals(language, EnglishLanguageCode, StringComparison.OrdinalIgnoreCase) &&
                         TryReadEmbeddedEnglish())
                {
                    Log("Loaded embedded English localization fallback because UserData\\lang.en.xml is absent.", isRun: IsLogEnabled);
                }
                else
                {
                    Log($"Language file not found: {languagePath}; keeping the Turkish defaults.", isRun: IsLogEnabled);
                    language = DefaultLanguageCode;
                }
            }

            Current = language;

            try
            {
                CultureInfo culture = CultureInfo.GetCultureInfo(language);
                CultureInfo.CurrentCulture = culture;
                CultureInfo.CurrentUICulture = culture;
                CultureInfo.DefaultThreadCurrentCulture = culture;
                CultureInfo.DefaultThreadCurrentUICulture = culture;
            }
            catch (CultureNotFoundException)
            {
                // Custom language pack codes retain the current numeric/date culture.
            }
        }
        catch (Exception exception)
        {
            Log($"Applying the language '{language}' failed", exception, isRun: IsLogEnabled);
        }

        try
        {
            LanguageChanged?.Invoke();
        }
        catch (Exception exception)
        {
            Log("A LanguageChanged handler threw", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Resolves <paramref name="configuredLanguage"/> (including <see cref="SystemLanguage"/>) to a concrete code.</summary>
    /// <param name="configuredLanguage">Configured language code or <c>"system"</c>.</param>
    /// <returns>Concrete two-letter or custom language code.</returns>
    public static string Resolve(string configuredLanguage)
    {
        string configured = (configuredLanguage ?? string.Empty).Trim().ToLowerInvariant();
        if (configured.Length > 0 && configured != SystemLanguage && IsSafeLanguageCode(configured))
        {
            return configured;
        }

        try
        {
            string systemLanguage = CultureInfo.InstalledUICulture.TwoLetterISOLanguageName.ToLowerInvariant();
            if (File.Exists(PathFor(systemLanguage)))
            {
                return systemLanguage;
            }

            if (systemLanguage is DefaultLanguageCode or EnglishLanguageCode)
            {
                return systemLanguage;
            }
        }
        catch (Exception exception)
        {
            Log("Could not read the Windows display language", exception, isRun: IsLogEnabled);
        }

        return EnglishLanguageCode;
    }

    static bool IsSafeLanguageCode(string? code) =>
        !string.IsNullOrWhiteSpace(code) &&
        !code.Contains("..", StringComparison.Ordinal) &&
        code.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        !code.Contains(Path.DirectorySeparatorChar) &&
        !code.Contains(Path.AltDirectorySeparatorChar);

    static string PathFor(string language)
    {
        string safeCode = IsSafeLanguageCode(language) ? language.Trim() : DefaultLanguageCode;
        return Path.Combine(AppPaths.UserData, $"{LanguageFilePrefix}{safeCode}{LanguageFileExtension}");
    }

    static void RefreshShippedFile(string path, string currentVersion, Action writeBaseline)
    {
        try
        {
            if (!File.Exists(path))
            {
                writeBaseline();
                return;
            }

            string? stampedVersion = ReadVersion(path);
            if (stampedVersion == currentVersion)
            {
                return;
            }

            XDocument? savedDocument = null;
            try
            {
                savedDocument = XDocument.Load(path);
            }
            catch (Exception corruptException)
            {
                Log($"Existing {Path.GetFileName(path)} was malformed ({corruptException.GetType().Name}); rewriting clean baseline", isRun: IsLogEnabled);
            }

            writeBaseline();
            if (savedDocument is null)
            {
                return;
            }

            XDocument updatedDocument = XDocument.Load(path);
            var existingEntries = new Dictionary<string, XElement>(StringComparer.Ordinal);
            foreach (XElement previousElement in savedDocument.Root?.Elements("s") ?? [])
            {
                string? previousName = previousElement.Attribute("name")?.Value;
                if (!string.IsNullOrEmpty(previousName))
                {
                    existingEntries[previousName] = previousElement;
                }
            }

            foreach (XElement element in updatedDocument.Root?.Elements("s") ?? [])
            {
                string key = element.Attribute("name")?.Value ?? string.Empty;
                if (existingEntries.TryGetValue(key, out XElement? previous) &&
                    HasCompatibleFormatPlaceholders(element.Value, previous.Value))
                {
                    element.Value = previous.Value;
                }
            }

            SaveDocumentAtomically(updatedDocument, path);
            Log($"Updated {Path.GetFileName(path)} from {stampedVersion ?? "unknown"}; preserved existing translations and added new keys", isRun: IsLogEnabled);
        }
        catch (Exception exception)
        {
            Log($"Could not refresh {Path.GetFileName(path)}", exception, isRun: IsLogEnabled);
        }
    }

    static string? ReadVersion(string path)
    {
        try
        {
            return XDocument.Load(path).Root?.Element("Version")?.Value;
        }
        catch (Exception exception)
        {
            Log($"Could not read the version stamp from {Path.GetFileName(path)}: {exception.GetType().Name}", isRun: IsLogEnabled);
            return null;
        }
    }

    static void WriteXml(string path, string languageName, string version)
    {
        try
        {
            var document = new XDocument(new XElement(
                "strings",
                new XElement("LanguageName", languageName),
                new XElement("Version", version),
                StringFields.Select(static field => new XElement(
                    "s",
                    new XAttribute("name", field.Name),
                    Escape(Baseline[field])))));

            SaveDocumentAtomically(document, path);
            Log($"Wrote the language baseline {Path.GetFileName(path)}", isRun: IsLogEnabled);
        }
        catch (Exception exception)
        {
            Log("Writing the language baseline failed", exception, isRun: IsLogEnabled);
        }
    }

    static void SaveDocumentAtomically(XDocument document, string path) =>
        AtomicFile.WriteAllText(path, document.ToString());

    static bool TryReadEmbeddedEnglish()
    {
        try
        {
            using Stream? stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream(AppConstants.EnglishLanguageResourceName);
            if (stream is null)
            {
                return false;
            }

            XDocument document = XDocument.Load(stream);
            _ = ApplyDocumentToStrings(document, AppConstants.EnglishLanguageResourceName);
            return true;
        }
        catch
        {
            return false;
        }
    }

    static void ReadInto(string path)
    {
        try
        {
            XDocument document = XDocument.Load(path);
            int count = ApplyDocumentToStrings(document, Path.GetFileName(path));
            Log($"Loaded {count} localized string(s) from {Path.GetFileName(path)}", isRun: IsLogEnabled);
        }
        catch (Exception exception)
        {
            Log($"Reading {Path.GetFileName(path)} failed", exception, isRun: IsLogEnabled);
        }
    }

    static int ApplyDocumentToStrings(XDocument document, string sourceLabel)
    {
        Dictionary<string, FieldInfo> fieldsByName = StringFields.ToDictionary(static field => field.Name, StringComparer.Ordinal);
        int appliedCount = 0;

        foreach (XElement element in document.Root?.Elements("s") ?? [])
        {
            string? name = element.Attribute("name")?.Value;
            if (name is not null && fieldsByName.TryGetValue(name, out FieldInfo? field))
            {
                string candidate = Unescape(element.Value);
                if (!HasCompatibleFormatPlaceholders(Baseline[field], candidate))
                {
                    Log($"Ignoring incompatible format placeholders in {sourceLabel} key '{name}'", isRun: IsLogEnabled);
                    continue;
                }

                field.SetValue(null, candidate);
                appliedCount++;
            }
        }

        return appliedCount;
    }

    static void ExtractEnglish(string version)
    {
        string path = PathFor(EnglishLanguageCode);
        try
        {
            using Stream? stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream(AppConstants.EnglishLanguageResourceName);
            if (stream is null)
            {
                Log($"The embedded resource {AppConstants.EnglishLanguageResourceName} is missing; English is unavailable.", isRun: IsLogEnabled);
                return;
            }

            XDocument document = XDocument.Load(stream);
            document.Root?.Element("Version")?.Remove();
            document.Root?.AddFirst(new XElement("Version", version));

            SaveDocumentAtomically(document, path);
            Log("Wrote lang.en.xml", isRun: IsLogEnabled);
        }
        catch (Exception exception)
        {
            Log("Extracting lang.en.xml failed", exception, isRun: IsLogEnabled);
        }
    }

    static string Escape(string text) => text.Replace("\r\n", "\n").Replace("\n", "\\n");

    static string Unescape(string text) => text.Replace("\\n", "\n");

    static bool HasCompatibleFormatPlaceholders(string baseline, string candidate)
    {
        int maxBaseline = HighestPlaceholderIndex(baseline);
        int maxCandidate = HighestPlaceholderIndex(candidate);
        return maxCandidate != InvalidPlaceholderIndex && maxCandidate <= maxBaseline;
    }

    static int HighestPlaceholderIndex(string text)
    {
        int maxIndex = -1;
        for (int index = 0; index < text.Length; index++)
        {
            if (text[index] == '{')
            {
                if (index + 1 < text.Length && text[index + 1] == '{')
                {
                    index++;
                    continue;
                }

                int closeIndex = text.IndexOf('}', index + 1);
                if (closeIndex < 0)
                {
                    return InvalidPlaceholderIndex;
                }

                string token = text[(index + 1)..closeIndex];
                int colonIndex = token.IndexOf(':');
                string indexAndAlignment = colonIndex >= 0 ? token[..colonIndex] : token;
                int commaIndex = indexAndAlignment.IndexOf(',');
                string indexPart = commaIndex >= 0 ? indexAndAlignment[..commaIndex] : indexAndAlignment;
                if (!int.TryParse(indexPart, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedIndex))
                {
                    return InvalidPlaceholderIndex;
                }

                if (commaIndex >= 0)
                {
                    string alignmentPart = indexAndAlignment[(commaIndex + 1)..].Trim();
                    if (!int.TryParse(alignmentPart, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _))
                    {
                        return InvalidPlaceholderIndex;
                    }
                }

                if (parsedIndex > maxIndex)
                {
                    maxIndex = parsedIndex;
                }

                index = closeIndex;
            }
            else if (text[index] == '}')
            {
                if (index + 1 < text.Length && text[index + 1] == '}')
                {
                    index++;
                    continue;
                }

                return InvalidPlaceholderIndex;
            }
        }

        return maxIndex;
    }
}
