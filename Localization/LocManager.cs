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
    const int InvalidPlaceholderIndex = -2;

    /// <summary>Special configured value following the installed Windows UI language.</summary>
    public const string SystemLanguage = "system";

    static readonly Lock Gate = new();

    static readonly FieldInfo[] StringFields = typeof(Strings)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(static field => field.FieldType == typeof(string))
        .ToArray();

    static readonly IReadOnlyDictionary<string, FieldInfo> FieldsByName =
        StringFields.ToDictionary(static field => field.Name, StringComparer.Ordinal);

    static readonly IReadOnlyDictionary<FieldInfo, string> Baseline =
        StringFields.ToDictionary(
            static field => field,
            static field => field.GetValue(null) as string ?? string.Empty);

    static string CurrentLanguage = DefaultLanguageCode;

    /// <summary>Raised after the active language changes so open windows re-apply localized text.</summary>
    public static event Action? LanguageChanged;

    /// <summary>Currently applied language code (for example <c>"tr"</c> or <c>"en"</c>).</summary>
    public static string Current
    {
        get
        {
            lock (Gate)
            {
                return CurrentLanguage;
            }
        }
    }

    /// <summary>Lists all valid language packs discovered in <see cref="AppPaths.UserData"/> sorted by display name.</summary>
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

                int minimumFileNameLength = LanguageFilePrefix.Length + LanguageFileExtension.Length;
                List<(string Code, string Name)> discovered = [];
                foreach (string file in Directory.GetFiles(AppPaths.UserData, LanguageFileSearchPattern))
                {
                    string fileName = Path.GetFileName(file);
                    if (!fileName.StartsWith(LanguageFilePrefix, StringComparison.OrdinalIgnoreCase) ||
                        !fileName.EndsWith(LanguageFileExtension, StringComparison.OrdinalIgnoreCase) ||
                        fileName.Length <= minimumFileNameLength)
                    {
                        continue;
                    }

                    string code = fileName[LanguageFilePrefix.Length..^LanguageFileExtension.Length];
                    if (!IsSafeLanguageCode(code))
                    {
                        continue;
                    }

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
                        Log($"Could not read the language name from {fileName}: {exception.GetType().Name}", isRun: IsLogEnabled);
                    }

                    discovered.Add((code, displayName));
                }

                discovered.Sort(static (left, right) => string.Compare(left.Name, right.Name, StringComparison.CurrentCulture));
                return discovered.Count > 0 ? [.. discovered] : [(DefaultLanguageCode, TurkishDisplayName)];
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

            lock (Gate)
            {
                if (TryReadEmbeddedEnglish())
                {
                    CurrentLanguage = EnglishLanguageCode;
                }
            }
        }
        catch (Exception exception)
        {
            Log("Applying in-memory startup localization failed", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Ensures shipped language XML files are extracted and up to date, then applies <paramref name="configuredLanguage"/>.</summary>
    /// <param name="configuredLanguage">Language code or <see cref="SystemLanguage"/>.</param>
    public static void Init(string configuredLanguage)
    {
        lock (Gate)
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
        }

        Apply(configuredLanguage);
    }

    /// <summary>Applies <paramref name="configuredLanguage"/> to <see cref="Strings"/> and notifies listeners.</summary>
    /// <param name="configuredLanguage">Explicit language code or <see cref="SystemLanguage"/>.</param>
    public static void Apply(string configuredLanguage)
    {
        lock (Gate)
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
                        _ = ReadInto(turkishPath);
                    }
                }
                else
                {
                    string languagePath = PathFor(language);
                    if (File.Exists(languagePath) && ReadInto(languagePath))
                    {
                        // Applied user/shipped XML language file directly.
                    }
                    else if (string.Equals(language, EnglishLanguageCode, StringComparison.OrdinalIgnoreCase) &&
                             TryReadEmbeddedEnglish())
                    {
                        Log("Loaded embedded English localization fallback because UserData\\lang.en.xml is missing or unreadable.", isRun: IsLogEnabled);
                        language = EnglishLanguageCode;
                    }
                    else
                    {
                        Log($"Language file unavailable: {languagePath}; keeping the Turkish defaults.", isRun: IsLogEnabled);
                        language = DefaultLanguageCode;
                    }
                }

                CurrentLanguage = language;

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

    /// <summary>Validates that <paramref name="code"/> cannot traverse directories or produce invalid filename characters.</summary>
    /// <param name="code">Candidate language code token.</param>
    /// <returns><c>true</c> when <paramref name="code"/> is a safe single-segment filename token.</returns>
    static bool IsSafeLanguageCode(string? code) =>
        !string.IsNullOrWhiteSpace(code) &&
        !code.Contains("..", StringComparison.Ordinal) &&
        code.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        !code.Contains(Path.DirectorySeparatorChar) &&
        !code.Contains(Path.AltDirectorySeparatorChar);

    /// <summary>Builds the <c>UserData\lang.&lt;code&gt;.xml</c> file path for <paramref name="language"/>.</summary>
    /// <param name="language">Language code; falls back to <see cref="DefaultLanguageCode"/> if unsafe.</param>
    /// <returns>Full file path inside <see cref="AppPaths.UserData"/>.</returns>
    static string PathFor(string language)
    {
        string safeCode = IsSafeLanguageCode(language) ? language.Trim() : DefaultLanguageCode;
        return Path.Combine(AppPaths.UserData, $"{LanguageFilePrefix}{safeCode}{LanguageFileExtension}");
    }

    /// <summary>Creates or upgrades a shipped language XML file to <paramref name="currentVersion"/> while preserving placeholder-compatible user edits.</summary>
    /// <param name="path">Target language XML path on disk.</param>
    /// <param name="currentVersion">Current shipped payload version stamp.</param>
    /// <param name="writeBaseline">Callback writing the clean shipped XML document and returning <c>true</c> on success.</param>
    static void RefreshShippedFile(string path, string currentVersion, Func<bool> writeBaseline)
    {
        try
        {
            if (!File.Exists(path))
            {
                _ = writeBaseline();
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

            if (!writeBaseline() || savedDocument is null)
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

            AtomicFile.WriteAllText(path, updatedDocument.ToString());
            Log($"Updated {Path.GetFileName(path)} from {stampedVersion ?? "unknown"}; preserved existing translations and added new keys", isRun: IsLogEnabled);
        }
        catch (Exception exception)
        {
            Log($"Could not refresh {Path.GetFileName(path)}", exception, isRun: IsLogEnabled);
        }
    }

    /// <summary>Reads the <c>&lt;Version&gt;</c> element from an existing language XML file, or returns <c>null</c> if unreadable.</summary>
    /// <param name="path">Language XML file path.</param>
    /// <returns>Version text when present; otherwise <c>null</c>.</returns>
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

    /// <summary>Writes the compiled Turkish <see cref="Baseline"/> dictionary atomically to <paramref name="path"/>.</summary>
    /// <param name="path">Destination XML file path.</param>
    /// <param name="languageName">Human-readable language name stored in <c>&lt;LanguageName&gt;</c>.</param>
    /// <param name="version">Payload version stamp stored in <c>&lt;Version&gt;</c>.</param>
    /// <returns><c>true</c> when written atomically; otherwise <c>false</c>.</returns>
    static bool WriteXml(string path, string languageName, string version)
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

            AtomicFile.WriteAllText(path, document.ToString());
            Log($"Wrote the language baseline {Path.GetFileName(path)}", isRun: IsLogEnabled);
            return true;
        }
        catch (Exception exception)
        {
            Log("Writing the language baseline failed", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>Loads the embedded <c>lang.en.xml</c> manifest resource directly into <see cref="Strings"/>.</summary>
    /// <returns><c>true</c> when the embedded resource was found and applied; otherwise <c>false</c>.</returns>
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
            return ApplyDocumentToStrings(document, AppConstants.EnglishLanguageResourceName) > 0;
        }
        catch (Exception exception)
        {
            Log("Reading embedded English localization resource failed", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>Parses a language XML file from <paramref name="path"/> and applies all compatible entries to <see cref="Strings"/>.</summary>
    /// <param name="path">Language XML file path on disk.</param>
    /// <returns><c>true</c> when the XML parsed cleanly; otherwise <c>false</c>.</returns>
    static bool ReadInto(string path)
    {
        try
        {
            XDocument document = XDocument.Load(path);
            int count = ApplyDocumentToStrings(document, Path.GetFileName(path));
            Log($"Loaded {count} localized string(s) from {Path.GetFileName(path)}", isRun: IsLogEnabled);
            return true;
        }
        catch (Exception exception)
        {
            Log($"Reading {Path.GetFileName(path)} failed", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>Copies placeholder-compatible <c>&lt;s name="..."&gt;</c> values from <paramref name="document"/> onto <see cref="Strings"/> fields.</summary>
    /// <param name="document">Parsed localization XML document.</param>
    /// <param name="sourceLabel">Diagnostic file or resource name for logs.</param>
    /// <returns>Number of fields updated on <see cref="Strings"/>.</returns>
    static int ApplyDocumentToStrings(XDocument document, string sourceLabel)
    {
        int appliedCount = 0;

        foreach (XElement element in document.Root?.Elements("s") ?? [])
        {
            string? name = element.Attribute("name")?.Value;
            if (name is not null && FieldsByName.TryGetValue(name, out FieldInfo? field))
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

    /// <summary>Extracts the embedded English XML resource to <c>UserData\lang.en.xml</c> stamped with <paramref name="version"/>.</summary>
    /// <param name="version">Payload version stamp to insert.</param>
    /// <returns><c>true</c> when extracted and written atomically; otherwise <c>false</c>.</returns>
    static bool ExtractEnglish(string version)
    {
        string path = PathFor(EnglishLanguageCode);
        try
        {
            using Stream? stream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream(AppConstants.EnglishLanguageResourceName);
            if (stream is null)
            {
                Log($"The embedded resource {AppConstants.EnglishLanguageResourceName} is missing; English is unavailable.", isRun: IsLogEnabled);
                return false;
            }

            XDocument document = XDocument.Load(stream);
            document.Root?.Element("Version")?.Remove();
            document.Root?.AddFirst(new XElement("Version", version));

            AtomicFile.WriteAllText(path, document.ToString());
            Log("Wrote lang.en.xml", isRun: IsLogEnabled);
            return true;
        }
        catch (Exception exception)
        {
            Log("Extracting lang.en.xml failed", exception, isRun: IsLogEnabled);
            return false;
        }
    }

    /// <summary>Encodes backslashes and line breaks as <c>\\</c> and <c>\n</c> for single-line XML element storage.</summary>
    /// <param name="text">Raw C# localization text.</param>
    /// <returns>Escaped XML element text.</returns>
    static string Escape(string text) =>
        text.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace("\n", "\\n", StringComparison.Ordinal);

    /// <summary>Decodes <c>\\</c> and <c>\n</c> escape sequences from XML text while preserving unescaped literal backslashes.</summary>
    /// <param name="text">Stored XML element text.</param>
    /// <returns>Unescaped runtime UI string.</returns>
    static string Unescape(string text)
    {
        if (!text.Contains('\\', StringComparison.Ordinal))
        {
            return text;
        }

        var builder = new StringBuilder(text.Length);
        for (int index = 0; index < text.Length; index++)
        {
            char current = text[index];
            if (current == '\\' && index + 1 < text.Length)
            {
                char next = text[index + 1];
                if (next == 'n')
                {
                    builder.Append('\n');
                    index++;
                    continue;
                }

                if (next == '\\')
                {
                    builder.Append('\\');
                    index++;
                    continue;
                }
            }

            builder.Append(current);
        }

        return builder.ToString();
    }

    /// <summary>Verifies that <paramref name="candidate"/> contains valid <see cref="string.Format(string, object?[])"/> braces within <paramref name="baseline"/>'s argument count.</summary>
    /// <param name="baseline">Compiled baseline template defining the maximum supported placeholder index.</param>
    /// <param name="candidate">Translated template candidate from XML.</param>
    /// <returns><c>true</c> when formatting <paramref name="candidate"/> cannot throw <see cref="FormatException"/>.</returns>
    static bool HasCompatibleFormatPlaceholders(string baseline, string candidate)
    {
        int maxBaseline = HighestPlaceholderIndex(baseline);
        int maxCandidate = HighestPlaceholderIndex(candidate);
        return maxCandidate != InvalidPlaceholderIndex && maxCandidate <= maxBaseline;
    }

    /// <summary>Scans <paramref name="text"/> for composite format items and returns the highest zero-based argument index, <c>-1</c> if none, or <see cref="InvalidPlaceholderIndex"/> if malformed.</summary>
    /// <param name="text">Composite format string to validate.</param>
    /// <returns>Highest argument index, <c>-1</c>, or <see cref="InvalidPlaceholderIndex"/>.</returns>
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
