namespace TorVpnForWindows.Config;

/// <summary>Represents one selectable Tor exit country option in the UI picker.</summary>
/// <param name="Code">Lowercase ISO 3166-1 alpha-2 country code, or <c>null</c> for automatic exit selection.</param>
/// <param name="DisplayName">Localized country name rendered in the current UI culture.</param>
public sealed record ExitCountry(string? Code, string DisplayName);

/// <summary>
/// Provides the curated list of countries hosting significant Tor exit relay capacity, using
/// <see cref="RegionInfo"/> so display names follow the active UI language automatically.
/// </summary>
public static class ExitCountries
{
    static readonly string[] Codes =
    [
        "at", "au", "be", "bg", "br", "ca", "ch", "cz", "de", "dk",
        "ee", "es", "fi", "fr", "gb", "hk", "hu", "ie", "is", "it",
        "jp", "lt", "lu", "lv", "md", "nl", "no", "nz", "pl", "pt",
        "ro", "se", "sg", "sk", "ua", "us"
    ];

    /// <summary>Builds the localized exit-country picker list sorted alphabetically with the automatic entry first.</summary>
    /// <param name="anyLabel">Localized label for the automatic (<c>null</c> code) option.</param>
    /// <returns>Ordered list of selectable <see cref="ExitCountry"/> entries.</returns>
    public static List<ExitCountry> Build(string anyLabel)
    {
        List<ExitCountry> items = new(Codes.Length + 1);
        foreach (string code in Codes)
        {
            items.Add(new ExitCountry(code, DisplayNameOf(code)));
        }

        items.Sort(static (left, right) => string.Compare(left.DisplayName, right.DisplayName, StringComparison.CurrentCulture));
        items.Insert(0, new ExitCountry(null, anyLabel));
        return items;
    }

    /// <summary>Resolves the current-culture display name of an ISO country code, falling back to uppercase code text.</summary>
    /// <param name="code">Two-letter ISO country code.</param>
    /// <returns>Localized country display name, or empty string when <paramref name="code"/> is blank.</returns>
    public static string DisplayNameOf(string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return string.Empty;
        }

        string normalized = code.Trim().ToUpperInvariant();
        try
        {
            return new RegionInfo(normalized).DisplayName;
        }
        catch (ArgumentException)
        {
            return normalized;
        }
    }
}
