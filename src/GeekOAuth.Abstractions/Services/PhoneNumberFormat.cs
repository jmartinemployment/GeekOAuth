namespace GeekOAuth.Abstractions.Services;

public static class PhoneNumberFormat
{
    /// <summary>
    /// Accepts an international number typed the way people type it ("+1 (555) 010-9999") and returns E.164
    /// ("+15550109999"). Requires the leading "+" and country code, 8 to 15 digits, first digit not zero.
    /// </summary>
    public static bool TryNormalize(string? raw, out string e164)
    {
        e164 = string.Empty;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        var trimmed = raw.Trim();
        if (trimmed[0] != '+') return false;

        var digits = new System.Text.StringBuilder();
        foreach (var c in trimmed.AsSpan(1))
        {
            if (char.IsAsciiDigit(c)) digits.Append(c);
            else if (c is not (' ' or '-' or '(' or ')' or '.')) return false;
        }

        if (digits.Length is < 8 or > 15 || digits[0] == '0') return false;

        e164 = "+" + digits;
        return true;
    }

    /// <summary>
    /// As <see cref="TryNormalize(string?, out string)"/>, but a number typed without "+" is read in the default country:
    /// with "1", "555 010 9999" and "1 555 010 9999" both become "+15550109999". A number with "+" keeps its own country.
    /// </summary>
    public static bool TryNormalize(string? raw, string defaultCountryCode, out string e164)
    {
        e164 = string.Empty;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        var trimmed = raw.Trim();
        if (trimmed[0] == '+') return TryNormalize(trimmed, out e164);

        var digits = new System.Text.StringBuilder();
        foreach (var c in trimmed)
        {
            if (char.IsAsciiDigit(c)) digits.Append(c);
            else if (c is not (' ' or '-' or '(' or ')' or '.')) return false;
        }

        var national = digits.ToString();
        if (national.StartsWith(defaultCountryCode, StringComparison.Ordinal) && national.Length == defaultCountryCode.Length + 10)
            national = national[defaultCountryCode.Length..];
        if (national.Length != 10) return false;
        return TryNormalize("+" + defaultCountryCode + national, out e164);
    }

    /// <summary>"+15550109999" becomes "+•••••••••99": enough to recognise the number, not enough to read it.</summary>
    public static string Mask(string e164) =>
        e164.Length <= 3 ? e164 : "+" + new string('•', e164.Length - 3) + e164[^2..];
}
