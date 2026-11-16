namespace GeekOAuth.Pages.Account;

/// <summary>
/// A code typed into a two-factor field. An authenticator code is exactly six digits once spaces and hyphens are
/// dropped (so a pasted "123 456" or "123-456" works); a recovery code is longer, so the two never overlap and
/// the input's shape alone decides which one is being checked.
/// </summary>
internal readonly record struct TwoFactorCode(string Spaceless, string Digits)
{
    /// <summary>Spaces removed, hyphens kept: the form Identity expects for a recovery code.</summary>
    public static TwoFactorCode Parse(string raw)
    {
        var spaceless = raw.Replace(" ", string.Empty);
        return new TwoFactorCode(spaceless, spaceless.Replace("-", string.Empty));
    }

    public bool IsAuthenticatorCode => Digits.Length == 6 && Digits.All(char.IsAsciiDigit);
}
