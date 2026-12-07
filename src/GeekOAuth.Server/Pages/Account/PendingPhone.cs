using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace GeekOAuth.Pages.Account;

/// <summary>
/// The number waiting for its texted code, sealed for one account. TempData only carries it: the account's user id and
/// security stamp are sealed in with it, it lapses with Twilio's code (ten minutes), and it opens only for the account that
/// asked while that account is unchanged. A sealed value taken from one session and posted with another opens nothing, so a
/// stolen session cannot move a victim's alert phone to a number the attacker confirmed on their own account.
/// </summary>
public sealed class PendingPhone(IDataProtectionProvider protection, TimeProvider clock)
{
    public const string TempDataKey = "PendingPhone";

    /// <summary>How long a Twilio Verify code lasts, and so how long the number waits for it.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private readonly IDataProtector _protector = protection.CreateProtector("GeekOAuth.Account.PendingPhone.v1");

    public string Seal(string userId, string securityStamp, string e164) =>
        _protector.Protect(JsonSerializer.Serialize(new Sealed(userId, securityStamp, e164, clock.GetUtcNow().Add(Lifetime))));

    /// <summary>The number, or null when the value is missing, altered, expired, or sealed for another account or an older stamp.</summary>
    public string? Open(string? sealedValue, string userId, string securityStamp)
    {
        if (string.IsNullOrEmpty(sealedValue)) return null;

        Sealed? value;
        try
        {
            value = JsonSerializer.Deserialize<Sealed>(_protector.Unprotect(sealedValue));
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return null;
        }

        if (value is null || value.UserId != userId || value.Stamp != securityStamp) return null;
        return value.ExpiresAt > clock.GetUtcNow() ? value.Phone : null;
    }

    private sealed record Sealed(string UserId, string Stamp, string Phone, DateTimeOffset ExpiresAt);
}
