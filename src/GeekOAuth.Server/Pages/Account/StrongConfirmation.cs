using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Pages.Account;

public enum StrongConfirmationResult
{
    Confirmed,
    Rejected,
    LockedOut,
}

/// <summary>
/// The check that guards turning 2FA off and adding, changing or removing the phone number: the password, plus, when the
/// account has 2FA, a code: an emailed one for two-factor by email, or an authenticator or recovery code for an account
/// that set up an app. A failure counts toward the same
/// lockout as a failed sign-in, so a hijacked session cannot use these pages to guess either factor.
/// </summary>
public sealed class StrongConfirmation(
    UserManager<ApplicationUser> userManager,
    ISecurityAlertService alerts,
    EmailTwoFactor emailTwoFactor)
{
    public async Task<StrongConfirmationResult> ConfirmAsync(
        ApplicationUser user, string password, string? rawCode, CancellationToken cancellationToken = default)
    {
        if (await userManager.IsLockedOutAsync(user)) return StrongConfirmationResult.LockedOut;

        // The code is only checked once the password is right, so a wrong password never spends a recovery code.
        var confirmed = await userManager.CheckPasswordAsync(user, password);
        var spentRecoveryCode = false;

        if (confirmed && user.TwoFactorEnabled)
        {
            if (string.IsNullOrWhiteSpace(rawCode))
            {
                confirmed = false;
            }
            else
            {
                var code = TwoFactorCode.Parse(rawCode);
                if (!await emailTwoFactor.UsesAuthenticatorAppAsync(user))
                {
                    // Two-factor by email: the code came from "Email me a code".
                    confirmed = await userManager.VerifyTwoFactorTokenAsync(user, TokenOptions.DefaultEmailProvider, code.Digits);
                }
                else if (code.IsAuthenticatorCode)
                {
                    confirmed = await userManager.VerifyTwoFactorTokenAsync(
                        user, TokenOptions.DefaultAuthenticatorProvider, code.Digits);
                }
                else
                {
                    confirmed = (await userManager.RedeemTwoFactorRecoveryCodeAsync(user, code.Spaceless)).Succeeded;
                    spentRecoveryCode = confirmed;
                }
            }
        }

        if (!confirmed)
        {
            await userManager.AccessFailedAsync(user);
            return StrongConfirmationResult.Rejected;
        }

        await userManager.ResetAccessFailedCountAsync(user);
        if (spentRecoveryCode)
            await alerts.NotifyAsync(user, SecurityAlertKind.RecoveryCodeUsed, cancellationToken);

        return StrongConfirmationResult.Confirmed;
    }
}
