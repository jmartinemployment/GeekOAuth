using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

[Authorize]
[EnableRateLimiting("login-page")]
public class DisableAuthenticatorModel(
    UserManager<ApplicationUser> userManager,
    IAuditLogger audit) : PageModel
{
    // Where Identity keeps the authenticator key; see DapperUserStore.
    private const string AuthenticatorKeyProvider = "[AspNetUserStore]";
    private const string AuthenticatorKeyName = "AuthenticatorKey";

    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (!user.TwoFactorEnabled) return RedirectToPage("TwoFactorSettings");

        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (!user.TwoFactorEnabled) return RedirectToPage("TwoFactorSettings");

        if (!ModelState.IsValid) return Page();

        if (await userManager.IsLockedOutAsync(user))
        {
            ErrorMessage = "Account locked. Try again later.";
            return Page();
        }

        // The code is only checked once the password is right, so a wrong password never spends a recovery code.
        var confirmed = await userManager.CheckPasswordAsync(user, Input.Password)
                        && await CodeIsValidAsync(user, Input.Code);

        if (!confirmed)
        {
            // Counts toward the same lockout as a failed sign-in: a hijacked session must not become a guessing oracle.
            await userManager.AccessFailedAsync(user);
            ErrorMessage = "Invalid password or code.";
            return Page();
        }

        await userManager.ResetAccessFailedCountAsync(user);
        await userManager.SetTwoFactorEnabledAsync(user, false);
        await userManager.RemoveAuthenticationTokenAsync(user, AuthenticatorKeyProvider, AuthenticatorKeyName);
        await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 0);
        // Invalidates every "remember this device" cookie issued under the old secret.
        await userManager.UpdateSecurityStampAsync(user);

        audit.TwoFactorDisabled(user.Id, HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");
        TempData[TwoFactorSettingsModel.StatusTempDataKey] = "Two-factor authentication is now off.";
        return RedirectToPage("TwoFactorSettings");
    }

    private async Task<bool> CodeIsValidAsync(ApplicationUser user, string rawCode)
    {
        var code = TwoFactorCode.Parse(rawCode);
        if (code.IsAuthenticatorCode)
            return await userManager.VerifyTwoFactorTokenAsync(user, TokenOptions.DefaultAuthenticatorProvider, code.Digits);

        return (await userManager.RedeemTwoFactorRecoveryCodeAsync(user, code.Spaceless)).Succeeded;
    }

    public class InputModel
    {
        [Required, DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        // Up to 32 so a recovery code fits as well as a six-digit authenticator code.
        [Required, StringLength(32)]
        public string Code { get; set; } = string.Empty;
    }
}
