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
    StrongConfirmation confirmation,
    ISecurityAlertService alerts,
    IAuditLogger audit,
    EmailTwoFactor emailTwoFactor) : PageModel
{
    // Where Identity keeps the authenticator key; see DapperUserStore.
    private const string AuthenticatorKeyProvider = "[AspNetUserStore]";
    private const string AuthenticatorKeyName = "AuthenticatorKey";

    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }
    public string? StatusMessage { get; private set; }
    public bool UsesEmailCode { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (!user.TwoFactorEnabled) return RedirectToPage("TwoFactorSettings");

        UsesEmailCode = await emailTwoFactor.UsesEmailCodeAsync(user);
        StatusMessage = TempData[EmailCodeModel.StatusTempDataKey] as string;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (!user.TwoFactorEnabled) return RedirectToPage("TwoFactorSettings");

        UsesEmailCode = await emailTwoFactor.UsesEmailCodeAsync(user);
        if (!ModelState.IsValid) return Page();

        switch (await confirmation.ConfirmAsync(user, Input.Password, Input.Code))
        {
            case StrongConfirmationResult.LockedOut:
                ErrorMessage = "Account locked. Try again later.";
                return Page();
            case StrongConfirmationResult.Rejected:
                ErrorMessage = "Invalid password or code.";
                return Page();
        }

        await userManager.SetTwoFactorEnabledAsync(user, false);
        await userManager.RemoveAuthenticationTokenAsync(user, AuthenticatorKeyProvider, AuthenticatorKeyName);
        await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 0);
        // Invalidates every "remember this device" cookie issued under the old secret.
        await userManager.UpdateSecurityStampAsync(user);

        audit.TwoFactorDisabled(user.Id, HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");
        await alerts.NotifyAsync(user, SecurityAlertKind.TwoFactorDisabled);
        TempData[TwoFactorSettingsModel.StatusTempDataKey] = "Two-factor authentication is now off.";
        return RedirectToPage("TwoFactorSettings");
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
