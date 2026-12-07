using GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

[Authorize]
[EnableRateLimiting("login-page")]
public class TwoFactorSettingsModel(UserManager<ApplicationUser> userManager, EmailTwoFactor emailTwoFactor) : PageModel
{
    public const string StatusTempDataKey = "TwoFactorStatus";

    public bool TwoFactorEnabled { get; private set; }
    public bool UsesApp { get; private set; }
    public bool EmailAvailable { get; private set; }
    public string MaskedEmail { get; private set; } = string.Empty;
    public int RecoveryCodesLeft { get; private set; }
    public string? StatusMessage { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");

        TwoFactorEnabled = await userManager.GetTwoFactorEnabledAsync(user);
        UsesApp = await emailTwoFactor.UsesAuthenticatorAppAsync(user);
        EmailAvailable = emailTwoFactor.IsAvailable;
        MaskedEmail = EmailTwoFactor.MaskEmail(user.Email ?? string.Empty);
        RecoveryCodesLeft = await userManager.CountRecoveryCodesAsync(user);
        StatusMessage = TempData[StatusTempDataKey] as string;
        return Page();
    }
}
