using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

/// <summary>
/// Turns on two-factor by email: a code is emailed, and typing it in turns two-factor on. Proving the inbox receives codes
/// before anything changes means nobody is locked out by an address that cannot be reached, and a stolen session cannot turn
/// it on (the code goes to the owner's inbox). Any authenticator key left from an abandoned app setup is removed, so the
/// account's second step is the email code.
/// </summary>
[Authorize]
[EnableRateLimiting("login-page")]
public class EnableEmailTwoFactorModel(UserManager<ApplicationUser> userManager, EmailTwoFactor emailTwoFactor) : PageModel
{
    // Where Identity keeps the authenticator key; see DapperUserStore.
    private const string AuthenticatorKeyProvider = "[AspNetUserStore]";
    private const string AuthenticatorKeyName = "AuthenticatorKey";

    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }
    public string? StatusMessage { get; private set; }
    public bool Available { get; private set; }
    public bool CodeSent { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (user.TwoFactorEnabled) return RedirectToPage("TwoFactorSettings");

        Available = emailTwoFactor.IsAvailable;
        return Page();
    }

    /// <summary>Emails the code that will turn two-factor on.</summary>
    public async Task<IActionResult> OnPostSendAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (user.TwoFactorEnabled) return RedirectToPage("TwoFactorSettings");

        Available = emailTwoFactor.IsAvailable;
        var sent = await emailTwoFactor.SendAsync(user, HttpContext.RequestAborted);
        CodeSent = sent.Sent;
        if (sent.Sent) StatusMessage = sent.Message;
        else ErrorMessage = sent.Message;
        ModelState.Clear();
        return Page();
    }

    /// <summary>The emailed code turns two-factor on.</summary>
    public async Task<IActionResult> OnPostConfirmAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (user.TwoFactorEnabled) return RedirectToPage("TwoFactorSettings");

        Available = emailTwoFactor.IsAvailable;
        CodeSent = true;
        if (!ModelState.IsValid) return Page();

        if (await userManager.IsLockedOutAsync(user))
        {
            ErrorMessage = "Account locked. Try again later.";
            return Page();
        }

        if (!await emailTwoFactor.VerifyAsync(user, Input.Code))
        {
            // Counts toward the sign-in lockout, so the page cannot be used to guess codes.
            await userManager.AccessFailedAsync(user);
            ErrorMessage = "That code is wrong or has expired. Email yourself a new one.";
            return Page();
        }

        await userManager.ResetAccessFailedCountAsync(user);
        await userManager.RemoveAuthenticationTokenAsync(user, AuthenticatorKeyProvider, AuthenticatorKeyName);
        await userManager.SetTwoFactorEnabledAsync(user, true);
        TempData[TwoFactorSettingsModel.StatusTempDataKey] = "Two-factor is on. We'll email you a code each time you sign in.";
        return RedirectToPage("TwoFactorSettings");
    }

    public class InputModel
    {
        [Required, StringLength(16)]
        public string Code { get; set; } = string.Empty;
    }
}
