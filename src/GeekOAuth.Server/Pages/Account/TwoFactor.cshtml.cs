using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace GeekOAuth.Pages.Account;

[EnableRateLimiting("login-page")]
public class TwoFactorModel(
    SignInManager<ApplicationUser> signInManager,
    ISecurityAlertService alerts,
    IAuditLogger audit,
    EmailTwoFactor emailTwoFactor) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();
    [BindProperty] public string? ReturnUrl { get; set; }
    // "Keep me signed in" from the password step; the 2FA step issues the cookie, so it has to carry the choice.
    [BindProperty] public bool RememberMe { get; set; }
    public string? ErrorMessage { get; set; }
    public string? StatusMessage { get; private set; }

    /// <summary>True when this account's second step is an authenticator app; otherwise the code is emailed.</summary>
    public bool UsesApp { get; private set; }

    public async Task<IActionResult> OnGetAsync(string? returnUrl = null, bool rememberMe = false)
    {
        var user = await signInManager.GetTwoFactorAuthenticationUserAsync();
        if (user is null) return RedirectToPage("Login");

        ReturnUrl = returnUrl;
        RememberMe = rememberMe;
        UsesApp = await emailTwoFactor.UsesAuthenticatorAppAsync(user);
        if (!UsesApp) await SendCodeAsync(user);
        return Page();
    }

    /// <summary>"Email me a new code".</summary>
    public async Task<IActionResult> OnPostResendAsync()
    {
        var user = await signInManager.GetTwoFactorAuthenticationUserAsync();
        if (user is null) return RedirectToPage("Login");

        UsesApp = await emailTwoFactor.UsesAuthenticatorAppAsync(user);
        if (!UsesApp) await SendCodeAsync(user);
        ModelState.Clear();
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await signInManager.GetTwoFactorAuthenticationUserAsync();
        if (user is null) return RedirectToPage("Login");
        UsesApp = await emailTwoFactor.UsesAuthenticatorAppAsync(user);

        if (!ModelState.IsValid) return Page();

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        // The input's shape picks the path (see TwoFactorCode); a failed attempt never falls through to the other.
        var code = TwoFactorCode.Parse(Input.Code);

        if (!UsesApp)
        {
            var emailed = await signInManager.TwoFactorSignInAsync(
                TokenOptions.DefaultEmailProvider, code.Digits, isPersistent: RememberMe, rememberClient: Input.RememberDevice);
            if (emailed.Succeeded)
            {
                audit.TwoFactorSuccess(user.Id, ip);
                return LocalRedirect(ReturnUrl ?? Url.Content("~/"));
            }

            audit.TwoFactorFailure(user.Id, ip);
            ErrorMessage = emailed.IsLockedOut ? "Account locked. Try again later." : "That code is wrong or has expired. Email yourself a new one.";
            return Page();
        }

        var result = code.IsAuthenticatorCode
            ? await signInManager.TwoFactorAuthenticatorSignInAsync(
                code.Digits, isPersistent: RememberMe, rememberClient: Input.RememberDevice)
            : await signInManager.TwoFactorRecoveryCodeSignInAsync(code.Spaceless);

        if (result.Succeeded)
        {
            audit.TwoFactorSuccess(user.Id, ip);
            if (!code.IsAuthenticatorCode)
                await alerts.NotifyAsync(user, SecurityAlertKind.RecoveryCodeUsed);
            return LocalRedirect(ReturnUrl ?? Url.Content("~/"));
        }

        audit.TwoFactorFailure(user.Id, ip);
        ErrorMessage = "Invalid authenticator or recovery code.";
        return Page();
    }

    private async Task SendCodeAsync(ApplicationUser user)
    {
        var sent = await emailTwoFactor.SendAsync(user, HttpContext.RequestAborted);
        if (sent.Sent) StatusMessage = sent.Message;
        else ErrorMessage = sent.Message;
    }

    public class InputModel
    {
        // Up to 32 so a pasted "123 456" or an Identity recovery code is not truncated or rejected before the server normalises it.
        [Required, StringLength(32)]
        public string Code { get; set; } = string.Empty;

        public bool RememberDevice { get; set; }
    }
}
