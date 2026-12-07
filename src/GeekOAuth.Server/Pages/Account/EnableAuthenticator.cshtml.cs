using System.ComponentModel.DataAnnotations;
using System.Text;
using System.Text.Encodings.Web;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Server.Infrastructure;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

[Authorize]
[EnableRateLimiting("login-page")]
public class EnableAuthenticatorModel(
    UserManager<ApplicationUser> userManager,
    StrongConfirmation confirmation,
    EmailTwoFactor emailTwoFactor) : PageModel
{
    public const string StatusTempDataKey = "AuthenticatorStatus";

    /// <summary>True when this account already uses the app; the page then offers going back to emailed codes.</summary>
    public bool UsesApp { get; private set; }
    public int RecoveryCodesLeft { get; private set; }
    public string? StatusMessage { get; private set; }

    /// <summary>True when confirming needs an emailed code as well as the password (every account with two-factor by email).</summary>
    public bool NeedsEmailCode { get; private set; }

    public string SharedKey { get; private set; } = string.Empty;
    public string AuthenticatorUri { get; private set; } = string.Empty;
    public string QrCodeDataUri { get; private set; } = string.Empty;
    public string[] RecoveryCodes { get; private set; } = [];
    public bool CodesGenerated { get; private set; }

    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");

        StatusMessage = TempData[StatusTempDataKey] as string ?? TempData[EmailCodeModel.StatusTempDataKey] as string;

        // Once the app is on, its secret is never shown again and its recovery codes are never regenerated here; doing either
        // takes going back to emailed codes first, which asks for the password and an app or recovery code.
        if (await emailTwoFactor.UsesAuthenticatorAppAsync(user))
        {
            UsesApp = true;
            RecoveryCodesLeft = await userManager.CountRecoveryCodesAsync(user);
            return Page();
        }

        NeedsEmailCode = user.TwoFactorEnabled;
        await LoadSharedKeyAndQrCodeUriAsync(user);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (await emailTwoFactor.UsesAuthenticatorAppAsync(user)) return RedirectToPage("EnableAuthenticator");
        NeedsEmailCode = user.TwoFactorEnabled;

        if (!ModelState.IsValid)
        {
            await LoadSharedKeyAndQrCodeUriAsync(user);
            return Page();
        }

        // The password first: a stolen session must not be able to enroll its own authenticator and lock the owner out. A wrong
        // password counts toward the sign-in lockout (StrongConfirmation).
        switch (await confirmation.ConfirmAsync(user, Input.Password, Input.EmailCode))
        {
            case StrongConfirmationResult.LockedOut:
                ErrorMessage = "Account locked. Try again later.";
                await LoadSharedKeyAndQrCodeUriAsync(user);
                return Page();
            case StrongConfirmationResult.Rejected:
                ErrorMessage = NeedsEmailCode ? "Invalid password or emailed code." : "Invalid password.";
                await LoadSharedKeyAndQrCodeUriAsync(user);
                return Page();
        }

        var code = Input.Code.Replace(" ", string.Empty).Replace("-", string.Empty);
        var isValid = await userManager.VerifyTwoFactorTokenAsync(
            user,
            TokenOptions.DefaultAuthenticatorProvider,
            code);

        if (!isValid)
        {
            ErrorMessage = "Invalid verification code.";
            await LoadSharedKeyAndQrCodeUriAsync(user);
            return Page();
        }

        await userManager.SetTwoFactorEnabledAsync(user, true);
        await emailTwoFactor.MarkAuthenticatorAppAsync(user);
        RecoveryCodes = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10)).ToArray();
        CodesGenerated = true;
        return Page();
    }

    private async Task LoadSharedKeyAndQrCodeUriAsync(ApplicationUser user)
    {
        var unformattedKey = await userManager.GetAuthenticatorKeyAsync(user);
        if (string.IsNullOrEmpty(unformattedKey))
        {
            await userManager.ResetAuthenticatorKeyAsync(user);
            unformattedKey = await userManager.GetAuthenticatorKeyAsync(user);
        }

        SharedKey = FormatKey(unformattedKey!);
        AuthenticatorUri = GenerateQrCodeUri(user.Email!, unformattedKey!);
        QrCodeDataUri = QrCodeImage.ToSvgDataUri(AuthenticatorUri);
    }

    private static string FormatKey(string unformattedKey)
    {
        var result = new StringBuilder();
        var currentPosition = 0;
        while (currentPosition + 4 < unformattedKey.Length)
        {
            result.Append(unformattedKey.AsSpan(currentPosition, 4)).Append(' ');
            currentPosition += 4;
        }
        if (currentPosition < unformattedKey.Length)
            result.Append(unformattedKey.AsSpan(currentPosition));
        return result.ToString().ToLowerInvariant();
    }

    private string GenerateQrCodeUri(string email, string unformattedKey)
    {
        const string issuer = "GeekOAuth";
        return $"otpauth://totp/{UrlEncoder.Default.Encode(issuer)}:{UrlEncoder.Default.Encode(email)}?secret={unformattedKey}&issuer={UrlEncoder.Default.Encode(issuer)}&digits=6";
    }

    public class InputModel
    {
        // Up to 16 so a code pasted as "123 456" is normalised by the server rather than rejected.
        [Required, StringLength(16)]
        public string Code { get; set; } = string.Empty;

        [Required, DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        // The code emailed with "Email me a code"; StrongConfirmation requires it for an account with two-factor by email.
        [StringLength(16)]
        public string? EmailCode { get; set; }
    }
}
