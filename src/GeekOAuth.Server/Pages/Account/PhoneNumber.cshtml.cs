using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using GeekOAuth.Application.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Serilog;

namespace GeekOAuth.Pages.Account;

/// <summary>
/// Step one of adding or changing the phone number: confirm with the password (and a 2FA code when the account has 2FA),
/// then text a code to the new number. The number is only saved by <see cref="ConfirmPhoneNumberModel"/>.
/// </summary>
[Authorize]
[EnableRateLimiting("login-page")]
public class PhoneNumberModel(
    UserManager<ApplicationUser> userManager,
    StrongConfirmation confirmation,
    IPhoneVerificationService verification,
    PhoneVerificationThrottle throttle,
    PendingPhone pendingPhone,
    EmailTwoFactor emailTwoFactor) : PageModel
{
    public const string StatusTempDataKey = "PhoneStatus";

    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }
    public string? StatusMessage { get; private set; }
    public string? MaskedCurrentNumber { get; private set; }
    public bool RequiresCode { get; private set; }
    public bool UsesEmailCode { get; private set; }
    public string? EmailCodeStatus { get; private set; }
    public bool Available => verification.IsConfigured;

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");

        Load(user);
        UsesEmailCode = await emailTwoFactor.UsesEmailCodeAsync(user);
        EmailCodeStatus = TempData[EmailCodeModel.StatusTempDataKey] as string;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        Load(user);
        UsesEmailCode = await emailTwoFactor.UsesEmailCodeAsync(user);

        if (!verification.IsConfigured)
        {
            ErrorMessage = "Phone verification is unavailable because text messaging is not configured. Contact the administrator.";
            return Page();
        }

        if (!ModelState.IsValid) return Page();

        if (!PhoneNumberFormat.TryNormalize(Input.Phone, out var e164))
        {
            ModelState.AddModelError("Input.Phone", "Enter the number with its country code, like +1 555 010 9999.");
            return Page();
        }

        if (user.PhoneNumberConfirmed && user.PhoneNumber == e164)
        {
            ModelState.AddModelError("Input.Phone", "That number is already confirmed on your account.");
            return Page();
        }

        var clientAddress = HttpContext.Connection.RemoteIpAddress?.ToString();

        // Checked before the confirmation too, so a recovery code is never spent on a send that the cap would refuse.
        if (!throttle.WouldAllow(user.Id, clientAddress, out var wait))
        {
            ErrorMessage = TooMany(wait);
            return Page();
        }

        switch (await confirmation.ConfirmAsync(user, Input.Password, Input.Code))
        {
            case StrongConfirmationResult.LockedOut:
                ErrorMessage = "Account locked. Try again later.";
                return Page();
            case StrongConfirmationResult.Rejected:
                ErrorMessage = RequiresCode ? "Invalid password or code." : "Invalid password.";
                return Page();
        }

        // After the confirmation, so a failed password never uses up one of the account's few texts.
        if (!throttle.TryAcquire(user.Id, clientAddress, out var retryAfter))
        {
            ErrorMessage = TooMany(retryAfter);
            return Page();
        }

        try
        {
            await verification.StartAsync(e164, HttpContext.RequestAborted);
        }
        catch (SmsDeliveryException ex)
        {
            Log.Error(ex, "Phone verification could not be started for user {UserId}", user.Id);
            ErrorMessage = ex.UserMessage;
            return Page();
        }

        TempData[PendingPhone.TempDataKey] = pendingPhone.Seal(user.Id, await userManager.GetSecurityStampAsync(user), e164);
        return RedirectToPage("ConfirmPhoneNumber");
    }

    private static string TooMany(TimeSpan retryAfter) =>
        $"Too many codes requested. Try again in {Math.Max(1, (int)Math.Ceiling(retryAfter.TotalMinutes))} minute(s).";

    private void Load(ApplicationUser user)
    {
        RequiresCode = user.TwoFactorEnabled;
        MaskedCurrentNumber = user.PhoneNumberConfirmed && !string.IsNullOrEmpty(user.PhoneNumber)
            ? PhoneNumberFormat.Mask(user.PhoneNumber)
            : null;
        StatusMessage = TempData[StatusTempDataKey] as string;
    }

    public class InputModel
    {
        [Required, StringLength(32)]
        public string Phone { get; set; } = string.Empty;

        [Required, DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        // Required when the account has 2FA; the check is StrongConfirmation's.
        [StringLength(32)]
        public string? Code { get; set; }
    }
}
