using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Serilog;

namespace GeekOAuth.Pages.Account;

/// <summary>
/// Step two: the code texted to the pending number. Only an approved code makes the number confirmed. The old number,
/// if there was one, is told it was replaced.
/// </summary>
[Authorize]
[EnableRateLimiting("login-page")]
public class ConfirmPhoneNumberModel(
    UserManager<ApplicationUser> userManager,
    IPhoneVerificationService verification,
    ISecurityAlertService alerts,
    PendingPhone pendingPhone) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }
    public string MaskedPendingNumber { get; private set; } = string.Empty;

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (await PendingFor(user) is not { } pending) return RedirectToPage("PhoneNumber");

        MaskedPendingNumber = PhoneNumberFormat.Mask(pending);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (await PendingFor(user) is not { } pending) return RedirectToPage("PhoneNumber");

        MaskedPendingNumber = PhoneNumberFormat.Mask(pending);
        if (!ModelState.IsValid) return Page();

        bool approved;
        try
        {
            approved = await verification.CheckAsync(pending, Input.Code.Trim(), HttpContext.RequestAborted);
        }
        catch (SmsDeliveryException ex)
        {
            Log.Error(ex, "Phone verification could not be checked for user {UserId}", user.Id);
            ErrorMessage = ex.UserMessage;
            return Page();
        }

        if (!approved)
        {
            ErrorMessage = "That code is wrong or has expired. Go back to request a new one.";
            return Page();
        }

        var previous = user.PhoneNumberConfirmed ? user.PhoneNumber : null;
        user.PhoneNumber = pending;
        user.PhoneNumberConfirmed = true;
        var result = await userManager.UpdateAsync(user);
        if (!result.Succeeded)
        {
            ErrorMessage = string.Join("; ", result.Errors.Select(e => e.Description));
            return Page();
        }

        TempData.Remove(PendingPhone.TempDataKey);
        if (!string.IsNullOrEmpty(previous) && previous != pending)
            await alerts.NotifyPhoneAsync(previous, SecurityAlertKind.PhoneNumberChanged, user.Id);

        TempData[PhoneNumberModel.StatusTempDataKey] = "Your phone number is confirmed.";
        return RedirectToPage("PhoneNumber");
    }

    // Peek, not read: the pending number has to survive a wrong code so the person can try again. It opens only for the
    // account that asked for it (see PendingPhone).
    private async Task<string?> PendingFor(ApplicationUser user) =>
        pendingPhone.Open(TempData.Peek(PendingPhone.TempDataKey) as string, user.Id, await userManager.GetSecurityStampAsync(user));

    public class InputModel
    {
        [Required, StringLength(10, MinimumLength = 4), RegularExpression("^[0-9]+$", ErrorMessage = "Enter the digits from the text.")]
        public string Code { get; set; } = string.Empty;
    }
}
