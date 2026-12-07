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
public class RemovePhoneNumberModel(
    UserManager<ApplicationUser> userManager,
    StrongConfirmation confirmation,
    ISecurityAlertService alerts,
    EmailTwoFactor emailTwoFactor) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }
    public bool RequiresCode { get; private set; }
    public bool UsesEmailCode { get; private set; }
    public string? EmailCodeStatus { get; private set; }
    public string MaskedNumber { get; private set; } = string.Empty;

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (!Load(user)) return RedirectToPage("PhoneNumber");

        UsesEmailCode = await emailTwoFactor.UsesEmailCodeAsync(user);
        EmailCodeStatus = TempData[EmailCodeModel.StatusTempDataKey] as string;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");
        if (!Load(user)) return RedirectToPage("PhoneNumber");

        UsesEmailCode = await emailTwoFactor.UsesEmailCodeAsync(user);
        if (!ModelState.IsValid) return Page();

        switch (await confirmation.ConfirmAsync(user, Input.Password, Input.Code))
        {
            case StrongConfirmationResult.LockedOut:
                ErrorMessage = "Account locked. Try again later.";
                return Page();
            case StrongConfirmationResult.Rejected:
                ErrorMessage = RequiresCode ? "Invalid password or code." : "Invalid password.";
                return Page();
        }

        var removed = user.PhoneNumber!;
        user.PhoneNumber = null;
        user.PhoneNumberConfirmed = false;
        var result = await userManager.UpdateAsync(user);
        if (!result.Succeeded)
        {
            ErrorMessage = string.Join("; ", result.Errors.Select(e => e.Description));
            return Page();
        }

        await alerts.NotifyPhoneAsync(removed, SecurityAlertKind.PhoneNumberChanged, user.Id);
        TempData[PhoneNumberModel.StatusTempDataKey] = "Your phone number was removed.";
        return RedirectToPage("PhoneNumber");
    }

    private bool Load(ApplicationUser user)
    {
        RequiresCode = user.TwoFactorEnabled;
        if (string.IsNullOrEmpty(user.PhoneNumber)) return false;

        MaskedNumber = PhoneNumberFormat.Mask(user.PhoneNumber);
        return true;
    }

    public class InputModel
    {
        [Required, DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [StringLength(32)]
        public string? Code { get; set; }
    }
}
