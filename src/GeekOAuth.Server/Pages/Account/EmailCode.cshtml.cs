using GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

/// <summary>
/// "Email me a code" on the pages that ask for the password and a code (turning two-factor off, changing or removing the
/// phone number), for an account whose two-factor is by email. It sends the code and goes back to the page that asked,
/// which only ever is one of those pages.
/// </summary>
[Authorize]
[EnableRateLimiting("login-page")]
public class EmailCodeModel(UserManager<ApplicationUser> userManager, EmailTwoFactor emailTwoFactor) : PageModel
{
    public const string StatusTempDataKey = "EmailCodeStatus";

    private static readonly HashSet<string> ReturnPages = new(StringComparer.Ordinal)
    {
        "EnableAuthenticator",
        "PhoneNumber",
        "RemovePhoneNumber",
    };

    public IActionResult OnGet() => RedirectToPage("EnableAuthenticator");

    public async Task<IActionResult> OnPostAsync(string? returnPage)
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");

        var back = returnPage is not null && ReturnPages.Contains(returnPage) ? returnPage : "EnableAuthenticator";
        if (!await emailTwoFactor.UsesEmailCodeAsync(user)) return RedirectToPage(back);

        var sent = await emailTwoFactor.SendAsync(user, HttpContext.RequestAborted);
        TempData[StatusTempDataKey] = sent.Message;
        return RedirectToPage(back);
    }
}
