using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Serilog;

namespace GeekOAuth.Pages.Account;

[EnableRateLimiting("login-page")]
public class RegisterModel(IUserAccountService accounts) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();

    /// <summary>The authorize request an app sent the person here from; kept so they land back in that app after they sign in.</summary>
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }
    public string? ErrorMessage { get; set; }
    public bool RegistrationSent { get; private set; }
    public bool AutoConfirmed { get; private set; }

    public void OnGet() => KeepOnlyAuthorizeReturnUrl();

    public async Task<IActionResult> OnPostAsync()
    {
        KeepOnlyAuthorizeReturnUrl();
        if (!ModelState.IsValid) return Page();

        // A number without "+" is read as US/Canada; one with "+" keeps its own country code.
        if (!PhoneNumberFormat.TryNormalize(Input.Phone, "1", out var phone))
        {
            ModelState.AddModelError("Input.Phone", "Enter a phone number like 555 010 9999, or with its country code, like +44 20 7946 0958.");
            return Page();
        }

        var profile = new RegistrationProfile(Input.FirstName, Input.LastName, phone, Input.Company);
        var result = await accounts.RegisterAsync(Input.Email, Input.Password, ReturnUrl, profile);
        if (!result.Succeeded)
        {
            ErrorMessage = result.Error ?? "Registration failed.";
            return Page();
        }

        RegistrationSent = true;
        AutoConfirmed = result.AutoConfirmed;
        return Page();
    }

    private void KeepOnlyAuthorizeReturnUrl()
    {
        if (string.IsNullOrEmpty(ReturnUrl) || AuthorizeReturnUrl.IsValid(ReturnUrl)) return;
        Log.Warning("Register ignored a ReturnUrl that is not an authorize request. Len={Len}", ReturnUrl.Length);
        ReturnUrl = null;
    }

    public class InputModel
    {
        [Required(ErrorMessage = "Enter your first name."), StringLength(100)]
        public string FirstName { get; set; } = string.Empty;

        [Required(ErrorMessage = "Enter your last name."), StringLength(100)]
        public string LastName { get; set; } = string.Empty;

        [Required(ErrorMessage = "Enter your phone number."), StringLength(32)]
        public string Phone { get; set; } = string.Empty;

        [StringLength(200)]
        public string? Company { get; set; }

        [Required, EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), MinLength(8)]
        public string Password { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), Compare(nameof(Password))]
        public string ConfirmPassword { get; set; } = string.Empty;
    }
}
