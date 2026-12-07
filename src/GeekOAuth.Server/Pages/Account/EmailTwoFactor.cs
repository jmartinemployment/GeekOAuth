using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using GeekOAuth.Application.Services;
using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Pages.Account;

public enum EmailCodeOutcome
{
    Sent,
    Unavailable,
    NoConfirmedEmail,
    TooMany,
}

public sealed record EmailCodeResult(EmailCodeOutcome Outcome, string Message)
{
    public bool Sent => Outcome == EmailCodeOutcome.Sent;
}

/// <summary>
/// Two-factor for every account: after the password, a six-digit code is emailed and typed in (Identity's email token, tied to
/// the security stamp, valid for a few minutes). Nobody turns it on; every account has it. An account that finished setting up
/// an authenticator app uses the app and its recovery codes instead, which this records with a marker, so a setup that was
/// started and left never changes how anyone signs in.
/// </summary>
public sealed class EmailTwoFactor(
    UserManager<ApplicationUser> userManager,
    IAuthEmailService email,
    EmailCodeThrottle throttle)
{
    /// <summary>False when this server cannot send email; then two-factor by email cannot be turned on.</summary>
    public bool IsAvailable => email.IsDeliveryAvailable;

    public const string MethodProvider = "[GeekOAuth]";
    public const string MethodName = "TwoFactorMethod";
    public const string AuthenticatorAppMethod = "authenticator-app";

    /// <summary>True once an account has finished setting up an authenticator app; its second step is then the app.</summary>
    public async Task<bool> UsesAuthenticatorAppAsync(ApplicationUser user) =>
        await userManager.GetAuthenticationTokenAsync(user, MethodProvider, MethodName) == AuthenticatorAppMethod;

    public async Task MarkAuthenticatorAppAsync(ApplicationUser user) =>
        await userManager.SetAuthenticationTokenAsync(user, MethodProvider, MethodName, AuthenticatorAppMethod);

    public async Task ClearAuthenticatorAppAsync(ApplicationUser user) =>
        await userManager.RemoveAuthenticationTokenAsync(user, MethodProvider, MethodName);

    /// <summary>True for an account whose two-factor is an emailed code.</summary>
    public async Task<bool> UsesEmailCodeAsync(ApplicationUser user) =>
        await userManager.GetTwoFactorEnabledAsync(user) && !await UsesAuthenticatorAppAsync(user);

    public async Task<EmailCodeResult> SendAsync(ApplicationUser user, CancellationToken cancellationToken = default)
    {
        if (!email.IsDeliveryAvailable)
            return new(EmailCodeOutcome.Unavailable, "Email can't be sent from this server right now, so no code was sent. Contact the administrator.");


        if (string.IsNullOrEmpty(user.Email) || !await userManager.IsEmailConfirmedAsync(user))
            return new(EmailCodeOutcome.NoConfirmedEmail, "Your account has no confirmed email address, so no code can be sent.");

        if (!throttle.TryAcquire(user.Id, out var retryAfter))
            return new(EmailCodeOutcome.TooMany, $"Too many codes requested. Try again in {Math.Max(1, (int)Math.Ceiling(retryAfter.TotalMinutes))} minute(s).");

        var code = await userManager.GenerateTwoFactorTokenAsync(user, TokenOptions.DefaultEmailProvider);
        await email.SendTwoFactorCodeAsync(user.Email, code, cancellationToken);
        return new(EmailCodeOutcome.Sent, $"We emailed a code to {MaskEmail(user.Email)}. It works for a few minutes.");
    }

    public Task<bool> VerifyAsync(ApplicationUser user, string rawCode) =>
        userManager.VerifyTwoFactorTokenAsync(user, TokenOptions.DefaultEmailProvider, TwoFactorCode.Parse(rawCode).Digits);

    /// <summary>"jane@example.com" as "j•••@example.com": enough to know which inbox, not enough to harvest.</summary>
    public static string MaskEmail(string address)
    {
        var at = address.IndexOf('@');
        return at <= 0 ? "your email" : $"{address[0]}•••{address[at..]}";
    }
}
