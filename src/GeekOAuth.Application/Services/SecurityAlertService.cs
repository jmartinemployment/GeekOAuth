using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using Serilog;

namespace GeekOAuth.Application.Services;

public sealed class SecurityAlertService(ISmsSender sms) : ISecurityAlertService
{
    public Task NotifyAsync(ApplicationUser user, SecurityAlertKind kind, CancellationToken cancellationToken = default) =>
        user.PhoneNumberConfirmed && !string.IsNullOrEmpty(user.PhoneNumber)
            ? NotifyPhoneAsync(user.PhoneNumber, kind, user.Id, cancellationToken)
            : Task.CompletedTask;

    public async Task NotifyPhoneAsync(string e164Phone, SecurityAlertKind kind, string userId, CancellationToken cancellationToken = default)
    {
        if (!sms.IsConfigured)
        {
            Log.Error("Security alert {Kind} for user {UserId} was not sent: the SMS provider is not configured", kind, userId);
            return;
        }

        try
        {
            await sms.SendAsync(e164Phone, MessageFor(kind), cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Contained, not swallowed: the action being reported has already happened and must not fail because
            // a text did not go out, but the operator sees it as an error.
            Log.Error(ex, "Security alert {Kind} for user {UserId} could not be sent", kind, userId);
        }
    }

    public static string MessageFor(SecurityAlertKind kind) => kind switch
    {
        SecurityAlertKind.AuthenticatorAppRemoved =>
            "Geek Auth: the authenticator app was removed from your account; sign-in codes now go to your email. If this wasn't you, reset your password now.",
        SecurityAlertKind.PasswordChanged =>
            "Geek Auth: your password was changed. If this wasn't you, reset your password now.",
        SecurityAlertKind.RecoveryCodeUsed =>
            "Geek Auth: a recovery code was used to sign in to your account. If this wasn't you, reset your password now.",
        SecurityAlertKind.PhoneNumberChanged =>
            "Geek Auth: the phone number on your account was changed or removed. If this wasn't you, reset your password now.",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "No message is defined for this alert."),
    };
}
