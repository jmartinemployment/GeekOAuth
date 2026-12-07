using GeekOAuth.Abstractions.Models;

namespace GeekOAuth.Abstractions.Services;

public enum SecurityAlertKind
{
    AuthenticatorAppRemoved,
    PasswordChanged,
    RecoveryCodeUsed,
    PhoneNumberChanged,
}

/// <summary>
/// Texts a person's confirmed phone about a change to their account's security. An alert never blocks or fails the
/// action it reports: a delivery failure is logged as an error and the action still completes.
/// </summary>
public interface ISecurityAlertService
{
    /// <summary>Alerts the user's confirmed phone. Does nothing when the user has none.</summary>
    Task NotifyAsync(ApplicationUser user, SecurityAlertKind kind, CancellationToken cancellationToken = default);

    /// <summary>Alerts a specific number, used to tell the old number that it was replaced or removed.</summary>
    Task NotifyPhoneAsync(string e164Phone, SecurityAlertKind kind, string userId, CancellationToken cancellationToken = default);
}
