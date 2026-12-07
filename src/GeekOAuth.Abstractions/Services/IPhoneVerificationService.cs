namespace GeekOAuth.Abstractions.Services;

/// <summary>Proves that a person controls a phone number by texting it a one-time code.</summary>
public interface IPhoneVerificationService
{
    /// <summary>False when no SMS provider is configured; the phone pages refuse to start a verification.</summary>
    bool IsConfigured { get; }

    /// <summary>Texts a code to <paramref name="e164Phone"/>. Throws <see cref="SmsDeliveryException"/> when the provider refuses.</summary>
    Task StartAsync(string e164Phone, CancellationToken cancellationToken = default);

    /// <summary>
    /// True only when the provider approves <paramref name="code"/> for <paramref name="e164Phone"/>. False for a wrong,
    /// expired or exhausted code. Throws <see cref="SmsDeliveryException"/> when the provider itself fails.
    /// </summary>
    Task<bool> CheckAsync(string e164Phone, string code, CancellationToken cancellationToken = default);
}
