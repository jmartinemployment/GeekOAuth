namespace GeekOAuth.Abstractions.Services;

public interface ISmsSender
{
    /// <summary>False when no SMS provider is configured.</summary>
    bool IsConfigured { get; }

    /// <summary>Sends <paramref name="body"/> to <paramref name="e164Phone"/>. Throws <see cref="SmsDeliveryException"/> when the provider refuses.</summary>
    Task SendAsync(string e164Phone, string body, CancellationToken cancellationToken = default);
}
