namespace GeekOAuth.Abstractions.Services;

/// <summary>The SMS provider refused or failed a request.</summary>
/// <param name="userMessage">Safe to show to the person using the page; carries no provider detail and no phone number.</param>
/// <param name="detail">For the operator's log only.</param>
public sealed class SmsDeliveryException(string userMessage, string detail, int? httpStatus = null, int? providerCode = null)
    : Exception(detail)
{
    public string UserMessage { get; } = userMessage;
    public int? HttpStatus { get; } = httpStatus;
    public int? ProviderCode { get; } = providerCode;
}
