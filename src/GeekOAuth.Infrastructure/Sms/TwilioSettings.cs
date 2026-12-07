using Microsoft.Extensions.Configuration;

namespace GeekOAuth.Infrastructure.Sms;

/// <summary>
/// The four Twilio values are all-or-nothing. None set means the phone feature is off; some set but not all is a
/// misconfiguration and stops the host at boot rather than failing on the first text.
/// </summary>
public sealed record TwilioSettings(string? AccountSid, string? AuthToken, string? VerifyServiceSid, string? AlertSender)
{
    public const string AccountSidKey = "TWILIO_ACCOUNT_SID";
    public const string AuthTokenKey = "TWILIO_AUTH_TOKEN";
    public const string VerifyServiceSidKey = "TWILIO_VERIFY_SERVICE_SID";
    public const string AlertSenderKey = "TWILIO_ALERT_SENDER";

    public bool IsConfigured =>
        !string.IsNullOrEmpty(AccountSid) && !string.IsNullOrEmpty(AuthToken)
        && !string.IsNullOrEmpty(VerifyServiceSid) && !string.IsNullOrEmpty(AlertSender);

    /// <summary>A Messaging Service SID ("MG…") is sent as MessagingServiceSid; anything else is a sending number.</summary>
    public bool AlertSenderIsMessagingService => AlertSender?.StartsWith("MG", StringComparison.Ordinal) == true;

    public static TwilioSettings FromConfiguration(IConfiguration configuration)
    {
        var settings = new TwilioSettings(
            Read(configuration, AccountSidKey),
            Read(configuration, AuthTokenKey),
            Read(configuration, VerifyServiceSidKey),
            Read(configuration, AlertSenderKey));

        var values = new (string Key, string? Value)[]
        {
            (AccountSidKey, settings.AccountSid),
            (AuthTokenKey, settings.AuthToken),
            (VerifyServiceSidKey, settings.VerifyServiceSid),
            (AlertSenderKey, settings.AlertSender),
        };

        var missing = values.Where(v => v.Value is null).Select(v => v.Key).ToList();
        if (missing.Count == values.Length) return settings;

        if (missing.Count > 0)
            throw new InvalidOperationException(
                $"Twilio is partly configured. Set all of {string.Join(", ", values.Select(v => v.Key))} or none; missing: {string.Join(", ", missing)}.");

        if (!settings.AccountSid!.StartsWith("AC", StringComparison.Ordinal))
            throw new InvalidOperationException($"{AccountSidKey} must start with \"AC\".");
        if (!settings.VerifyServiceSid!.StartsWith("VA", StringComparison.Ordinal))
            throw new InvalidOperationException($"{VerifyServiceSidKey} must start with \"VA\".");
        if (!settings.AlertSenderIsMessagingService && !GeekOAuth.Abstractions.Services.PhoneNumberFormat.TryNormalize(settings.AlertSender, out _))
            throw new InvalidOperationException($"{AlertSenderKey} must be a Messaging Service SID (\"MG…\") or an E.164 number such as +15550109999.");

        return settings;
    }

    private static string? Read(IConfiguration configuration, string key) =>
        string.IsNullOrWhiteSpace(configuration[key]) ? null : configuration[key]!.Trim();
}
