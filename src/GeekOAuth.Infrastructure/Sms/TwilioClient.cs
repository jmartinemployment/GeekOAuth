using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using GeekOAuth.Abstractions.Services;

namespace GeekOAuth.Infrastructure.Sms;

/// <summary>
/// Twilio over its REST API. Verify sends and checks the confirmation code; alerts go out through Programmable
/// Messaging, because Verify can only send verification codes. Phone numbers are never written to logs or exception text.
/// </summary>
public sealed class TwilioClient(HttpClient http, TwilioSettings settings) : IPhoneVerificationService, ISmsSender
{
    private const string GenericFailure = "We couldn't send a text message right now. Try again later.";

    public bool IsConfigured => settings.IsConfigured;

    public async Task StartAsync(string e164Phone, CancellationToken cancellationToken = default)
    {
        EnsureConfigured();
        using var response = await PostAsync(
            $"https://verify.twilio.com/v2/Services/{settings.VerifyServiceSid}/Verifications",
            [("To", e164Phone), ("Channel", "sms")],
            cancellationToken);

        if (!response.IsSuccessStatusCode)
            throw await FailureAsync(response, "start a verification", cancellationToken);
    }

    public async Task<bool> CheckAsync(string e164Phone, string code, CancellationToken cancellationToken = default)
    {
        EnsureConfigured();
        using var response = await PostAsync(
            $"https://verify.twilio.com/v2/Services/{settings.VerifyServiceSid}/VerificationCheck",
            [("To", e164Phone), ("Code", code)],
            cancellationToken);

        // Twilio answers 404 once a verification has expired, been approved already, or used up its attempts.
        if (response.StatusCode == HttpStatusCode.NotFound) return false;

        if (!response.IsSuccessStatusCode)
            throw await FailureAsync(response, "check a verification", cancellationToken);

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
        return document.RootElement.TryGetProperty("status", out var status) && status.GetString() == "approved";
    }

    public async Task SendAsync(string e164Phone, string body, CancellationToken cancellationToken = default)
    {
        EnsureConfigured();
        var sender = settings.AlertSenderIsMessagingService
            ? ("MessagingServiceSid", settings.AlertSender!)
            : ("From", settings.AlertSender!);

        using var response = await PostAsync(
            $"https://api.twilio.com/2010-04-01/Accounts/{settings.AccountSid}/Messages.json",
            [("To", e164Phone), ("Body", body), sender],
            cancellationToken);

        if (!response.IsSuccessStatusCode)
            throw await FailureAsync(response, "send a message", cancellationToken);
    }

    private void EnsureConfigured()
    {
        if (!settings.IsConfigured)
            throw new InvalidOperationException("Twilio is not configured; callers must check IsConfigured first.");
    }

    private Task<HttpResponseMessage> PostAsync(string url, IEnumerable<(string Name, string Value)> fields, CancellationToken cancellationToken)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new FormUrlEncodedContent(fields.Select(f => new KeyValuePair<string, string>(f.Name, f.Value))),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{settings.AccountSid}:{settings.AuthToken}")));
        return http.SendAsync(request, cancellationToken);
    }

    /// <summary>
    /// Twilio's messages often quote the number ("The 'To' number +15550109999 is not a valid phone number"). Any run of seven or
    /// more digits, with the spaces, dots, dashes and brackets numbers are written with, becomes [number].
    /// </summary>
    public static string? WithoutNumbers(string? message)
    {
        if (message is null) return null;
        var text = new System.Text.StringBuilder(message.Length);
        var i = 0;
        while (i < message.Length)
        {
            var end = i;
            var digits = 0;
            if (message[i] == '+' || char.IsAsciiDigit(message[i]))
            {
                end = i + 1;
                digits = char.IsAsciiDigit(message[i]) ? 1 : 0;
                while (end < message.Length && (char.IsAsciiDigit(message[end]) || message[end] is ' ' or '-' or '.' or '(' or ')'))
                {
                    if (char.IsAsciiDigit(message[end])) digits++;
                    end++;
                }
            }

            if (digits >= 7)
            {
                // Give back trailing separators that were not part of the number.
                while (end > i && !char.IsAsciiDigit(message[end - 1])) end--;
                text.Append("[number]");
                i = end;
            }
            else
            {
                text.Append(message[i]);
                i++;
            }
        }

        return text.ToString();
    }

    private static async Task<SmsDeliveryException> FailureAsync(HttpResponseMessage response, string action, CancellationToken cancellationToken)
    {
        int? providerCode = null;
        string? providerMessage = null;
        try
        {
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancellationToken));
            if (document.RootElement.TryGetProperty("code", out var code) && code.TryGetInt32(out var parsed)) providerCode = parsed;
            if (document.RootElement.TryGetProperty("message", out var message)) providerMessage = message.GetString();
        }
        catch (JsonException)
        {
            // The body was not Twilio's error JSON; the status code alone goes in the detail.
        }

        var detail = $"Twilio could not {action}: HTTP {(int)response.StatusCode}, code {providerCode?.ToString() ?? "none"}, {WithoutNumbers(providerMessage) ?? "no message"}";

        var userMessage = (response.StatusCode, providerCode) switch
        {
            (_, 60200 or 21211 or 21614 or 60205) => "That phone number can't receive text messages.",
            (HttpStatusCode.TooManyRequests, _) or (_, 60203) => "Too many attempts. Try again later.",
            _ => GenericFailure,
        };

        return new SmsDeliveryException(userMessage, detail, (int)response.StatusCode, providerCode);
    }
}
