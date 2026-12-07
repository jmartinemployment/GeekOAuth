using System.Net;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using GeekOAuth.Application.Services;
using GeekOAuth.Infrastructure.Sms;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Time.Testing;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: Twilio is replaced by a recording HTTP handler.
public sealed class PhoneTests
{
    // ── Number format ──────────────────────────────────────────────────────

    [Theory]
    [InlineData("+1 (555) 010-9999", "+15550109999")]
    [InlineData("+44 20 7946 0958", "+442079460958")]
    [InlineData("  +1.555.010.9999 ", "+15550109999")]
    public void PhoneNumber_NormalisesToE164(string raw, string expected)
    {
        Assert.True(PhoneNumberFormat.TryNormalize(raw, out var e164));
        Assert.Equal(expected, e164);
    }

    [Theory]
    [InlineData("555 010 9999", "+15550109999")]
    [InlineData("(555) 010-9999", "+15550109999")]
    [InlineData("1 555 010 9999", "+15550109999")]
    [InlineData("+44 20 7946 0958", "+442079460958")]
    public void PhoneNumber_WithoutACountryCode_IsReadInTheDefaultCountry(string raw, string expected)
    {
        Assert.True(PhoneNumberFormat.TryNormalize(raw, "1", out var e164));
        Assert.Equal(expected, e164);
    }

    [Theory]
    [InlineData("")]
    [InlineData("555 0109")]
    [InlineData("2 555 010 9999")]
    [InlineData("555-010-999x")]
    public void PhoneNumber_WithoutACountryCode_IsRefusedWhenItIsNotTenDigits(string raw) =>
        Assert.False(PhoneNumberFormat.TryNormalize(raw, "1", out _));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("5550109999")]
    [InlineData("+0 555 010 9999")]
    [InlineData("+1555")]
    [InlineData("+1 555 010 99999999999")]
    [InlineData("+1 555 010 99ab")]
    [InlineData("+1+555 010 9999")]
    public void PhoneNumber_RejectsAnythingElse(string? raw) =>
        Assert.False(PhoneNumberFormat.TryNormalize(raw, out _));

    [Fact]
    public void PhoneNumber_MaskShowsOnlyTheLastTwoDigits() =>
        Assert.Equal("+•••••••••99", PhoneNumberFormat.Mask("+15550109999"));

    // ── Settings ───────────────────────────────────────────────────────────

    private static TwilioSettings Settings(params (string Key, string? Value)[] values) =>
        TwilioSettings.FromConfiguration(new ConfigurationBuilder()
            .AddInMemoryCollection(values.ToDictionary(v => v.Key, v => v.Value))
            .Build());

    private static readonly (string, string?)[] Full =
    [
        (TwilioSettings.AccountSidKey, "ACxxxxxxxx"),
        (TwilioSettings.AuthTokenKey, "token"),
        (TwilioSettings.VerifyServiceSidKey, "VAxxxxxxxx"),
        (TwilioSettings.AlertSenderKey, "+15550100000"),
    ];

    [Fact]
    public void Settings_NoneSetMeansDisabled() => Assert.False(Settings().IsConfigured);

    [Fact]
    public void Settings_AllSetMeansEnabled() => Assert.True(Settings(Full).IsConfigured);

    [Fact]
    public void Settings_PartialConfigurationStopsTheHost()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => Settings(Full.Take(2).ToArray()));
        Assert.Contains(TwilioSettings.VerifyServiceSidKey, ex.Message);
        Assert.Contains(TwilioSettings.AlertSenderKey, ex.Message);
    }

    [Theory]
    [InlineData(TwilioSettings.AccountSidKey, "XXxxxxxxxx")]
    [InlineData(TwilioSettings.VerifyServiceSidKey, "ACxxxxxxxx")]
    [InlineData(TwilioSettings.AlertSenderKey, "15550100000")]
    public void Settings_RejectsMalformedValues(string key, string value) =>
        Assert.Throws<InvalidOperationException>(() =>
            Settings(Full.Select(v => v.Item1 == key ? (v.Item1, (string?)value) : v).ToArray()));

    [Fact]
    public void Settings_AMessagingServiceSidIsAnAcceptedSender()
    {
        var settings = Settings(Full.Select(v => v.Item1 == TwilioSettings.AlertSenderKey ? (v.Item1, (string?)"MGxxxxxxxx") : v).ToArray());
        Assert.True(settings.AlertSenderIsMessagingService);
    }

    // ── Twilio client ──────────────────────────────────────────────────────

    private static (TwilioClient Client, RecordingHandler Handler) NewClient(
        Func<string, string, HttpResponseMessage> respond, TwilioSettings? settings = null)
    {
        var handler = new RecordingHandler(respond);
        return (new TwilioClient(new HttpClient(handler), settings ?? Settings(Full)), handler);
    }

    private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };

    [Fact]
    public async Task Verify_StartPostsTheNumberToTheVerifyService()
    {
        var (client, handler) = NewClient((_, _) => Json(HttpStatusCode.Created, """{"status":"pending"}"""));

        await client.StartAsync("+15550109999");

        var call = Assert.Single(handler.Calls);
        Assert.Equal("https://verify.twilio.com/v2/Services/VAxxxxxxxx/Verifications", call.Url);
        Assert.Contains("To=%2B15550109999", call.Body);
        Assert.Contains("Channel=sms", call.Body);
        Assert.Equal("Basic " + Convert.ToBase64String("ACxxxxxxxx:token"u8.ToArray()), call.Authorization);
    }

    [Fact]
    public async Task Verify_CheckIsTrueOnlyWhenApproved()
    {
        var (approved, _) = NewClient((_, _) => Json(HttpStatusCode.OK, """{"status":"approved"}"""));
        var (pending, _) = NewClient((_, _) => Json(HttpStatusCode.OK, """{"status":"pending"}"""));

        Assert.True(await approved.CheckAsync("+15550109999", "123456"));
        Assert.False(await pending.CheckAsync("+15550109999", "123456"));
    }

    [Fact]
    public async Task Verify_CheckIsFalseWhenTheVerificationIsGone()
    {
        var (client, _) = NewClient((_, _) => Json(HttpStatusCode.NotFound, """{"code":20404,"message":"not found"}"""));
        Assert.False(await client.CheckAsync("+15550109999", "123456"));
    }

    [Fact]
    public async Task Verify_CheckThrowsWhenTheProviderFails()
    {
        var (client, _) = NewClient((_, _) => Json(HttpStatusCode.InternalServerError, """{"code":20500,"message":"boom"}"""));
        await Assert.ThrowsAsync<SmsDeliveryException>(() => client.CheckAsync("+15550109999", "123456"));
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, 60200, "can't receive")]
    [InlineData(HttpStatusCode.TooManyRequests, 60203, "Too many")]
    [InlineData(HttpStatusCode.InternalServerError, 20500, "couldn't send")]
    public async Task Errors_MapToSafeMessages_ThatNeverCarryTheNumber(HttpStatusCode status, int code, string expected)
    {
        var (client, _) = NewClient((_, _) => Json(status, $$"""{"code":{{code}},"message":"Invalid parameter: To +15550109999"}"""));

        var ex = await Assert.ThrowsAsync<SmsDeliveryException>(() => client.StartAsync("+15550109999"));

        Assert.Contains(expected, ex.UserMessage);
        Assert.DoesNotContain("5550109999", ex.UserMessage);
        Assert.Equal(code, ex.ProviderCode);
    }

    [Fact]
    public async Task Alerts_UseTheFromNumber_OrAMessagingService()
    {
        var (fromClient, fromHandler) = NewClient((_, _) => Json(HttpStatusCode.Created, "{}"));
        await fromClient.SendAsync("+15550109999", "hello");
        var from = Assert.Single(fromHandler.Calls);
        Assert.Equal("https://api.twilio.com/2010-04-01/Accounts/ACxxxxxxxx/Messages.json", from.Url);
        Assert.Contains("From=%2B15550100000", from.Body);
        Assert.DoesNotContain("MessagingServiceSid", from.Body);

        var service = Settings(Full.Select(v => v.Item1 == TwilioSettings.AlertSenderKey ? (v.Item1, (string?)"MGxxxxxxxx") : v).ToArray());
        var (mgClient, mgHandler) = NewClient((_, _) => Json(HttpStatusCode.Created, "{}"), service);
        await mgClient.SendAsync("+15550109999", "hello");
        var mg = Assert.Single(mgHandler.Calls);
        Assert.Contains("MessagingServiceSid=MGxxxxxxxx", mg.Body);
        Assert.DoesNotContain("From=", mg.Body);
    }

    [Fact]
    public async Task Client_RefusesToRunUnconfigured()
    {
        var (client, handler) = NewClient((_, _) => Json(HttpStatusCode.OK, "{}"), Settings());

        Assert.False(client.IsConfigured);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.StartAsync("+15550109999"));
        Assert.Empty(handler.Calls);
    }

    // ── Alerts ─────────────────────────────────────────────────────────────

    [Fact]
    public async Task Alert_GoesOnlyToAConfirmedPhone()
    {
        var sms = new FakeSms();
        var alerts = new SecurityAlertService(sms);

        await alerts.NotifyAsync(new ApplicationUser { Id = "u", PhoneNumber = "+15550109999", PhoneNumberConfirmed = false }, SecurityAlertKind.PasswordChanged);
        await alerts.NotifyAsync(new ApplicationUser { Id = "u" }, SecurityAlertKind.PasswordChanged);
        Assert.Empty(sms.Sent);

        await alerts.NotifyAsync(new ApplicationUser { Id = "u", PhoneNumber = "+15550109999", PhoneNumberConfirmed = true }, SecurityAlertKind.PasswordChanged);
        var sent = Assert.Single(sms.Sent);
        Assert.Equal("+15550109999", sent.To);
        Assert.Contains("password was changed", sent.Body);
    }

    [Fact]
    public async Task Alert_NeverFailsTheActionItReports()
    {
        var alerts = new SecurityAlertService(new FakeSms { Throw = new SmsDeliveryException("x", "provider down") });
        await alerts.NotifyPhoneAsync("+15550109999", SecurityAlertKind.AuthenticatorAppRemoved, "u");

        var unconfigured = new SecurityAlertService(new FakeSms { Configured = false });
        await unconfigured.NotifyPhoneAsync("+15550109999", SecurityAlertKind.AuthenticatorAppRemoved, "u");
    }

    [Fact]
    public void Alert_EveryKindHasAMessage_WithNoLinksOrCodes()
    {
        foreach (var kind in Enum.GetValues<SecurityAlertKind>())
        {
            var message = SecurityAlertService.MessageFor(kind);
            Assert.StartsWith("Geek Auth:", message);
            Assert.DoesNotContain("http", message);
        }
    }

    // ── Throttle ───────────────────────────────────────────────────────────

    [Fact]
    public void Throttle_AllowsThreeAnHour_ThenTellsWhenToRetry()
    {
        var clock = new FakeTimeProvider();
        var throttle = new PhoneVerificationThrottle(clock);

        Assert.True(throttle.TryAcquire("u", "203.0.113.1", out _));
        clock.Advance(TimeSpan.FromMinutes(10));
        Assert.True(throttle.TryAcquire("u", "203.0.113.1", out _));
        Assert.True(throttle.TryAcquire("u", "203.0.113.1", out _));

        Assert.False(throttle.TryAcquire("u", "203.0.113.1", out var retryAfter));
        Assert.Equal(TimeSpan.FromMinutes(50), retryAfter);

        clock.Advance(TimeSpan.FromMinutes(51));
        Assert.True(throttle.TryAcquire("u", "203.0.113.1", out _));
    }

    [Fact]
    public void Throttle_CapsTenADay_AndKeepsAccountsSeparate()
    {
        var clock = new FakeTimeProvider();
        var throttle = new PhoneVerificationThrottle(clock);

        // Ten sends an hour apart (so the hourly cap never bites) fill the day.
        for (var i = 0; i < PhoneVerificationThrottle.MaxPerDay; i++)
        {
            Assert.True(throttle.TryAcquire("u", "203.0.113.1", out _), $"send {i + 1}");
            clock.Advance(TimeSpan.FromMinutes(61));
        }

        Assert.False(throttle.TryAcquire("u", "203.0.113.1", out var retryAfter));
        Assert.True(retryAfter > TimeSpan.Zero);
        Assert.True(throttle.TryAcquire("someone-else", "203.0.113.2", out _));

        // Once the first send is 24 hours old a slot reopens.
        clock.Advance(retryAfter);
        Assert.True(throttle.TryAcquire("u", "203.0.113.1", out _));
    }

    [Fact]
    public void Throttle_CapsOneAddressAcrossAccounts()
    {
        var throttle = new PhoneVerificationThrottle(new FakeTimeProvider());

        for (var i = 0; i < PhoneVerificationThrottle.MaxPerAddressPerHour; i++)
            Assert.True(throttle.TryAcquire($"account-{i}", "203.0.113.9", out _), $"send {i + 1}");

        Assert.False(throttle.TryAcquire("account-new", "203.0.113.9", out var retryAfter));
        Assert.True(retryAfter > TimeSpan.Zero);
        Assert.True(throttle.TryAcquire("account-new", "198.51.100.1", out _));
    }

    [Fact]
    public void Throttle_CapsTheWholeServerPerDay()
    {
        var clock = new FakeTimeProvider();
        var throttle = new PhoneVerificationThrottle(clock);

        for (var i = 0; i < PhoneVerificationThrottle.MaxAllPerDay; i++)
            Assert.True(throttle.TryAcquire($"a{i}", $"10.0.{i / 250}.{i % 250}", out _), $"send {i + 1}");

        Assert.False(throttle.TryAcquire("fresh", "192.0.2.1", out _));
        clock.Advance(TimeSpan.FromHours(24));
        Assert.True(throttle.TryAcquire("fresh", "192.0.2.1", out _));
    }

    [Fact]
    public void Throttle_WouldAllowRecordsNothing_AndAMissingAddressSharesOneBucket()
    {
        var throttle = new PhoneVerificationThrottle(new FakeTimeProvider());

        for (var i = 0; i < 10; i++)
            Assert.True(throttle.WouldAllow("u", null, out _));

        for (var i = 0; i < PhoneVerificationThrottle.MaxPerAddressPerHour; i++)
            Assert.True(throttle.TryAcquire($"account-{i}", null, out _));

        Assert.False(throttle.TryAcquire("another", "", out _));
        Assert.False(throttle.WouldAllow("another", "  ", out _));
    }

    // ── Logs ───────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("The 'To' number +15550109999 is not a valid phone number.", "The 'To' number [number] is not a valid phone number.")]
    [InlineData("Invalid parameter: +1 (555) 010-9999.", "Invalid parameter: [number].")]
    [InlineData("Error 21211 at 10:15", "Error 21211 at 10:15")]
    public void TwilioMessages_LoseTheirPhoneNumbers(string message, string expected) =>
        Assert.Equal(expected, TwilioClient.WithoutNumbers(message));

    // ── Helpers ────────────────────────────────────────────────────────────

    private sealed class FakeSms : ISmsSender
    {
        public bool Configured { get; set; } = true;
        public Exception? Throw { get; set; }
        public List<(string To, string Body)> Sent { get; } = [];

        public bool IsConfigured => Configured;

        public Task SendAsync(string e164Phone, string body, CancellationToken cancellationToken = default)
        {
            if (Throw is not null) throw Throw;
            Sent.Add((e164Phone, body));
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingHandler(Func<string, string, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<(string Url, string Body, string? Authorization)> Calls { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
            var url = request.RequestUri!.ToString();
            Calls.Add((url, body, request.Headers.Authorization?.ToString()));
            return respond(url, body);
        }
    }
}
