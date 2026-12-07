using GeekOAuth.Application.Services;
using GeekOAuth.IntegrationTests.Helpers;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace GeekOAuth.IntegrationTests;

public sealed class AccountServiceTests
{
    private const string Authorize = "/connect/authorize?client_id=geek-social&state=abc";

    [Fact]
    public async Task Registering_stores_the_name_company_and_phone_and_turns_two_factor_on()
    {
        var accounts = new TestAccounts();

        await accounts.Service.RegisterAsync("person@test.local", TestAccounts.Password, null, new("  Jane ", "Doe", "+15550109999", "  "));

        var user = (await accounts.Users.FindByEmailAsync("person@test.local"))!;
        Assert.Equal(("Jane", "Doe", "Jane Doe", "+15550109999"), (user.FirstName, user.LastName, user.DisplayName, user.PhoneNumber));
        Assert.Null(user.Company);
        Assert.False(user.PhoneNumberConfirmed);
        Assert.True(user.TwoFactorEnabled);
    }

    [Fact]
    public async Task Registering_without_a_mail_server_confirms_the_email_and_sends_nothing()
    {
        var accounts = new TestAccounts();

        var result = await accounts.Service.RegisterAsync("person@test.local", TestAccounts.Password);

        Assert.True(result.Succeeded);
        Assert.True(result.AutoConfirmed);
        Assert.True((await accounts.Users.FindByIdAsync(result.UserId!))!.EmailConfirmed);
        Assert.Empty(accounts.Emails.Calls);
    }

    [Fact]
    public async Task Registering_with_a_mail_server_sends_a_link_that_confirms_the_email_and_carries_the_authorize_request()
    {
        var accounts = new TestAccounts("smtp.test.local");

        var result = await accounts.Service.RegisterAsync("person@test.local", TestAccounts.Password, Authorize);

        Assert.True(result.Succeeded);
        Assert.False(result.AutoConfirmed);
        var query = SentQuery(accounts);
        Assert.Equal(Authorize, query["returnUrl"]);
        Assert.False((await accounts.Users.FindByIdAsync(result.UserId!))!.EmailConfirmed);

        var confirmed = await accounts.Service.ConfirmEmailAsync(query["userId"]!, query["code"]!);

        Assert.True(confirmed.Succeeded);
        Assert.True((await accounts.Users.FindByIdAsync(result.UserId!))!.EmailConfirmed);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("https://evil.example/connect/authorize")]
    public async Task The_confirmation_link_carries_nothing_that_is_not_an_authorize_request(string? returnUrl)
    {
        var accounts = new TestAccounts("smtp.test.local");

        await accounts.Service.RegisterAsync("person@test.local", TestAccounts.Password, returnUrl);

        Assert.DoesNotContain("returnUrl", SentQuery(accounts).Keys);
    }

    [Fact]
    public async Task A_password_that_is_refused_says_why_and_sends_nothing()
    {
        var accounts = new TestAccounts("smtp.test.local");

        var result = await accounts.Service.RegisterAsync("person@test.local", "short");

        Assert.False(result.Succeeded);
        Assert.Contains("at least 6 characters", result.Error, StringComparison.Ordinal);
        Assert.Empty(accounts.Emails.Calls);
    }

    [Theory]
    [InlineData("!!! not base64 !!!", "Invalid confirmation link.")]
    [InlineData("bm90LWEtdG9rZW4", "Invalid or expired confirmation link.")]
    public async Task A_confirmation_code_that_is_not_ours_confirms_nothing(string code, string error)
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();

        var result = await accounts.Service.ConfirmEmailAsync(user.Id, code);

        Assert.Equal(error, result.Error);
        Assert.False(user.EmailConfirmed);
        Assert.Equal("Invalid confirmation link.", (await accounts.Service.ConfirmEmailAsync("nobody", code)).Error);
    }

    [Fact]
    public async Task A_reset_is_refused_when_no_email_can_be_sent_whoever_asks()
    {
        var accounts = new TestAccounts();
        await accounts.AddUserAsync();

        var known = await accounts.Service.RequestPasswordResetAsync("person@test.local");
        var unknown = await accounts.Service.RequestPasswordResetAsync("nobody@test.local");

        Assert.False(known.Succeeded);
        Assert.Contains("email delivery is not configured", known.Error, StringComparison.Ordinal);
        Assert.Equal(known, unknown);
    }

    [Fact]
    public async Task A_reset_link_changes_the_password_and_an_unknown_address_gets_the_same_answer_and_no_email()
    {
        var accounts = new TestAccounts("smtp.test.local");
        var user = await accounts.AddUserAsync();

        Assert.True((await accounts.Service.RequestPasswordResetAsync("nobody@test.local")).Succeeded);
        Assert.DoesNotContain(accounts.Emails.Calls, c => c.StartsWith("Send", StringComparison.Ordinal));
        Assert.True((await accounts.Service.RequestPasswordResetAsync("person@test.local")).Succeeded);

        var query = SentQuery(accounts);
        var reset = await accounts.Service.ResetPasswordAsync(query["email"]!, query["code"]!, "Another!Password2");

        Assert.True(reset.Succeeded);
        Assert.True(await accounts.Users.CheckPasswordAsync(user, "Another!Password2"));
        Assert.Single(accounts.Alerts.Calls, c => c.StartsWith("NotifyAsync(", StringComparison.Ordinal) && c.EndsWith(", PasswordChanged)", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("nobody@test.local", "bm90LWEtdG9rZW4", "Invalid reset request.")]
    [InlineData("person@test.local", "!!! not base64 !!!", "Invalid or expired reset link.")]
    [InlineData("person@test.local", "bm90LWEtdG9rZW4", "Invalid token.")]
    public async Task A_reset_code_that_is_not_ours_changes_nothing(string email, string code, string error)
    {
        var accounts = new TestAccounts("smtp.test.local");
        var user = await accounts.AddUserAsync();

        var result = await accounts.Service.ResetPasswordAsync(email, code, "Another!Password2");

        Assert.Equal(error, result.Error);
        Assert.True(await accounts.Users.CheckPasswordAsync(user, TestAccounts.Password));
        Assert.Empty(accounts.Alerts.Calls);
    }

    [Theory]
    [InlineData("Development", null, true)]
    [InlineData("Production", "smtp.test.local", true)]
    [InlineData("Production", " ", false)]
    [InlineData("Production", null, false)]
    public void Email_can_be_sent_in_development_or_with_a_mail_server(string environment, string? smtpHost, bool available) =>
        Assert.Equal(available, Email(environment, smtpHost).IsDeliveryAvailable);

    [Fact]
    public async Task In_development_an_email_is_written_to_the_log_and_not_sent() =>
        await Email("Development", "smtp.invalid").SendEmailConfirmationAsync("person@test.local", "https://auth.test.local/x");

    [Fact]
    public async Task Without_a_mail_server_an_email_fails_and_says_why()
    {
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Email("Production", null).SendPasswordResetAsync("person@test.local", "https://auth.test.local/x"));

        Assert.Contains("SMTP_HOST is not configured", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("https://auth.test.local/x", error.Message, StringComparison.Ordinal);
    }

    private static AuthEmailService Email(string environment, string? smtpHost) => new(
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["SMTP_HOST"] = smtpHost }).Build(),
        new NamedEnvironment(environment));

    /// <summary>The query of the link in the one email that was sent.</summary>
    private static Dictionary<string, string?> SentQuery(TestAccounts accounts)
    {
        var sent = Assert.Single(accounts.Emails.Calls, c => c.StartsWith("Send", StringComparison.Ordinal));
        var link = new Uri(sent[(sent.IndexOf("https://", StringComparison.Ordinal))..^1]);
        Assert.Equal("auth.test.local", link.Host);
        return QueryHelpers.ParseQuery(link.Query).ToDictionary(p => p.Key, p => (string?)p.Value.ToString());
    }

    private sealed class NamedEnvironment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "GeekOAuth";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
