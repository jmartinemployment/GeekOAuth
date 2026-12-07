using GeekOAuth.Application.Services;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Pages.Account;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: two-factor by emailed code, over users held in memory and an email service that records what it sends.
public sealed class EmailTwoFactorTests
{
    private const string Smtp = "smtp.test.local";
    private const string Authorize = "/connect/authorize?client_id=x";

    // ── Signing in ─────────────────────────────────────────────────────────

    [Fact]
    public async Task Signing_in_emails_a_code_and_the_code_is_checked_as_an_email_code()
    {
        var accounts = new TestAccounts(Smtp);
        var user = await accounts.AddUserWithEmailTwoFactorAsync();
        accounts.TwoFactor.Waiting = user;
        accounts.TwoFactor.Answer = SignInResult.Success;
        var page = accounts.Page<TwoFactorModel>();

        Assert.IsType<PageResult>(await page.OnGetAsync(Authorize, rememberMe: true));
        Assert.False(page.UsesApp);
        Assert.StartsWith("We emailed a code to p•••@test.local", page.StatusMessage);
        var code = accounts.LastEmailedCode();

        page.Input = new() { Code = code, RememberDevice = true };
        Assert.Equal(Authorize, Assert.IsType<LocalRedirectResult>(await page.OnPostAsync()).Url);

        Assert.Equal($"email {code} keep=True remember=True", Assert.Single(accounts.TwoFactor.Asked));
        Assert.Equal($"TwoFactorSuccess({user.Id}, unknown)", Assert.Single(accounts.Audit.Calls));
    }

    [Fact]
    public async Task A_wrong_emailed_code_signs_nobody_in()
    {
        var accounts = new TestAccounts(Smtp);
        var user = await accounts.AddUserWithEmailTwoFactorAsync();
        accounts.TwoFactor.Waiting = user;
        var page = accounts.Page<TwoFactorModel>();
        page.Input = new() { Code = "000000" };

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.Equal("That code is wrong or has expired. Email yourself a new one.", page.ErrorMessage);
        Assert.Equal($"TwoFactorFailure({user.Id}, unknown)", Assert.Single(accounts.Audit.Calls));
    }

    [Fact]
    public async Task An_account_with_an_app_is_not_emailed_a_code()
    {
        var accounts = new TestAccounts(Smtp);
        accounts.TwoFactor.Waiting = await accounts.AddUserWithAuthenticatorAppAsync();
        var page = accounts.Page<TwoFactorModel>();

        Assert.IsType<PageResult>(await page.OnGetAsync());

        Assert.True(page.UsesApp);
        Assert.DoesNotContain(accounts.Emails.Calls, call => call.StartsWith("SendTwoFactorCodeAsync", StringComparison.Ordinal));
    }

    [Fact]
    public async Task New_codes_are_capped_per_account()
    {
        var accounts = new TestAccounts(Smtp);
        accounts.TwoFactor.Waiting = await accounts.AddUserWithEmailTwoFactorAsync();

        for (var i = 0; i < EmailCodeThrottle.MaxPerHour; i++)
            Assert.IsType<PageResult>(await accounts.Page<TwoFactorModel>().OnPostResendAsync());

        var page = accounts.Page<TwoFactorModel>();
        await page.OnPostResendAsync();

        Assert.StartsWith("Too many codes requested.", page.ErrorMessage);
        Assert.Equal(EmailCodeThrottle.MaxPerHour, accounts.Emails.Calls.Count(call => call.StartsWith("SendTwoFactorCodeAsync", StringComparison.Ordinal)));
    }

    // ── Every account has it; the app is a choice ──────────────────────────

    [Fact]
    public async Task A_new_account_has_two_factor_from_the_start()
    {
        var accounts = new TestAccounts(Smtp);

        Assert.True((await accounts.Service.RegisterAsync("new@test.local", TestAccounts.Password)).Succeeded);

        var user = (await accounts.Users.FindByEmailAsync("new@test.local"))!;
        Assert.True(user.TwoFactorEnabled);
        Assert.False(await accounts.Create<EmailTwoFactor>().UsesAuthenticatorAppAsync(user));
    }

    [Fact]
    public async Task An_account_sets_up_the_app_with_its_password_and_an_emailed_code()
    {
        var accounts = new TestAccounts(Smtp);
        var user = await accounts.AddUserWithEmailTwoFactorAsync();

        var setup = accounts.Page<EnableAuthenticatorModel>(user);
        Assert.IsType<PageResult>(await setup.OnGetAsync());
        Assert.True(setup.NeedsEmailCode);

        Assert.Equal("EnableAuthenticator", Assert.IsType<RedirectToPageResult>(await accounts.Page<EmailCodeModel>(user).OnPostAsync("EnableAuthenticator")).PageName);

        var confirm = accounts.Page<EnableAuthenticatorModel>(user);
        confirm.Input = new() { Password = TestAccounts.Password, EmailCode = accounts.LastEmailedCode(), Code = AuthenticatorCode.Now(setup.SharedKey) };
        Assert.IsType<PageResult>(await confirm.OnPostAsync());

        Assert.True(confirm.CodesGenerated);
        Assert.True(await accounts.Create<EmailTwoFactor>().UsesAuthenticatorAppAsync(user));
        Assert.True(user.TwoFactorEnabled);
    }

    [Fact]
    public async Task Without_the_emailed_code_the_app_is_not_set_up()
    {
        var accounts = new TestAccounts(Smtp);
        var user = await accounts.AddUserWithEmailTwoFactorAsync();
        var setup = accounts.Page<EnableAuthenticatorModel>(user);
        await setup.OnGetAsync();

        var confirm = accounts.Page<EnableAuthenticatorModel>(user);
        confirm.Input = new() { Password = TestAccounts.Password, Code = AuthenticatorCode.Now(setup.SharedKey) };
        Assert.IsType<PageResult>(await confirm.OnPostAsync());

        Assert.Equal("Invalid password or emailed code.", confirm.ErrorMessage);
        Assert.False(await accounts.Create<EmailTwoFactor>().UsesAuthenticatorAppAsync(user));
    }

    [Fact]
    public async Task An_app_setup_started_and_left_still_signs_in_by_email()
    {
        var accounts = new TestAccounts(Smtp);
        var user = await accounts.AddUserWithEmailTwoFactorAsync();
        await accounts.Page<EnableAuthenticatorModel>(user).OnGetAsync(); // a key is made, nothing is confirmed
        Assert.NotNull(await accounts.Users.GetAuthenticatorKeyAsync(user));

        accounts.TwoFactor.Waiting = user;
        var signIn = accounts.Page<TwoFactorModel>();
        await signIn.OnGetAsync();

        Assert.False(signIn.UsesApp);
        Assert.Contains(accounts.Emails.Calls, call => call.StartsWith("SendTwoFactorCodeAsync", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_unconfirmed_email_gets_no_code()
    {
        var accounts = new TestAccounts(Smtp);
        var user = await accounts.AddUserAsync();

        var sent = await accounts.Create<EmailTwoFactor>().SendAsync(user);

        Assert.Equal(EmailCodeOutcome.NoConfirmedEmail, sent.Outcome);
        Assert.DoesNotContain(accounts.Emails.Calls, call => call.StartsWith("SendTwoFactorCodeAsync", StringComparison.Ordinal));
    }

    // ── Confirming a security change ───────────────────────────────────────

    [Fact]
    public async Task With_email_two_factor_the_password_needs_an_emailed_code()
    {
        var accounts = new TestAccounts(Smtp);
        var user = await accounts.AddUserWithEmailTwoFactorAsync();
        var confirmation = accounts.Create<StrongConfirmation>();

        Assert.Equal(StrongConfirmationResult.Rejected, await confirmation.ConfirmAsync(user, TestAccounts.Password, null));
        Assert.Equal(StrongConfirmationResult.Rejected, await confirmation.ConfirmAsync(user, TestAccounts.Password, "000000"));

        await accounts.Create<EmailTwoFactor>().SendAsync(user);
        Assert.Equal(StrongConfirmationResult.Rejected, await confirmation.ConfirmAsync(user, "wrong", accounts.LastEmailedCode()));
        Assert.Equal(StrongConfirmationResult.Confirmed, await confirmation.ConfirmAsync(user, TestAccounts.Password, accounts.LastEmailedCode()));
    }

    [Fact]
    public async Task Email_me_a_code_goes_back_only_to_the_pages_that_ask_and_only_for_email_two_factor()
    {
        var accounts = new TestAccounts(Smtp);
        var emailUser = await accounts.AddUserWithEmailTwoFactorAsync();
        var appUser = await accounts.AddUserWithAuthenticatorAppAsync("app@test.local");

        var elsewhere = accounts.Page<EmailCodeModel>(emailUser);
        Assert.Equal("EnableAuthenticator", Assert.IsType<RedirectToPageResult>(await elsewhere.OnPostAsync("https://evil.example/")).PageName);

        var forApp = accounts.Page<EmailCodeModel>(appUser);
        Assert.Equal("PhoneNumber", Assert.IsType<RedirectToPageResult>(await forApp.OnPostAsync("PhoneNumber")).PageName);

        Assert.Single(accounts.Emails.Calls, call => call.StartsWith("SendTwoFactorCodeAsync(person@test.local", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("jane@example.com", "j•••@example.com")]
    [InlineData("x@y.z", "x•••@y.z")]
    [InlineData("", "your email")]
    [InlineData("no-at-sign", "your email")]
    public void An_address_is_shown_masked(string address, string shown) =>
        Assert.Equal(shown, EmailTwoFactor.MaskEmail(address));
}
