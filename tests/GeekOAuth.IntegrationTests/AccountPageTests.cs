using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Pages.Account;
using GeekOAuth.Server.TagHelpers;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.AspNetCore.Razor.TagHelpers;
using SignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace GeekOAuth.IntegrationTests;

public sealed class AccountPageTests
{
    private const string Authorize = "/connect/authorize?client_id=geek-social&state=abc";
    private const string Elsewhere = "https://evil.example/connect/authorize";

    [Theory]
    [InlineData(Authorize, Authorize)]
    [InlineData(Elsewhere, null)]
    [InlineData(null, null)]
    public void Register_keeps_only_an_authorize_request(string? returnUrl, string? kept)
    {
        var page = new RegisterModel(Accounts(new(true)).Service) { ReturnUrl = returnUrl };

        page.OnGet();

        Assert.Equal(kept, page.ReturnUrl);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Register_says_whether_an_email_was_sent(bool autoConfirmed)
    {
        var (service, calls) = Accounts(new(true, AutoConfirmed: autoConfirmed));
        var page = new RegisterModel(service)
        {
            ReturnUrl = Elsewhere,
            Input = Filled(),
        };

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.True(page.RegistrationSent);
        Assert.Equal(autoConfirmed, page.AutoConfirmed);
        Assert.Equal($"RegisterAsync(person@test.local, a, null, {new RegistrationProfile("Jane", "Doe", "+15550109999", null)})", Assert.Single(calls.Calls));
    }

    [Theory]
    [InlineData("555 010 9999", "+15550109999")]
    [InlineData("1 (555) 010-9999", "+15550109999")]
    [InlineData("+44 20 7946 0958", "+442079460958")]
    public async Task Register_passes_the_name_company_and_phone_as_one_number(string typed, string stored)
    {
        var (service, calls) = Accounts(new(true));
        var input = Filled();
        input.Phone = typed;
        input.Company = "Acme";
        var page = new RegisterModel(service) { Input = input };

        await page.OnPostAsync();

        Assert.Equal($"RegisterAsync(person@test.local, a, null, {new RegistrationProfile("Jane", "Doe", stored, "Acme")})", Assert.Single(calls.Calls));
    }

    [Theory]
    [InlineData("")]
    [InlineData("555 0109")]
    [InlineData("call me")]
    public async Task Register_refuses_a_phone_it_cannot_read_and_asks_nothing(string typed)
    {
        var (service, calls) = Accounts(new(true));
        var input = Filled();
        input.Phone = typed;
        var page = new RegisterModel(service) { Input = input };

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.Empty(calls.Calls);
        Assert.False(page.RegistrationSent);
        Assert.True(page.ModelState.ContainsKey("Input.Phone"));
    }

    private static RegisterModel.InputModel Filled() => new()
    {
        FirstName = "Jane",
        LastName = "Doe",
        Phone = "555 010 9999",
        Email = "person@test.local",
        Password = "a",
        ConfirmPassword = "a",
    };

    [Theory]
    [InlineData("That name is taken.", "That name is taken.")]
    [InlineData(null, "Registration failed.")]
    public async Task Register_shows_why_it_failed(string? error, string shown)
    {
        var page = new RegisterModel(Accounts(new(false, error)).Service) { Input = Filled() };

        await page.OnPostAsync();

        Assert.False(page.RegistrationSent);
        Assert.Equal(shown, page.ErrorMessage);
    }

    [Fact]
    public async Task A_form_with_errors_asks_for_nothing()
    {
        var (service, calls) = Accounts(new(true));
        var register = new RegisterModel(service);
        var forgot = new ForgotPasswordModel(service);
        register.ModelState.AddModelError("Input.Email", "Required");
        forgot.ModelState.AddModelError("Input.Email", "Required");

        await register.OnPostAsync();
        await forgot.OnPostAsync();

        Assert.Empty(calls.Calls);
        Assert.False(register.RegistrationSent);
        Assert.False(forgot.EmailSent);
    }

    [Theory]
    [InlineData(true, null, null)]
    [InlineData(false, "Email delivery is not configured.", "Email delivery is not configured.")]
    [InlineData(false, null, "Password reset failed.")]
    public async Task Forgot_password_shows_sent_only_when_it_was(bool succeeded, string? error, string? shown)
    {
        var page = new ForgotPasswordModel(Accounts(new(succeeded, error)).Service) { Input = new() { Email = "person@test.local" } };
        page.OnGet();

        await page.OnPostAsync();

        Assert.Equal(succeeded, page.EmailSent);
        Assert.Equal(shown, page.ErrorMessage);
    }

    [Theory]
    [InlineData(Authorize, Authorize)]
    [InlineData(Elsewhere, null)]
    [InlineData(null, null)]
    public async Task Confirm_email_keeps_only_an_authorize_request(string? returnUrl, string? kept)
    {
        var page = new ConfirmEmailModel(Accounts(new(true)).Service);

        await page.OnGetAsync("user", "code", returnUrl);

        Assert.True(page.Succeeded);
        Assert.Equal("Your email is confirmed. You can sign in now.", page.Message);
        Assert.Equal(kept, page.ReturnUrl);
    }

    [Theory]
    [InlineData(null, "code", "Invalid confirmation link.")]
    [InlineData("user", "", "Invalid confirmation link.")]
    [InlineData("user", "code", "Confirmation failed.")]
    public async Task Confirm_email_says_when_it_did_not(string? userId, string? code, string message)
    {
        var page = new ConfirmEmailModel(Accounts(new(false)).Service);

        await page.OnGetAsync(userId, code);

        Assert.False(page.Succeeded);
        Assert.Equal(message, page.Message);
    }

    [Theory]
    [InlineData("123456", "authenticator 123456 keep=True remember=True")]
    [InlineData("123 456", "authenticator 123456 keep=True remember=True")]
    [InlineData("123-456", "authenticator 123456 keep=True remember=True")]
    [InlineData("ABCDE-FGHIJ", "recovery ABCDE-FGHIJ")]
    [InlineData("1234567", "recovery 1234567")]
    public async Task Two_factor_takes_the_path_the_code_belongs_to_and_goes_back_to_the_app(string code, string asked)
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserWithAuthenticatorAppAsync();
        accounts.TwoFactor.Waiting = user;
        accounts.TwoFactor.Answer = SignInResult.Success;
        var page = accounts.Page<TwoFactorModel>();
        Assert.IsType<PageResult>(await page.OnGetAsync(Authorize, rememberMe: true));
        Assert.True(page.RememberMe);
        page.Input = new() { Code = code, RememberDevice = true };

        var result = await page.OnPostAsync();

        Assert.Equal(Authorize, Assert.IsType<LocalRedirectResult>(result).Url);
        Assert.Equal(asked, Assert.Single(accounts.TwoFactor.Asked));
        Assert.Equal($"TwoFactorSuccess({user.Id}, unknown)", Assert.Single(accounts.Audit.Calls));
    }

    [Theory]
    [InlineData("123456")]
    [InlineData("ABCDE-FGHIJ")]
    public async Task A_wrong_two_factor_code_is_tried_once_and_never_the_other_way(string code)
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserWithAuthenticatorAppAsync();
        accounts.TwoFactor.Waiting = user;
        var page = accounts.Page<TwoFactorModel>();
        page.Input = new() { Code = code };

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.Single(accounts.TwoFactor.Asked);
        Assert.Equal("Invalid authenticator or recovery code.", page.ErrorMessage);
        Assert.Equal($"TwoFactorFailure({user.Id}, unknown)", Assert.Single(accounts.Audit.Calls));
    }

    [Fact]
    public async Task Two_factor_with_nobody_waiting_goes_back_to_signing_in()
    {
        var accounts = new TestAccounts();
        var page = accounts.Page<TwoFactorModel>();
        page.Input = new() { Code = "123456" };

        Assert.Equal("Login", Assert.IsType<RedirectToPageResult>(await page.OnGetAsync()).PageName);
        Assert.Equal("Login", Assert.IsType<RedirectToPageResult>(await page.OnPostAsync()).PageName);
        Assert.Empty(accounts.TwoFactor.Asked);
    }

    [Fact]
    public async Task A_two_factor_form_with_errors_tries_no_code()
    {
        var accounts = new TestAccounts();
        accounts.TwoFactor.Waiting = await accounts.AddUserAsync();
        var page = accounts.Page<TwoFactorModel>();
        page.ModelState.AddModelError("Input.Code", "Required");

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.Empty(accounts.TwoFactor.Asked);
    }

    [Fact]
    public async Task The_authenticator_page_shows_the_same_key_after_an_empty_or_a_wrong_code()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var first = accounts.Page<EnableAuthenticatorModel>(user);
        await first.OnGetAsync();
        var empty = accounts.Page<EnableAuthenticatorModel>(user);
        empty.ModelState.AddModelError("Input.Code", "Required");
        var wrong = accounts.Page<EnableAuthenticatorModel>(user);
        wrong.Input = new() { Code = "000 000", Password = TestAccounts.Password };

        Assert.IsType<PageResult>(await empty.OnPostAsync());
        Assert.IsType<PageResult>(await wrong.OnPostAsync());

        Assert.NotEmpty(first.SharedKey);
        Assert.Equal(first.SharedKey, empty.SharedKey);
        Assert.Equal(first.SharedKey, wrong.SharedKey);
        Assert.Contains("secret=" + first.SharedKey.Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant(), first.AuthenticatorUri, StringComparison.Ordinal);
        Assert.Equal("Invalid verification code.", wrong.ErrorMessage);
        Assert.False(user.TwoFactorEnabled);
    }

    [Fact]
    public async Task The_right_code_turns_two_factor_on_and_gives_ten_recovery_codes()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var page = accounts.Page<EnableAuthenticatorModel>(user);
        await page.OnGetAsync();
        page.Input = new() { Code = AuthenticatorCode.Now(page.SharedKey), Password = TestAccounts.Password };

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.True(page.CodesGenerated);
        Assert.Equal(10, page.RecoveryCodes.Distinct().Count());
        Assert.True(user.TwoFactorEnabled);
    }

    [Fact]
    public async Task The_right_code_with_a_wrong_password_turns_nothing_on()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var page = accounts.Page<EnableAuthenticatorModel>(user);
        await page.OnGetAsync();
        page.Input = new() { Code = AuthenticatorCode.Now(page.SharedKey), Password = "not the password" };

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.Equal("Invalid password.", page.ErrorMessage);
        Assert.False(page.CodesGenerated);
        Assert.False(user.TwoFactorEnabled);
        Assert.Equal(1, await accounts.Users.GetAccessFailedCountAsync(user));
    }

    [Fact]
    public async Task The_authenticator_page_sends_nobody_to_sign_in()
    {
        var page = new TestAccounts().Page<EnableAuthenticatorModel>();

        Assert.Equal("Login", Assert.IsType<RedirectToPageResult>(await page.OnGetAsync()).PageName);
        Assert.Equal("Login", Assert.IsType<RedirectToPageResult>(await page.OnPostAsync()).PageName);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void An_input_is_marked_invalid_only_when_it_has_errors(bool hasErrors)
    {
        var metadata = new EmptyModelMetadataProvider();
        var view = new ViewContext { ViewData = new ViewDataDictionary(metadata, new ModelStateDictionary()) };
        if (hasErrors) view.ModelState.AddModelError("Email", "Required");
        var helper = new AriaInvalidTagHelper
        {
            For = new ModelExpression("Email", metadata.GetModelExplorerForType(typeof(string), null)),
            ViewContext = view,
        };
        var output = new TagHelperOutput("input", [], (_, _) => Task.FromResult<TagHelperContent>(new DefaultTagHelperContent()));

        helper.Process(new TagHelperContext([], new Dictionary<object, object>(), "id"), output);

        Assert.Equal(hasErrors, output.Attributes.ContainsName("aria-invalid"));
    }

    /// <summary>The account service answering every request with <paramref name="result"/>.</summary>
    private static (IUserAccountService Service, CallRecorder Calls) Accounts(AccountOperationResult result)
    {
        var (service, calls) = CallRecorder.For<IUserAccountService>();
        foreach (var method in typeof(IUserAccountService).GetMethods())
            calls.Answering(method.Name, Task.FromResult(result));
        return (service, calls);
    }
}
