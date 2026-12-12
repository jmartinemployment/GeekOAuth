using System.Security.Claims;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Services;
using GeekOAuth.Application.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using GeekOAuth.Pages.Account;

namespace GeekOAuth.IntegrationTests.Helpers;

/// <summary>The real UserManager and account service over users held in memory, with the emails they send recorded.</summary>
internal sealed class TestAccounts
{
    public const string Password = "IntegrationTest!1AaBb";

    private readonly ServiceProvider _services;

    public TestAccounts(string? smtpHost = null)
    {
        var (email, emails) = CallRecorder.For<IAuthEmailService>();
        emails.Answering("get_IsDeliveryAvailable", smtpHost is not null);
        Emails = emails;
        (var audit, Audit) = CallRecorder.For<IAuditLogger>();
        (var alerts, Alerts) = CallRecorder.For<ISecurityAlertService>();
        (var verification, Verification) = CallRecorder.For<IPhoneVerificationService>();
        Verification.Answering("get_IsConfigured", true);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDataProtection();
        services.AddHttpContextAccessor();
        services.AddAuthentication();
        services.AddSingleton(email);
        services.AddSingleton(audit);
        services.AddSingleton(alerts);
        services.AddSingleton(verification);
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<PendingPhone>();
        services.AddSingleton(_ => new PhoneVerificationThrottle(Clock));
        services.AddSingleton(_ => new EmailCodeThrottle(Clock));
        services.AddScoped<EmailTwoFactor>();
        services.AddScoped<StrongConfirmation>();
        services.AddSingleton(TwoFactor);
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["SMTP_HOST"] = smtpHost,
            ["ISSUER_URL"] = "https://auth.test.local/",
        }).Build());
        services.AddSingleton<InMemoryUsers>();
        services.AddSingleton<IUserStore<ApplicationUser>>(sp => sp.GetRequiredService<InMemoryUsers>());
        services.AddSingleton(sp => InMemoryUserRepository.Over(sp.GetRequiredService<InMemoryUsers>()));
        services.AddSingleton<GeekOAuth.Abstractions.Repositories.IBusinessMembershipRepository, InMemoryBusinessMemberships>();
        services.AddIdentityCore<ApplicationUser>().AddDefaultTokenProviders().AddSignInManager<ScriptedSignInManager>();
        _services = services.BuildServiceProvider();
    }

    public CallRecorder Emails { get; }

    public CallRecorder Audit { get; }

    /// <summary>The security texts the account service asked for (password changed, two-factor off, recovery code used).</summary>
    public CallRecorder Alerts { get; }

    /// <summary>What the phone pages asked Twilio Verify; answer CheckAsync with <c>Verification.Answering</c>.</summary>
    public CallRecorder Verification { get; }

    public FakeTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));

    public UserManager<ApplicationUser> Users => _services.GetRequiredService<UserManager<ApplicationUser>>();

    /// <summary>The repository the admin page and the grant-role command use, over the same users and roles as <see cref="Users"/>.</summary>
    public IUserRepository Repository => _services.GetRequiredService<IUserRepository>();

    public TwoFactorStep TwoFactor { get; } = new();

    public IUserAccountService Service => Create<UserAccountService>();

    public T Create<T>() => ActivatorUtilities.CreateInstance<T>(_services);

    /// <summary>The one instance the helper holds, as a page would be given it.</summary>
    public T Resolve<T>() where T : notnull => _services.GetRequiredService<T>();

    public async Task<ApplicationUser> AddUserAsync(string email = "person@test.local")
    {
        var user = new ApplicationUser { UserName = email, Email = email };
        var result = await Users.CreateAsync(user, Password);
        Assert.True(result.Succeeded, string.Join("; ", result.Errors.Select(e => e.Description)));
        return user;
    }

    /// <summary>A user whose two-factor is an authenticator app: the key is set and two-factor is on.</summary>
    public async Task<ApplicationUser> AddUserWithAuthenticatorAppAsync(string email = "person@test.local")
    {
        var user = await AddUserAsync(email);
        await Users.ResetAuthenticatorKeyAsync(user);
        await Users.SetTwoFactorEnabledAsync(user, true);
        await Create<EmailTwoFactor>().MarkAuthenticatorAppAsync(user);
        return user;
    }

    /// <summary>A user whose two-factor is an emailed code: a confirmed email, two-factor on, and no authenticator key.</summary>
    public async Task<ApplicationUser> AddUserWithEmailTwoFactorAsync(string email = "person@test.local")
    {
        var user = await AddUserAsync(email);
        user.EmailConfirmed = true;
        await Users.SetTwoFactorEnabledAsync(user, true);
        return user;
    }

    /// <summary>The code in the most recent two-factor email, as SendTwoFactorCodeAsync was given it.</summary>
    public string LastEmailedCode()
    {
        var call = Emails.Calls.Last(c => c.StartsWith("SendTwoFactorCodeAsync(", StringComparison.Ordinal));
        return call[(call.LastIndexOf(", ", StringComparison.Ordinal) + 2)..^1];
    }

    /// <summary>The page as the browser's request would find it: signed in as <paramref name="user"/> when one is given.</summary>
    public T Page<T>(ApplicationUser? user = null) where T : PageModel
    {
        var page = Create<T>();
        var context = new DefaultHttpContext { RequestServices = _services };
        if (user is not null)
            context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, user.Id)], "test"));
        page.PageContext = new PageContext
        {
            HttpContext = context,
            RouteData = new RouteData(),
            ActionDescriptor = new CompiledPageActionDescriptor(),
        };
        page.TempData = new TempDataDictionary(context, new HeldTempData());
        return page;
    }
}

/// <summary>Who is waiting at the two-factor step, what the step will answer, and what it was asked.</summary>
internal sealed class TwoFactorStep
{
    public ApplicationUser? Waiting { get; set; }

    public SignInResult Answer { get; set; } = SignInResult.Failed;

    public List<string> Asked { get; } = [];
}

/// <summary>Sign-in with the two-factor step answered by <see cref="TwoFactorStep"/>.</summary>
internal sealed class ScriptedSignInManager(
    UserManager<ApplicationUser> users,
    IHttpContextAccessor context,
    IUserClaimsPrincipalFactory<ApplicationUser> claims,
    IOptions<IdentityOptions> options,
    ILogger<SignInManager<ApplicationUser>> logger,
    IAuthenticationSchemeProvider schemes,
    IUserConfirmation<ApplicationUser> confirmation,
    TwoFactorStep step)
    : SignInManager<ApplicationUser>(users, context, claims, options, logger, schemes, confirmation)
{
    public override Task<ApplicationUser?> GetTwoFactorAuthenticationUserAsync() => Task.FromResult(step.Waiting);

    public override Task<SignInResult> TwoFactorAuthenticatorSignInAsync(string code, bool isPersistent, bool rememberClient)
    {
        step.Asked.Add($"authenticator {code} keep={isPersistent} remember={rememberClient}");
        return Task.FromResult(step.Answer);
    }

    public override Task<SignInResult> TwoFactorRecoveryCodeSignInAsync(string recoveryCode)
    {
        step.Asked.Add($"recovery {recoveryCode}");
        return Task.FromResult(step.Answer);
    }

    public override Task<SignInResult> TwoFactorSignInAsync(string provider, string code, bool isPersistent, bool rememberClient)
    {
        step.Asked.Add($"{provider.ToLowerInvariant()} {code} keep={isPersistent} remember={rememberClient}");
        return Task.FromResult(step.Answer);
    }
}

/// <summary>TempData for one page in a test: what the test puts in is what the page reads.</summary>
internal sealed class HeldTempData : ITempDataProvider
{
    public IDictionary<string, object> LoadTempData(HttpContext context) => new Dictionary<string, object>();

    public void SaveTempData(HttpContext context, IDictionary<string, object> values)
    {
    }
}
