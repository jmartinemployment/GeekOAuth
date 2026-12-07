using System.Reflection;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Infrastructure.Repositories;
using GeekOAuth.Infrastructure.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace GeekOAuth.IntegrationTests;

/// <summary>
/// At a password sign-in of an account with two-factor on, Identity asks every registered two-factor provider whether it
/// applies, and each reads the account through the user store. On 7 Dec 2026 every account got two-factor, and every password
/// sign-in threw "Store does not implement IUserPhoneNumberStore", because the phone provider could not read the number.
/// This runs that question against the real DapperUserStore, as production has it (AddDefaultTokenProviders).
/// </summary>
public sealed class SignInProvidersTests
{
    [Fact]
    public async Task Every_registered_provider_can_be_asked_about_an_account_with_two_factor()
    {
        var repo = DispatchProxy.Create<IUserRepository, Rows>();
        var protector = new TwoFactorSecretProtector(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [TwoFactorSecretProtector.ConfigurationKey] = Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray()),
            })
            .Build());

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDataProtection();
        services.AddScoped<IUserStore<ApplicationUser>>(_ => new DapperUserStore(repo, protector));
        services.AddIdentityCore<ApplicationUser>().AddDefaultTokenProviders();
        using var provider = services.BuildServiceProvider();
        var users = provider.GetRequiredService<UserManager<ApplicationUser>>();

        var user = new ApplicationUser
        {
            Id = "user-1",
            UserName = "person@test.local",
            Email = "person@test.local",
            EmailConfirmed = true,
            TwoFactorEnabled = true,
            PhoneNumber = "+15550109999",
            PhoneNumberConfirmed = false,
        };

        var valid = await users.GetValidTwoFactorProvidersAsync(user);

        Assert.Contains(TokenOptions.DefaultEmailProvider, valid);
        Assert.DoesNotContain(TokenOptions.DefaultPhoneProvider, valid); // the number is not confirmed
        Assert.DoesNotContain(TokenOptions.DefaultAuthenticatorProvider, valid); // no app key
    }

    [Fact]
    public void The_user_store_implements_every_store_the_default_providers_read() =>
        Assert.True(typeof(IUserPhoneNumberStore<ApplicationUser>).IsAssignableFrom(typeof(DapperUserStore))
            && typeof(IUserEmailStore<ApplicationUser>).IsAssignableFrom(typeof(DapperUserStore))
            && typeof(IUserAuthenticatorKeyStore<ApplicationUser>).IsAssignableFrom(typeof(DapperUserStore)));

    /// <summary>The repository calls the providers' questions make; anything else throws, so a new one shows up here.</summary>
    public class Rows : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod!.Name switch
        {
            nameof(IUserRepository.GetEmailConfirmedAsync) => Task.FromResult(true),
            nameof(IUserRepository.GetTwoFactorEnabledAsync) => Task.FromResult(true),
            nameof(IUserRepository.GetAuthenticatorKeyAsync) => Task.FromResult<string?>(null),
            nameof(IUserRepository.GetSecurityStampAsync) => Task.FromResult<string?>("stamp"),
            _ => throw new NotSupportedException($"{targetMethod.Name} is not part of choosing a two-factor provider."),
        };
    }
}
