using System.Reflection;
using System.Security.Cryptography;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Infrastructure.Repositories;
using GeekOAuth.Infrastructure.Security;
using GeekOAuth.Pages.Account;
using GeekOAuth.Server.Extensions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: the store runs against an in-memory repository.
public sealed class TwoFactorTests
{
    private static string KeyOf(byte seed) => Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)(i + seed)).ToArray());

    private static TwoFactorSecretProtector ProtectorFor(string? key) =>
        new(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { [TwoFactorSecretProtector.ConfigurationKey] = key })
            .Build());

    private static TwoFactorSecretProtector Protector(byte seed = 1) => ProtectorFor(KeyOf(seed));

    // ── Protector ──────────────────────────────────────────────────────────

    [Fact]
    public void Key_RoundTrips_AndIsNotStoredAsPlaintext()
    {
        var protector = Protector();
        var stored = protector.ProtectKey("user-1", "JBSWY3DPEHPK3PXP");

        Assert.True(protector.IsProtectedKey(stored));
        Assert.DoesNotContain("JBSWY3DPEHPK3PXP", stored);
        Assert.Equal("JBSWY3DPEHPK3PXP", protector.UnprotectKey("user-1", stored));
    }

    [Fact]
    public void Key_EncryptsDifferentlyEachTime()
    {
        var protector = Protector();
        Assert.NotEqual(protector.ProtectKey("user-1", "ABC"), protector.ProtectKey("user-1", "ABC"));
    }

    [Fact]
    public void Key_CannotBeMovedToAnotherUser()
    {
        var protector = Protector();
        var stored = protector.ProtectKey("user-1", "ABC");
        Assert.ThrowsAny<CryptographicException>(() => protector.UnprotectKey("user-2", stored));
    }

    [Fact]
    public void Key_TamperingAndAWrongMasterKeyAreRejected()
    {
        var stored = Protector().ProtectKey("user-1", "ABC");
        var flipped = stored[..^2] + (stored[^2] == 'A' ? "B" : "A") + stored[^1];

        Assert.ThrowsAny<CryptographicException>(() => Protector().UnprotectKey("user-1", flipped));
        Assert.ThrowsAny<CryptographicException>(() => Protector(seed: 9).UnprotectKey("user-1", stored));
    }

    [Fact]
    public void LegacyPlaintextKey_IsNotMistakenForProtected()
    {
        var protector = Protector();
        Assert.False(protector.IsProtectedKey("JBSWY3DPEHPK3PXP"));
        Assert.Throws<CryptographicException>(() => protector.UnprotectKey("user-1", "JBSWY3DPEHPK3PXP"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not base64 !!")]
    [InlineData("AAAA")]
    public void Protector_RefusesAMissingOrMalformedKey(string? key) =>
        Assert.Throws<InvalidOperationException>(() => ProtectorFor(key));

    [Fact]
    public void RecoveryCode_IsHashedKeyedAndMatchedInConstantTime()
    {
        var protector = Protector();
        var hash = protector.HashRecoveryCode("abcde-12345");

        Assert.StartsWith("h1:", hash);
        Assert.DoesNotContain("abcde", hash);
        Assert.True(protector.IsHashedRecoveryCode(hash));
        Assert.True(protector.MatchesRecoveryCode(hash, "abcde-12345"));
        Assert.False(protector.MatchesRecoveryCode(hash, "abcde-12346"));
        Assert.NotEqual(hash, Protector(seed: 9).HashRecoveryCode("abcde-12345"));
    }

    [Fact]
    public void LegacyPlaintextRecoveryCode_StillMatches()
    {
        var protector = Protector();
        Assert.False(protector.IsHashedRecoveryCode("abcde-12345"));
        Assert.True(protector.MatchesRecoveryCode("abcde-12345", "abcde-12345"));
        Assert.False(protector.MatchesRecoveryCode("abcde-12345", "abcde-12346"));
    }

    // ── Store ──────────────────────────────────────────────────────────────

    private static readonly ApplicationUser User = new() { Id = "user-1" };

    [Fact]
    public async Task Store_EncryptsTheKeyOnWrite()
    {
        var (store, repo) = NewStore();
        await store.SetAuthenticatorKeyAsync(User, "JBSWY3DPEHPK3PXP", default);

        Assert.StartsWith("enc:v1:", repo.AuthenticatorKey);
        Assert.Equal("JBSWY3DPEHPK3PXP", await store.GetAuthenticatorKeyAsync(User, default));
    }

    [Fact]
    public async Task Store_EncryptsALegacyPlaintextKeyOnFirstRead()
    {
        var (store, repo) = NewStore();
        repo.AuthenticatorKey = "JBSWY3DPEHPK3PXP";

        Assert.Equal("JBSWY3DPEHPK3PXP", await store.GetAuthenticatorKeyAsync(User, default));
        Assert.StartsWith("enc:v1:", repo.AuthenticatorKey);
        Assert.Equal("JBSWY3DPEHPK3PXP", await store.GetAuthenticatorKeyAsync(User, default));
    }

    [Fact]
    public async Task Store_NeverReadsACorruptedKeyAsPlaintext()
    {
        var (store, repo) = NewStore();
        await store.SetAuthenticatorKeyAsync(User, "JBSWY3DPEHPK3PXP", default);
        repo.AuthenticatorKey = repo.AuthenticatorKey![..^3] + "AAA";

        await Assert.ThrowsAnyAsync<CryptographicException>(() => store.GetAuthenticatorKeyAsync(User, default));
    }

    [Fact]
    public async Task Store_HashesRecoveryCodesOnWrite()
    {
        var (store, repo) = NewStore();
        await store.ReplaceCodesAsync(User, ["aaaaa-11111", "bbbbb-22222"], default);

        Assert.All(repo.RecoveryCodes, entry => Assert.StartsWith("h1:", entry));
        Assert.DoesNotContain("aaaaa", string.Join(';', repo.RecoveryCodes));
        Assert.Equal(2, await store.CountCodesAsync(User, default));
    }

    [Fact]
    public async Task Store_RecoveryCodeWorksOnce()
    {
        var (store, _) = NewStore();
        await store.ReplaceCodesAsync(User, ["aaaaa-11111", "bbbbb-22222"], default);

        Assert.False(await store.RedeemCodeAsync(User, "zzzzz-99999", default));
        Assert.True(await store.RedeemCodeAsync(User, "aaaaa-11111", default));
        Assert.False(await store.RedeemCodeAsync(User, "aaaaa-11111", default));
        Assert.True(await store.RedeemCodeAsync(User, "bbbbb-22222", default));
        Assert.Equal(0, await store.CountCodesAsync(User, default));
    }

    [Fact]
    public async Task Store_ConcurrentRedemptionsOfOneCode_SucceedExactlyOnce()
    {
        var (store, _) = NewStore();
        await store.ReplaceCodesAsync(User, ["aaaaa-11111", "bbbbb-22222"], default);

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => store.RedeemCodeAsync(User, "aaaaa-11111", default)));

        Assert.Equal(1, results.Count(r => r));
        Assert.Equal(1, await store.CountCodesAsync(User, default));
    }

    [Fact]
    public async Task Store_RedeemingALegacyCodeHashesTheRest()
    {
        var (store, repo) = NewStore();
        repo.RecoveryCodes = ["aaaaa-11111", "bbbbb-22222", "ccccc-33333"];

        Assert.True(await store.RedeemCodeAsync(User, "bbbbb-22222", default));

        Assert.Equal(2, repo.RecoveryCodes.Count);
        Assert.All(repo.RecoveryCodes, entry => Assert.StartsWith("h1:", entry));
        Assert.True(await store.RedeemCodeAsync(User, "aaaaa-11111", default));
        Assert.True(await store.RedeemCodeAsync(User, "ccccc-33333", default));
    }

    // ── Identity wiring ────────────────────────────────────────────────────

    [Fact]
    public async Task Identity_RegistersTheTwoFactorCookies()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddGeekIdentity(new TestEnvironment());
        await using var provider = services.BuildServiceProvider();

        var schemes = provider.GetRequiredService<IAuthenticationSchemeProvider>();

        Assert.NotNull(await schemes.GetSchemeAsync(IdentityConstants.TwoFactorUserIdScheme));
        Assert.NotNull(await schemes.GetSchemeAsync(IdentityConstants.TwoFactorRememberMeScheme));
        Assert.Contains(services, d => d.ServiceType == typeof(ITwoFactorSecurityStampValidator));
    }

    // ── Code parsing ───────────────────────────────────────────────────────

    [Theory]
    [InlineData("123456", true)]
    [InlineData("123 456", true)]
    [InlineData("123-456", true)]
    [InlineData("12345", false)]
    [InlineData("1234567", false)]
    [InlineData("12345a", false)]
    [InlineData("abcde-12345", false)]
    public void TwoFactorCode_AuthenticatorCodeIsExactlySixDigits(string raw, bool expected) =>
        Assert.Equal(expected, TwoFactorCode.Parse(raw).IsAuthenticatorCode);

    [Fact]
    public void TwoFactorCode_KeepsTheHyphenForRecoveryCodes()
    {
        var code = TwoFactorCode.Parse("abcde - 12345");
        Assert.Equal("abcde-12345", code.Spaceless);
        Assert.Equal("abcde12345", code.Digits);
    }

    // ── Helpers ────────────────────────────────────────────────────────────

    private static (DapperUserStore Store, FakeRepository Repo) NewStore()
    {
        var repo = DispatchProxy.Create<IUserRepository, FakeRepository>();
        return (new DapperUserStore(repo, Protector()), (FakeRepository)(object)repo);
    }

    private sealed class TestEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "GeekOAuth.Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    /// <summary>In-memory stand-in for the token rows; any member the two-factor store does not use throws.</summary>
    public class FakeRepository : DispatchProxy
    {
        private readonly object _gate = new();

        public string? AuthenticatorKey { get; set; }
        public List<string> RecoveryCodes { get; set; } = [];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            lock (_gate)
            {
                switch (targetMethod!.Name)
                {
                    case nameof(IUserRepository.GetAuthenticatorKeyAsync):
                        return Task.FromResult(AuthenticatorKey);
                    case nameof(IUserRepository.SetAuthenticatorKeyAsync):
                        AuthenticatorKey = (string?)args![1];
                        return Task.CompletedTask;
                    case nameof(IUserRepository.GetRecoveryCodesAsync):
                        return Task.FromResult<IEnumerable<string>>(RecoveryCodes.ToList());
                    case nameof(IUserRepository.ReplaceRecoveryCodesAsync):
                        RecoveryCodes = ((IEnumerable<string>)args![1]!).ToList();
                        return Task.CompletedTask;
                    case nameof(IUserRepository.CountRecoveryCodesAsync):
                        return Task.FromResult(RecoveryCodes.Count);
                    case nameof(IUserRepository.TryReplaceRecoveryCodesAsync):
                        var unchanged = RecoveryCodes.SequenceEqual((IReadOnlyList<string>)args![1]!);
                        if (unchanged) RecoveryCodes = ((IReadOnlyList<string>)args[2]!).ToList();
                        return Task.FromResult(unchanged);
                    default:
                        throw new NotSupportedException($"{targetMethod.Name} is not used by the two-factor store.");
                }
            }
        }
    }
}
