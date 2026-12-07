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

    private static TwoFactorSecretProtector ProtectorFor(string? key, string? previous = null) =>
        new(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [TwoFactorSecretProtector.ConfigurationKey] = key,
                [TwoFactorSecretProtector.PreviousConfigurationKey] = previous,
            })
            .Build());

    /// <summary>The same value in the format written before key ids: <c>enc:v2:&lt;id&gt;:</c> becomes <c>enc:v1:</c>, <c>h2:&lt;id&gt;:</c> becomes <c>h1:</c>.</summary>
    private static string WithoutKeyId(string stored)
    {
        var prefix = stored.StartsWith("enc:v2:", StringComparison.Ordinal) ? "enc:v2:" : "h2:";
        var rest = stored[prefix.Length..];
        return (prefix == "enc:v2:" ? "enc:v1:" : "h1:") + rest[(rest.IndexOf(':') + 1)..];
    }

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

        Assert.StartsWith("h2:", hash);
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

    [Fact]
    public void Rotation_ReadsValuesUnderThePreviousKey_AndWritesUnderTheNewOne()
    {
        var old = Protector(seed: 1);
        var key = old.ProtectKey("user-1", "ABC");
        var code = old.HashRecoveryCode("abcde-12345");
        var rotated = ProtectorFor(KeyOf(2), previous: KeyOf(1));

        Assert.Equal("ABC", rotated.UnprotectKey("user-1", key));
        Assert.False(rotated.IsUnderCurrentKey(key));
        Assert.True(rotated.IsUnderCurrentKey(rotated.ProtectKey("user-1", "ABC")));
        Assert.True(rotated.MatchesRecoveryCode(code, "abcde-12345"));
        Assert.False(rotated.MatchesRecoveryCode(code, "abcde-12346"));
        Assert.Contains(rotated.CurrentKeyId, rotated.HashRecoveryCode("abcde-12345"));
    }

    [Fact]
    public void AKeyThatIsNeitherConfiguredKey_IsRefusedByName_NotTriedBlindly()
    {
        var stored = Protector(seed: 1).ProtectKey("user-1", "ABC");
        var other = ProtectorFor(KeyOf(2), previous: KeyOf(3));

        var refusal = Assert.ThrowsAny<CryptographicException>(() => other.UnprotectKey("user-1", stored));
        Assert.Contains("neither", refusal.Message);
        Assert.False(other.MatchesRecoveryCode(Protector(seed: 1).HashRecoveryCode("abcde-12345"), "abcde-12345"));
    }

    [Fact]
    public void ValuesWrittenBeforeKeyIds_AreReadUnderEitherKey()
    {
        var old = Protector(seed: 1);
        var legacyKey = WithoutKeyId(old.ProtectKey("user-1", "ABC"));
        var legacyCode = WithoutKeyId(old.HashRecoveryCode("abcde-12345"));
        Assert.StartsWith("enc:v1:", legacyKey);
        Assert.StartsWith("h1:", legacyCode);

        Assert.Equal("ABC", old.UnprotectKey("user-1", legacyKey));
        Assert.True(old.MatchesRecoveryCode(legacyCode, "abcde-12345"));

        var rotated = ProtectorFor(KeyOf(2), previous: KeyOf(1));
        Assert.Equal("ABC", rotated.UnprotectKey("user-1", legacyKey));
        Assert.True(rotated.MatchesRecoveryCode(legacyCode, "abcde-12345"));
        Assert.False(rotated.IsUnderCurrentKey(legacyKey));
    }

    [Fact]
    public void ThePreviousKey_CannotBeTheCurrentOne() =>
        Assert.Throws<InvalidOperationException>(() => ProtectorFor(KeyOf(1), previous: KeyOf(1)));

    // ── Store ──────────────────────────────────────────────────────────────

    private static readonly ApplicationUser User = new() { Id = "user-1" };

    [Fact]
    public async Task Store_EncryptsTheKeyOnWrite()
    {
        var (store, repo) = NewStore();
        await store.SetAuthenticatorKeyAsync(User, "JBSWY3DPEHPK3PXP", default);

        Assert.StartsWith("enc:v2:", repo.AuthenticatorKey);
        Assert.Equal("JBSWY3DPEHPK3PXP", await store.GetAuthenticatorKeyAsync(User, default));
    }

    [Fact]
    public async Task Store_EncryptsALegacyPlaintextKeyOnFirstRead()
    {
        var (store, repo) = NewStore();
        repo.AuthenticatorKey = "JBSWY3DPEHPK3PXP";

        Assert.Equal("JBSWY3DPEHPK3PXP", await store.GetAuthenticatorKeyAsync(User, default));
        Assert.StartsWith("enc:v2:", repo.AuthenticatorKey);
        Assert.Equal("JBSWY3DPEHPK3PXP", await store.GetAuthenticatorKeyAsync(User, default));
    }

    [Fact]
    public async Task Store_ReEncryptsAKeyUnderThePreviousKeyWhenRead()
    {
        var repo = DispatchProxy.Create<IUserRepository, FakeRepository>();
        var fake = (FakeRepository)(object)repo;
        fake.AuthenticatorKey = Protector(seed: 1).ProtectKey(User.Id, "JBSWY3DPEHPK3PXP");
        var rotated = ProtectorFor(KeyOf(2), previous: KeyOf(1));
        var store = new DapperUserStore(repo, rotated);

        Assert.Equal("JBSWY3DPEHPK3PXP", await store.GetAuthenticatorKeyAsync(User, default));
        Assert.True(rotated.IsUnderCurrentKey(fake.AuthenticatorKey!));
        Assert.Equal("JBSWY3DPEHPK3PXP", await store.GetAuthenticatorKeyAsync(User, default));
    }

    [Fact]
    public async Task Store_FailsClosedOnAKeyItCannotDecrypt_AndLeavesTheRowAlone()
    {
        var (store, repo) = NewStore();
        var unreadable = Protector(seed: 9).ProtectKey(User.Id, "JBSWY3DPEHPK3PXP");
        repo.AuthenticatorKey = unreadable;

        Assert.Null(await store.GetAuthenticatorKeyAsync(User, default));
        Assert.Equal(unreadable, repo.AuthenticatorKey);
    }

    [Fact]
    public async Task Store_NeverReadsACorruptedKeyAsPlaintext()
    {
        var (store, repo) = NewStore();
        await store.SetAuthenticatorKeyAsync(User, "JBSWY3DPEHPK3PXP", default);
        var corrupted = repo.AuthenticatorKey![..^3] + "AAA";
        repo.AuthenticatorKey = corrupted;

        // No key, so no code verifies: the account fails closed instead of throwing a 500, and nothing is rewritten.
        Assert.Null(await store.GetAuthenticatorKeyAsync(User, default));
        Assert.Equal(corrupted, repo.AuthenticatorKey);
    }

    [Fact]
    public async Task Store_HashesRecoveryCodesOnWrite()
    {
        var (store, repo) = NewStore();
        await store.ReplaceCodesAsync(User, ["aaaaa-11111", "bbbbb-22222"], default);

        Assert.All(repo.RecoveryCodes, entry => Assert.StartsWith("h2:", entry));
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
        Assert.All(repo.RecoveryCodes, entry => Assert.StartsWith("h2:", entry));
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
                    case nameof(IUserRepository.TryReplaceAuthenticatorKeyAsync):
                        var keyUnchanged = AuthenticatorKey == (string?)args![1];
                        if (keyUnchanged) AuthenticatorKey = (string?)args[2];
                        return Task.FromResult(keyUnchanged);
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
