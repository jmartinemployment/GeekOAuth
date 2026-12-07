using System.Reflection;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Infrastructure.Security;
using GeekOAuth.Server.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: the stored rows are held in memory, compare-and-set included.
public sealed class TwoFactorSecretMigrationTests
{
    private static string KeyOf(byte seed) => Convert.ToBase64String(Enumerable.Range(0, 32).Select(i => (byte)(i + seed)).ToArray());

    private static TwoFactorSecretProtector ProtectorFor(byte seed, byte? previous = null) =>
        new(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [TwoFactorSecretProtector.ConfigurationKey] = KeyOf(seed),
                [TwoFactorSecretProtector.PreviousConfigurationKey] = previous is { } p ? KeyOf(p) : null,
            })
            .Build());

    [Fact]
    public async Task Plaintext_and_previous_key_secrets_are_protected_under_the_current_key_and_the_rest_is_left_alone()
    {
        var old = ProtectorFor(1);
        var current = ProtectorFor(2, previous: 1);
        var stranger = ProtectorFor(9);

        var repo = DispatchProxy.Create<IUserRepository, Rows>();
        var rows = (Rows)(object)repo;
        rows.Set("plain", "AuthenticatorKey", "JBSWY3DPEHPK3PXP");
        rows.Set("previous", "AuthenticatorKey", old.ProtectKey("previous", "KEYPREVIOUS"));
        var alreadyCurrent = current.ProtectKey("current", "KEYCURRENT");
        rows.Set("current", "AuthenticatorKey", alreadyCurrent);
        var unreadable = stranger.ProtectKey("lost", "KEYLOST");
        rows.Set("lost", "AuthenticatorKey", unreadable);
        rows.Set("plain", "RecoveryCodes", "aaaaa-11111;bbbbb-22222");
        var hashedList = $"{current.HashRecoveryCode("ccccc-33333")};{current.HashRecoveryCode("ddddd-44444")}";
        rows.Set("current", "RecoveryCodes", hashedList);
        rows.Set("mixed", "RecoveryCodes", $"{old.HashRecoveryCode("eeeee-55555")};fffff-66666");

        var outcome = await TwoFactorSecretMigration.RunAsync(repo, current, NullLogger.Instance);

        Assert.Equal(new TwoFactorSecretMigration.Outcome(KeysEncrypted: 2, CodeListsHashed: 2, Unreadable: 1), outcome);

        Assert.True(current.IsUnderCurrentKey(rows.Get("plain", "AuthenticatorKey")));
        Assert.Equal("JBSWY3DPEHPK3PXP", current.UnprotectKey("plain", rows.Get("plain", "AuthenticatorKey")));
        Assert.True(current.IsUnderCurrentKey(rows.Get("previous", "AuthenticatorKey")));
        Assert.Equal("KEYPREVIOUS", current.UnprotectKey("previous", rows.Get("previous", "AuthenticatorKey")));
        Assert.Equal(alreadyCurrent, rows.Get("current", "AuthenticatorKey"));
        Assert.Equal(unreadable, rows.Get("lost", "AuthenticatorKey"));

        var plainCodes = rows.Get("plain", "RecoveryCodes").Split(';');
        Assert.All(plainCodes, entry => Assert.True(current.IsHashedRecoveryCode(entry)));
        Assert.True(current.MatchesRecoveryCode(plainCodes[0], "aaaaa-11111"));
        Assert.Equal(hashedList, rows.Get("current", "RecoveryCodes"));
        var mixed = rows.Get("mixed", "RecoveryCodes").Split(';');
        Assert.True(current.MatchesRecoveryCode(mixed[0], "eeeee-55555"));
        Assert.True(current.MatchesRecoveryCode(mixed[1], "fffff-66666"));
        Assert.DoesNotContain("fffff-66666", rows.Get("mixed", "RecoveryCodes"));
    }

    [Fact]
    public async Task A_second_run_changes_nothing()
    {
        var current = ProtectorFor(2);
        var repo = DispatchProxy.Create<IUserRepository, Rows>();
        var rows = (Rows)(object)repo;
        rows.Set("plain", "AuthenticatorKey", "JBSWY3DPEHPK3PXP");
        rows.Set("plain", "RecoveryCodes", "aaaaa-11111");

        await TwoFactorSecretMigration.RunAsync(repo, current, NullLogger.Instance);
        var key = rows.Get("plain", "AuthenticatorKey");
        var codes = rows.Get("plain", "RecoveryCodes");

        Assert.Equal(new TwoFactorSecretMigration.Outcome(0, 0, 0), await TwoFactorSecretMigration.RunAsync(repo, current, NullLogger.Instance));
        Assert.Equal(key, rows.Get("plain", "AuthenticatorKey"));
        Assert.Equal(codes, rows.Get("plain", "RecoveryCodes"));
    }

    /// <summary>The token rows the pass reads and replaces; any other repository member throws.</summary>
    public class Rows : DispatchProxy
    {
        private readonly Dictionary<(string User, string Name), string> _rows = [];

        public void Set(string user, string name, string value) => _rows[(user, name)] = value;

        public string Get(string user, string name) => _rows[(user, name)];

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            switch (targetMethod!.Name)
            {
                case nameof(IUserRepository.GetTwoFactorSecretsAsync):
                    return Task.FromResult<IReadOnlyList<TwoFactorSecretRow>>(
                        _rows.Select(row => new TwoFactorSecretRow(row.Key.User, row.Key.Name, row.Value)).ToList());
                case nameof(IUserRepository.TryReplaceAuthenticatorKeyAsync):
                    return Task.FromResult(Replace((string)args![0]!, "AuthenticatorKey", (string)args[1]!, (string)args[2]!));
                case nameof(IUserRepository.TryReplaceRecoveryCodesAsync):
                    return Task.FromResult(Replace(
                        (string)args![0]!, "RecoveryCodes",
                        string.Join(';', (IReadOnlyList<string>)args[1]!), string.Join(';', (IReadOnlyList<string>)args[2]!)));
                default:
                    throw new NotSupportedException($"{targetMethod.Name} is not used by the two-factor secret pass.");
            }
        }

        private bool Replace(string user, string name, string expected, string replacement)
        {
            if (!_rows.TryGetValue((user, name), out var stored) || stored != expected) return false;
            _rows[(user, name)] = replacement;
            return true;
        }
    }
}
