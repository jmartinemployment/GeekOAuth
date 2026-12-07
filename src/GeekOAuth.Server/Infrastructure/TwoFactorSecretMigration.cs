using System.Security.Cryptography;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>
/// Once the app has started: every authenticator key not yet encrypted under the configured key is encrypted (plaintext
/// rows from before encryption, and rows under the previous key while rotating), and every plaintext recovery code is
/// hashed. Each row is replaced only if it is unchanged since it was read, so a person turning two-factor off or using a
/// code at the same moment is never overwritten. A key no configured key decrypts is counted and logged, and left alone.
/// A failure is logged and does not stop the app: the same work also happens per account when it is next read.
/// </summary>
public class TwoFactorSecretMigration(
    IServiceScopeFactory scopeFactory,
    IHostApplicationLifetime lifetime,
    ILogger<TwoFactorSecretMigration> logger) : ApplicationStartedHostedService(lifetime)
{
    public sealed record Outcome(int KeysEncrypted, int CodeListsHashed, int Unreadable);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var outcome = await RunAsync(
                scope.ServiceProvider.GetRequiredService<IUserRepository>(),
                scope.ServiceProvider.GetRequiredService<ITwoFactorSecretProtector>(),
                logger);
            logger.LogInformation(
                "Two-factor secrets: {Keys} authenticator key(s) encrypted under the configured key, {Codes} recovery-code list(s) hashed, {Unreadable} key(s) unreadable",
                outcome.KeysEncrypted, outcome.CodeListsHashed, outcome.Unreadable);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "The pass that protects stored two-factor secrets failed; they are still protected per account as they are read");
        }
    }

    public static async Task<Outcome> RunAsync(IUserRepository repo, ITwoFactorSecretProtector protector, ILogger logger)
    {
        int keys = 0, codes = 0, unreadable = 0;
        foreach (var row in await repo.GetTwoFactorSecretsAsync())
        {
            if (row.Name == "AuthenticatorKey")
            {
                if (protector.IsUnderCurrentKey(row.Value)) continue;

                string key;
                if (protector.IsProtectedKey(row.Value))
                {
                    try
                    {
                        key = protector.UnprotectKey(row.UserId, row.Value);
                    }
                    catch (CryptographicException ex)
                    {
                        unreadable++;
                        logger.LogError("The authenticator key of user {UserId} cannot be decrypted with the configured two-factor keys: {Reason}", row.UserId, ex.Message);
                        continue;
                    }
                }
                else
                {
                    key = row.Value;
                }

                if (await repo.TryReplaceAuthenticatorKeyAsync(row.UserId, row.Value, protector.ProtectKey(row.UserId, key))) keys++;
            }
            else if (row.Name == "RecoveryCodes")
            {
                var entries = row.Value.Split(';');
                if (entries.All(protector.IsHashedRecoveryCode)) continue;

                var hashed = entries.Select(entry => protector.IsHashedRecoveryCode(entry) ? entry : protector.HashRecoveryCode(entry)).ToList();
                if (await repo.TryReplaceRecoveryCodesAsync(row.UserId, entries, hashed)) codes++;
            }
        }

        return new Outcome(keys, codes, unreadable);
    }
}
