using System.Security.Claims;
using System.Security.Cryptography;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace GeekOAuth.Infrastructure.Repositories;

public class DapperUserStore(IUserRepository repo, ITwoFactorSecretProtector protector, ILogger<DapperUserStore>? logger = null) :
    IUserStore<ApplicationUser>,
    IUserPasswordStore<ApplicationUser>,
    IUserSecurityStampStore<ApplicationUser>,
    IUserEmailStore<ApplicationUser>,
    IUserPhoneNumberStore<ApplicationUser>,
    IUserLockoutStore<ApplicationUser>,
    IUserTwoFactorStore<ApplicationUser>,
    IUserClaimStore<ApplicationUser>,
    IUserRoleStore<ApplicationUser>,
    IUserAuthenticatorKeyStore<ApplicationUser>,
    IUserTwoFactorRecoveryCodeStore<ApplicationUser>,
    IUserAuthenticationTokenStore<ApplicationUser>
{
    // ── IUserStore ──────────────────────────────────────────────────────────

    public async Task<IdentityResult> CreateAsync(ApplicationUser user, CancellationToken ct)
    {
        user.Id = Guid.NewGuid().ToString();
        user.ConcurrencyStamp = Guid.NewGuid().ToString();
        user.SecurityStamp ??= Guid.NewGuid().ToString();
        await repo.CreateAsync(user);
        return IdentityResult.Success;
    }

    public async Task<IdentityResult> UpdateAsync(ApplicationUser user, CancellationToken ct)
    {
        await repo.UpdateAsync(user);
        return IdentityResult.Success;
    }

    public async Task<IdentityResult> DeleteAsync(ApplicationUser user, CancellationToken ct)
    {
        await repo.DeleteAsync(user.Id);
        return IdentityResult.Success;
    }

    public Task<string> GetUserIdAsync(ApplicationUser user, CancellationToken ct) =>
        Task.FromResult(user.Id);

    public Task<string?> GetUserNameAsync(ApplicationUser user, CancellationToken ct) =>
        Task.FromResult(user.UserName);

    public Task SetUserNameAsync(ApplicationUser user, string? userName, CancellationToken ct)
    {
        user.UserName = userName;
        return Task.CompletedTask;
    }

    public Task<string?> GetNormalizedUserNameAsync(ApplicationUser user, CancellationToken ct) =>
        Task.FromResult(user.NormalizedUserName);

    public Task SetNormalizedUserNameAsync(ApplicationUser user, string? normalizedName, CancellationToken ct)
    {
        user.NormalizedUserName = normalizedName;
        return Task.CompletedTask;
    }

    public async Task<ApplicationUser?> FindByIdAsync(string userId, CancellationToken ct) =>
        await repo.FindByIdAsync(userId);

    public async Task<ApplicationUser?> FindByNameAsync(string normalizedUserName, CancellationToken ct) =>
        await repo.FindByNameAsync(normalizedUserName);

    // ── IUserPasswordStore ───────────────────────────────────────────────────

    public async Task<string?> GetPasswordHashAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetPasswordHashAsync(user.Id);

    public async Task SetPasswordHashAsync(ApplicationUser user, string? passwordHash, CancellationToken ct)
    {
        user.PasswordHash = passwordHash;
        await repo.SetPasswordHashAsync(user.Id, passwordHash);
    }

    public Task<bool> HasPasswordAsync(ApplicationUser user, CancellationToken ct) =>
        Task.FromResult(user.PasswordHash != null);

    // ── IUserSecurityStampStore ──────────────────────────────────────────────

    public async Task<string?> GetSecurityStampAsync(ApplicationUser user, CancellationToken ct)
    {
        if (!string.IsNullOrEmpty(user.SecurityStamp))
            return user.SecurityStamp;

        if (string.IsNullOrEmpty(user.Id))
            return null;

        return await repo.GetSecurityStampAsync(user.Id);
    }

    public async Task SetSecurityStampAsync(ApplicationUser user, string stamp, CancellationToken ct)
    {
        user.SecurityStamp = stamp;
        await repo.SetSecurityStampAsync(user.Id, stamp);
    }

    // ── IUserEmailStore ──────────────────────────────────────────────────────

    public Task<string?> GetEmailAsync(ApplicationUser user, CancellationToken ct) =>
        Task.FromResult(user.Email);

    public Task SetEmailAsync(ApplicationUser user, string? email, CancellationToken ct)
    {
        user.Email = email;
        return Task.CompletedTask;
    }

    public async Task<bool> GetEmailConfirmedAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetEmailConfirmedAsync(user.Id);

    public async Task SetEmailConfirmedAsync(ApplicationUser user, bool confirmed, CancellationToken ct)
    {
        user.EmailConfirmed = confirmed;
        await repo.SetEmailConfirmedAsync(user.Id, confirmed);
    }

    public async Task<ApplicationUser?> FindByEmailAsync(string normalizedEmail, CancellationToken ct) =>
        await repo.FindByEmailAsync(normalizedEmail);

    public Task<string?> GetNormalizedEmailAsync(ApplicationUser user, CancellationToken ct) =>
        Task.FromResult(user.NormalizedEmail);

    public Task SetNormalizedEmailAsync(ApplicationUser user, string? normalizedEmail, CancellationToken ct)
    {
        user.NormalizedEmail = normalizedEmail;
        return Task.CompletedTask;
    }

    // ── IUserLockoutStore ────────────────────────────────────────────────────

    public async Task<DateTimeOffset?> GetLockoutEndDateAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetLockoutEndAsync(user.Id);

    public async Task SetLockoutEndDateAsync(ApplicationUser user, DateTimeOffset? lockoutEnd, CancellationToken ct)
    {
        user.LockoutEnd = lockoutEnd;
        await repo.SetLockoutEndAsync(user.Id, lockoutEnd);
    }

    public async Task<int> IncrementAccessFailedCountAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.IncrementAccessFailedCountAsync(user.Id);

    public async Task ResetAccessFailedCountAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.ResetAccessFailedCountAsync(user.Id);

    public async Task<int> GetAccessFailedCountAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetAccessFailedCountAsync(user.Id);

    public async Task<bool> GetLockoutEnabledAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetLockoutEnabledAsync(user.Id);

    public async Task SetLockoutEnabledAsync(ApplicationUser user, bool enabled, CancellationToken ct)
    {
        user.LockoutEnabled = enabled;
        await repo.SetLockoutEnabledAsync(user.Id, enabled);
    }

    // ── IUserTwoFactorStore ──────────────────────────────────────────────────

    public async Task<bool> GetTwoFactorEnabledAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetTwoFactorEnabledAsync(user.Id);

    public async Task SetTwoFactorEnabledAsync(ApplicationUser user, bool enabled, CancellationToken ct)
    {
        user.TwoFactorEnabled = enabled;
        await repo.SetTwoFactorEnabledAsync(user.Id, enabled);
    }

    // ── IUserClaimStore ──────────────────────────────────────────────────────

    public async Task<IList<Claim>> GetClaimsAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetClaimsAsync(user.Id);

    public async Task AddClaimsAsync(ApplicationUser user, IEnumerable<Claim> claims, CancellationToken ct) =>
        await repo.AddClaimsAsync(user.Id, claims);

    public async Task RemoveClaimsAsync(ApplicationUser user, IEnumerable<Claim> claims, CancellationToken ct) =>
        await repo.RemoveClaimsAsync(user.Id, claims);

    public async Task ReplaceClaimAsync(ApplicationUser user, Claim claim, Claim newClaim, CancellationToken ct) =>
        await repo.ReplaceClaimAsync(user.Id, claim, newClaim);

    public Task<IList<ApplicationUser>> GetUsersForClaimAsync(Claim claim, CancellationToken ct) =>
        Task.FromResult<IList<ApplicationUser>>([]);

    // ── IUserRoleStore ───────────────────────────────────────────────────────

    public async Task AddToRoleAsync(ApplicationUser user, string roleName, CancellationToken ct) =>
        await repo.AddToRoleAsync(user.Id, roleName);

    public async Task RemoveFromRoleAsync(ApplicationUser user, string roleName, CancellationToken ct) =>
        await repo.RemoveFromRoleAsync(user.Id, roleName);

    public async Task<IList<string>> GetRolesAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetRolesAsync(user.Id);

    public async Task<bool> IsInRoleAsync(ApplicationUser user, string roleName, CancellationToken ct) =>
        await repo.IsInRoleAsync(user.Id, roleName);

    public async Task<IList<ApplicationUser>> GetUsersInRoleAsync(string roleName, CancellationToken ct) =>
        await repo.GetUsersInRoleAsync(roleName);

    // ── IUserPhoneNumberStore ─────────────────────────────────────────────────
    // Identity asks every two-factor provider whether it applies at each password sign-in of an account with two-factor on,
    // and the phone provider reads the phone number through this store. Without it every such sign-in threw (7 Dec 2026).
    // The values are the user row's own columns, loaded with the user and written by UpdateAsync.

    public Task SetPhoneNumberAsync(ApplicationUser user, string? phoneNumber, CancellationToken ct)
    {
        user.PhoneNumber = phoneNumber;
        return Task.CompletedTask;
    }

    public Task<string?> GetPhoneNumberAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.PhoneNumber);

    public Task<bool> GetPhoneNumberConfirmedAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.PhoneNumberConfirmed);

    public Task SetPhoneNumberConfirmedAsync(ApplicationUser user, bool confirmed, CancellationToken ct)
    {
        user.PhoneNumberConfirmed = confirmed;
        return Task.CompletedTask;
    }

    // ── IUserAuthenticatorKeyStore ────────────────────────────────────────────

    public async Task SetAuthenticatorKeyAsync(ApplicationUser user, string key, CancellationToken ct) =>
        await repo.SetAuthenticatorKeyAsync(user.Id, protector.ProtectKey(user.Id, key));

    public async Task<string?> GetAuthenticatorKeyAsync(ApplicationUser user, CancellationToken ct)
    {
        var stored = await repo.GetAuthenticatorKeyAsync(user.Id);
        if (string.IsNullOrEmpty(stored)) return stored;

        string key;
        if (protector.IsProtectedKey(stored))
        {
            try
            {
                key = protector.UnprotectKey(user.Id, stored);
            }
            catch (CryptographicException ex)
            {
                // Tampered, another user's, or written with a key that is no longer configured. It is never read as plaintext, and
                // with no key no code verifies, so the account fails closed: sign-in says the code is wrong instead of failing with
                // a 500. The log says why, so the person can be helped.
                (logger ?? NullLogger<DapperUserStore>.Instance).LogError(
                    "The authenticator key of user {UserId} cannot be decrypted with the configured two-factor keys: {Reason}",
                    user.Id, ex.Message);
                return null;
            }

            if (protector.IsUnderCurrentKey(stored)) return key;
        }
        else
        {
            // A row written before encryption existed carries no prefix.
            key = stored;
        }

        // Re-encrypted under the configured key, only if the row is unchanged: a key removed or replaced meanwhile (two-factor
        // turned off at the same moment) is never written back.
        await repo.TryReplaceAuthenticatorKeyAsync(user.Id, stored, protector.ProtectKey(user.Id, key));
        return key;
    }

    // ── IUserTwoFactorRecoveryCodeStore ───────────────────────────────────────

    public async Task ReplaceCodesAsync(ApplicationUser user, IEnumerable<string> recoveryCodes, CancellationToken ct) =>
        await repo.ReplaceRecoveryCodesAsync(user.Id, recoveryCodes.Select(protector.HashRecoveryCode).ToList());

    public async Task<bool> RedeemCodeAsync(ApplicationUser user, string code, CancellationToken ct)
    {
        // Compare-and-set, retried: a concurrent redemption changes the stored value, and the loser re-reads
        // and finds the code already gone, so a recovery code can only ever be spent once.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var stored = (await repo.GetRecoveryCodesAsync(user.Id)).ToList();
            var matched = stored.FindIndex(entry => protector.MatchesRecoveryCode(entry, code));
            if (matched < 0) return false;

            // Any legacy plaintext entries still in the list are hashed as they are rewritten.
            var remaining = stored
                .Where((_, index) => index != matched)
                .Select(entry => protector.IsHashedRecoveryCode(entry) ? entry : protector.HashRecoveryCode(entry))
                .ToList();

            if (await repo.TryReplaceRecoveryCodesAsync(user.Id, stored, remaining)) return true;
        }

        // Still contended after three tries: the code was not spent, and this attempt counts as a failed one.
        return false;
    }

    public async Task<int> CountCodesAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.CountRecoveryCodesAsync(user.Id);

    // ── IUserAuthenticationTokenStore ────────────────────────────────────────

    public async Task SetTokenAsync(ApplicationUser user, string loginProvider, string name, string? value, CancellationToken ct) =>
        await repo.SetTokenAsync(user.Id, loginProvider, name, value);

    public async Task RemoveTokenAsync(ApplicationUser user, string loginProvider, string name, CancellationToken ct) =>
        await repo.RemoveTokenAsync(user.Id, loginProvider, name);

    public async Task<string?> GetTokenAsync(ApplicationUser user, string loginProvider, string name, CancellationToken ct) =>
        await repo.GetTokenAsync(user.Id, loginProvider, name);

    public void Dispose() { }
}
