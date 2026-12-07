using System.Security.Claims;
using GeekOAuth.Abstractions.Models;

namespace GeekOAuth.Abstractions.Repositories;

public interface IUserRepository
{
    Task<ApplicationUser?> FindByIdAsync(string userId);
    Task<ApplicationUser?> FindByNameAsync(string normalizedUserName);
    Task<ApplicationUser?> FindByEmailAsync(string normalizedEmail);
    Task CreateAsync(ApplicationUser user);
    Task UpdateAsync(ApplicationUser user);
    Task DeleteAsync(string userId);

    Task<string?> GetPasswordHashAsync(string userId);
    Task SetPasswordHashAsync(string userId, string? passwordHash);

    Task<string?> GetSecurityStampAsync(string userId);
    Task SetSecurityStampAsync(string userId, string stamp);

    Task<bool> GetEmailConfirmedAsync(string userId);
    Task SetEmailConfirmedAsync(string userId, bool confirmed);

    Task<DateTimeOffset?> GetLockoutEndAsync(string userId);
    Task SetLockoutEndAsync(string userId, DateTimeOffset? lockoutEnd);
    Task<int> GetAccessFailedCountAsync(string userId);
    Task<int> IncrementAccessFailedCountAsync(string userId);
    Task ResetAccessFailedCountAsync(string userId);
    Task<bool> GetLockoutEnabledAsync(string userId);
    Task SetLockoutEnabledAsync(string userId, bool enabled);

    Task<bool> GetTwoFactorEnabledAsync(string userId);
    Task SetTwoFactorEnabledAsync(string userId, bool enabled);

    /// <summary>Turns two-factor on for every account that has it off, and answers how many it changed.</summary>
    Task<int> EnableTwoFactorForEveryoneAsync();

    /// <summary>Adds the first_name and last_name columns where the table was made before them. Safe to run on every start.</summary>
    Task EnsureProfileColumnsAsync();

    Task<string?> GetAuthenticatorKeyAsync(string userId);
    Task SetAuthenticatorKeyAsync(string userId, string? key);

    /// <summary>Replaces the stored authenticator key only if it is still <paramref name="expected"/>; false when it changed meanwhile.</summary>
    Task<bool> TryReplaceAuthenticatorKeyAsync(string userId, string expected, string replacement);

    Task<IList<string>> GetRolesAsync(string userId);

    /// <summary>Gives the account the role. Throws when asp_net_roles has no such role, so a grant never silently does nothing.</summary>
    Task AddToRoleAsync(string userId, string normalizedRoleName);
    Task RemoveFromRoleAsync(string userId, string normalizedRoleName);
    Task<bool> IsInRoleAsync(string userId, string normalizedRoleName);
    Task<IList<ApplicationUser>> GetUsersInRoleAsync(string normalizedRoleName);

    /// <summary>
    /// Adds a row to asp_net_roles for each name that has none, normalized as Identity normalizes a role name (upper invariant).
    /// A row that exists is left as it is. Safe to run on every start.
    /// </summary>
    Task EnsureRolesAsync(IEnumerable<string> roleNames);

    Task<bool> RoleExistsAsync(string normalizedRoleName);

    /// <summary>Every account, ordered by email.</summary>
    Task<IReadOnlyList<ApplicationUser>> ListUsersAsync();

    /// <summary>Every role every account holds, in one query.</summary>
    Task<IReadOnlyList<UserRoleRow>> GetAllUserRolesAsync();

    Task<IList<Claim>> GetClaimsAsync(string userId);
    Task AddClaimsAsync(string userId, IEnumerable<Claim> claims);
    Task RemoveClaimsAsync(string userId, IEnumerable<Claim> claims);
    Task ReplaceClaimAsync(string userId, Claim claim, Claim newClaim);

    Task<IEnumerable<string>> GetRecoveryCodesAsync(string userId);
    Task ReplaceRecoveryCodesAsync(string userId, IEnumerable<string> codes);
    /// <summary>
    /// Replaces the stored recovery codes only if they still equal <paramref name="expected"/>, so two concurrent
    /// redemptions of the same code cannot both succeed. Returns false when the stored codes changed in between.
    /// </summary>
    Task<bool> TryReplaceRecoveryCodesAsync(string userId, IReadOnlyList<string> expected, IReadOnlyList<string> replacement);
    Task<int> CountRecoveryCodesAsync(string userId);

    /// <summary>Every stored authenticator key and recovery-code list, for the one-time pass that protects what is still plaintext.</summary>
    Task<IReadOnlyList<TwoFactorSecretRow>> GetTwoFactorSecretsAsync();

    Task<string?> GetTokenAsync(string userId, string loginProvider, string name);
    Task SetTokenAsync(string userId, string loginProvider, string name, string? value);
    Task RemoveTokenAsync(string userId, string loginProvider, string name);
}
