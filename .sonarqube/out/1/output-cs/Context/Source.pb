�	
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Infrastructure/DependencyInjection/InfrastructureServiceCollectionExtensions.cs�using Dapper;
using GeekOAuth.Abstractions.Data;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Infrastructure.Repositories;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace GeekOAuth.Infrastructure.DependencyInjection;

public static class InfrastructureServiceCollectionExtensions
{
    static InfrastructureServiceCollectionExtensions() =>
        DefaultTypeMap.MatchNamesWithUnderscores = true;

    public static IServiceCollection AddGeekOAuthInfrastructure(
        this IServiceCollection services,
        NpgsqlDataSource dataSource)
    {
        services.AddSingleton(dataSource);
        services.AddSingleton<IDbConnectionFactory>(_ => new NpgsqlConnectionFactory(dataSource));
        services.AddScoped<IUserRepository, UserRepository>();
        services.AddScoped<IUserStore<ApplicationUser>, DapperUserStore>();
        services.AddScoped<IRoleStore<IdentityRole>, NoOpRoleStore>();

        return services;
    }
}
ParseOptions.0.json�Z
d/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Infrastructure/Repositories/DapperUserStore.cs�Yusing System.Security.Claims;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Infrastructure.Repositories;

public class DapperUserStore(IUserRepository repo) :
    IUserStore<ApplicationUser>,
    IUserPasswordStore<ApplicationUser>,
    IUserSecurityStampStore<ApplicationUser>,
    IUserEmailStore<ApplicationUser>,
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

    // ── IUserAuthenticatorKeyStore ────────────────────────────────────────────

    public async Task SetAuthenticatorKeyAsync(ApplicationUser user, string key, CancellationToken ct) =>
        await repo.SetAuthenticatorKeyAsync(user.Id, key);

    public async Task<string?> GetAuthenticatorKeyAsync(ApplicationUser user, CancellationToken ct) =>
        await repo.GetAuthenticatorKeyAsync(user.Id);

    // ── IUserTwoFactorRecoveryCodeStore ───────────────────────────────────────

    public async Task ReplaceCodesAsync(ApplicationUser user, IEnumerable<string> recoveryCodes, CancellationToken ct) =>
        await repo.ReplaceRecoveryCodesAsync(user.Id, recoveryCodes);

    public async Task<bool> RedeemCodeAsync(ApplicationUser user, string code, CancellationToken ct) =>
        await repo.RedeemRecoveryCodeAsync(user.Id, code);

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
ParseOptions.0.json�
b/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Infrastructure/Repositories/NoOpRoleStore.cs�using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Infrastructure.Repositories;

public class NoOpRoleStore : IRoleStore<IdentityRole>
{
    public Task<IdentityResult> CreateAsync(IdentityRole role, CancellationToken ct) => Task.FromResult(IdentityResult.Success);
    public Task<IdentityResult> UpdateAsync(IdentityRole role, CancellationToken ct) => Task.FromResult(IdentityResult.Success);
    public Task<IdentityResult> DeleteAsync(IdentityRole role, CancellationToken ct) => Task.FromResult(IdentityResult.Success);
    public Task<string> GetRoleIdAsync(IdentityRole role, CancellationToken ct) => Task.FromResult(role.Id);
    public Task<string?> GetRoleNameAsync(IdentityRole role, CancellationToken ct) => Task.FromResult(role.Name);
    public Task SetRoleNameAsync(IdentityRole role, string? roleName, CancellationToken ct) { role.Name = roleName; return Task.CompletedTask; }
    public Task<string?> GetNormalizedRoleNameAsync(IdentityRole role, CancellationToken ct) => Task.FromResult(role.NormalizedName);
    public Task SetNormalizedRoleNameAsync(IdentityRole role, string? normalizedName, CancellationToken ct) { role.NormalizedName = normalizedName; return Task.CompletedTask; }
    public Task<IdentityRole?> FindByIdAsync(string roleId, CancellationToken ct) => Task.FromResult<IdentityRole?>(null);
    public Task<IdentityRole?> FindByNameAsync(string normalizedRoleName, CancellationToken ct) => Task.FromResult<IdentityRole?>(null);
    public void Dispose() { }
}
ParseOptions.0.json�
l/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Infrastructure/Repositories/NpgsqlConnectionFactory.cs�using System.Data;
using GeekOAuth.Abstractions.Data;
using Npgsql;

namespace GeekOAuth.Infrastructure.Repositories;

public class NpgsqlConnectionFactory(NpgsqlDataSource dataSource) : IDbConnectionFactory
{
    public IDbConnection CreateConnection() => dataSource.CreateConnection();
}
ParseOptions.0.json�x
c/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Infrastructure/Repositories/UserRepository.cs�wusing System.Data;
using System.Security.Claims;
using Dapper;
using GeekOAuth.Abstractions.Data;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;

namespace GeekOAuth.Infrastructure.Repositories;

public class UserRepository(IDbConnectionFactory connectionFactory) : IUserRepository
{
    private IDbConnection Connect() => connectionFactory.CreateConnection();

    public async Task<ApplicationUser?> FindByIdAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<ApplicationUser>(
            "SELECT * FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task<ApplicationUser?> FindByNameAsync(string normalizedUserName)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<ApplicationUser>(
            "SELECT * FROM asp_net_users WHERE normalized_user_name = @Name", new { Name = normalizedUserName });
    }

    public async Task<ApplicationUser?> FindByEmailAsync(string normalizedEmail)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<ApplicationUser>(
            "SELECT * FROM asp_net_users WHERE normalized_email = @Email", new { Email = normalizedEmail });
    }

    public async Task CreateAsync(ApplicationUser user)
    {
        using var db = Connect();
        await db.ExecuteAsync(@"
            INSERT INTO asp_net_users (
                id, user_name, normalized_user_name, email, normalized_email,
                email_confirmed, password_hash, security_stamp, concurrency_stamp,
                phone_number, phone_number_confirmed, two_factor_enabled,
                lockout_end, lockout_enabled, access_failed_count,
                display_name, tenant
            ) VALUES (
                @Id, @UserName, @NormalizedUserName, @Email, @NormalizedEmail,
                @EmailConfirmed, @PasswordHash, @SecurityStamp, @ConcurrencyStamp,
                @PhoneNumber, @PhoneNumberConfirmed, @TwoFactorEnabled,
                @LockoutEnd, @LockoutEnabled, @AccessFailedCount,
                @DisplayName, @Tenant
            )", user);
    }

    public async Task UpdateAsync(ApplicationUser user)
    {
        using var db = Connect();
        await db.ExecuteAsync(@"
            UPDATE asp_net_users SET
                user_name = @UserName,
                normalized_user_name = @NormalizedUserName,
                email = @Email,
                normalized_email = @NormalizedEmail,
                email_confirmed = @EmailConfirmed,
                password_hash = @PasswordHash,
                security_stamp = @SecurityStamp,
                concurrency_stamp = @ConcurrencyStamp,
                phone_number = @PhoneNumber,
                phone_number_confirmed = @PhoneNumberConfirmed,
                two_factor_enabled = @TwoFactorEnabled,
                lockout_end = @LockoutEnd,
                lockout_enabled = @LockoutEnabled,
                access_failed_count = @AccessFailedCount,
                display_name = @DisplayName,
                tenant = @Tenant
            WHERE id = @Id", user);
    }

    public async Task DeleteAsync(string userId)
    {
        using var db = Connect();
        await db.ExecuteAsync("DELETE FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task<string?> GetPasswordHashAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<string?>(
            "SELECT password_hash FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task SetPasswordHashAsync(string userId, string? passwordHash)
    {
        using var db = Connect();
        await db.ExecuteAsync(
            "UPDATE asp_net_users SET password_hash = @Hash WHERE id = @UserId",
            new { Hash = passwordHash, UserId = userId });
    }

    public async Task<string?> GetSecurityStampAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<string?>(
            "SELECT security_stamp FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task SetSecurityStampAsync(string userId, string stamp)
    {
        using var db = Connect();
        await db.ExecuteAsync(
            "UPDATE asp_net_users SET security_stamp = @Stamp WHERE id = @UserId",
            new { Stamp = stamp, UserId = userId });
    }

    public async Task<bool> GetEmailConfirmedAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<bool>(
            "SELECT email_confirmed FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task SetEmailConfirmedAsync(string userId, bool confirmed)
    {
        using var db = Connect();
        await db.ExecuteAsync(
            "UPDATE asp_net_users SET email_confirmed = @Confirmed WHERE id = @UserId",
            new { Confirmed = confirmed, UserId = userId });
    }

    public async Task<DateTimeOffset?> GetLockoutEndAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<DateTimeOffset?>(
            "SELECT lockout_end FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task SetLockoutEndAsync(string userId, DateTimeOffset? lockoutEnd)
    {
        using var db = Connect();
        await db.ExecuteAsync(
            "UPDATE asp_net_users SET lockout_end = @LockoutEnd WHERE id = @UserId",
            new { LockoutEnd = lockoutEnd, UserId = userId });
    }

    public async Task<int> GetAccessFailedCountAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<int>(
            "SELECT access_failed_count FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task<int> IncrementAccessFailedCountAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleAsync<int>(@"
            UPDATE asp_net_users
            SET access_failed_count = access_failed_count + 1
            WHERE id = @UserId
            RETURNING access_failed_count", new { UserId = userId });
    }

    public async Task ResetAccessFailedCountAsync(string userId)
    {
        using var db = Connect();
        await db.ExecuteAsync(
            "UPDATE asp_net_users SET access_failed_count = 0 WHERE id = @UserId",
            new { UserId = userId });
    }

    public async Task<bool> GetLockoutEnabledAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<bool>(
            "SELECT lockout_enabled FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task SetLockoutEnabledAsync(string userId, bool enabled)
    {
        using var db = Connect();
        await db.ExecuteAsync(
            "UPDATE asp_net_users SET lockout_enabled = @Enabled WHERE id = @UserId",
            new { Enabled = enabled, UserId = userId });
    }

    public async Task<bool> GetTwoFactorEnabledAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<bool>(
            "SELECT two_factor_enabled FROM asp_net_users WHERE id = @UserId", new { UserId = userId });
    }

    public async Task SetTwoFactorEnabledAsync(string userId, bool enabled)
    {
        using var db = Connect();
        await db.ExecuteAsync(
            "UPDATE asp_net_users SET two_factor_enabled = @Enabled WHERE id = @UserId",
            new { Enabled = enabled, UserId = userId });
    }

    public async Task<string?> GetAuthenticatorKeyAsync(string userId)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<string?>(
            "SELECT value FROM asp_net_user_tokens WHERE user_id = @UserId AND login_provider = '[AspNetUserStore]' AND name = 'AuthenticatorKey'",
            new { UserId = userId });
    }

    public async Task SetAuthenticatorKeyAsync(string userId, string? key)
    {
        using var db = Connect();
        await db.ExecuteAsync(@"
            INSERT INTO asp_net_user_tokens (user_id, login_provider, name, value)
            VALUES (@UserId, '[AspNetUserStore]', 'AuthenticatorKey', @Key)
            ON CONFLICT (user_id, login_provider, name)
            DO UPDATE SET value = @Key",
            new { UserId = userId, Key = key });
    }

    public async Task<IList<string>> GetRolesAsync(string userId)
    {
        using var db = Connect();
        var roles = await db.QueryAsync<string>(@"
            SELECT r.name FROM asp_net_roles r
            INNER JOIN asp_net_user_roles ur ON r.id = ur.role_id
            WHERE ur.user_id = @UserId", new { UserId = userId });
        return roles.ToList();
    }

    public async Task AddToRoleAsync(string userId, string normalizedRoleName)
    {
        using var db = Connect();
        var roleId = await db.QuerySingleOrDefaultAsync<string>(
            "SELECT id FROM asp_net_roles WHERE normalized_name = @Name", new { Name = normalizedRoleName });
        if (roleId is null) return;
        await db.ExecuteAsync(
            "INSERT INTO asp_net_user_roles (user_id, role_id) VALUES (@UserId, @RoleId) ON CONFLICT DO NOTHING",
            new { UserId = userId, RoleId = roleId });
    }

    public async Task RemoveFromRoleAsync(string userId, string normalizedRoleName)
    {
        using var db = Connect();
        await db.ExecuteAsync(@"
            DELETE FROM asp_net_user_roles
            WHERE user_id = @UserId AND role_id = (
                SELECT id FROM asp_net_roles WHERE normalized_name = @Name
            )", new { UserId = userId, Name = normalizedRoleName });
    }

    public async Task<bool> IsInRoleAsync(string userId, string normalizedRoleName)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<bool>(@"
            SELECT EXISTS (
                SELECT 1 FROM asp_net_user_roles ur
                INNER JOIN asp_net_roles r ON r.id = ur.role_id
                WHERE ur.user_id = @UserId AND r.normalized_name = @Name
            )", new { UserId = userId, Name = normalizedRoleName });
    }

    public async Task<IList<ApplicationUser>> GetUsersInRoleAsync(string normalizedRoleName)
    {
        using var db = Connect();
        var users = await db.QueryAsync<ApplicationUser>(@"
            SELECT u.* FROM asp_net_users u
            INNER JOIN asp_net_user_roles ur ON u.id = ur.user_id
            INNER JOIN asp_net_roles r ON r.id = ur.role_id
            WHERE r.normalized_name = @Name", new { Name = normalizedRoleName });
        return users.ToList();
    }

    public async Task<IList<Claim>> GetClaimsAsync(string userId)
    {
        using var db = Connect();
        var rows = await db.QueryAsync<(string ClaimType, string ClaimValue)>(
            "SELECT claim_type, claim_value FROM asp_net_user_claims WHERE user_id = @UserId",
            new { UserId = userId });
        return rows.Select(r => new Claim(r.ClaimType, r.ClaimValue)).ToList();
    }

    public async Task AddClaimsAsync(string userId, IEnumerable<Claim> claims)
    {
        using var db = Connect();
        foreach (var claim in claims)
        {
            await db.ExecuteAsync(
                "INSERT INTO asp_net_user_claims (user_id, claim_type, claim_value) VALUES (@UserId, @Type, @Value)",
                new { UserId = userId, Type = claim.Type, Value = claim.Value });
        }
    }

    public async Task RemoveClaimsAsync(string userId, IEnumerable<Claim> claims)
    {
        using var db = Connect();
        foreach (var claim in claims)
        {
            await db.ExecuteAsync(
                "DELETE FROM asp_net_user_claims WHERE user_id = @UserId AND claim_type = @Type AND claim_value = @Value",
                new { UserId = userId, Type = claim.Type, Value = claim.Value });
        }
    }

    public async Task ReplaceClaimAsync(string userId, Claim claim, Claim newClaim)
    {
        using var db = Connect();
        await db.ExecuteAsync(@"
            UPDATE asp_net_user_claims
            SET claim_type = @NewType, claim_value = @NewValue
            WHERE user_id = @UserId AND claim_type = @OldType AND claim_value = @OldValue",
            new { UserId = userId, NewType = newClaim.Type, NewValue = newClaim.Value, OldType = claim.Type, OldValue = claim.Value });
    }

    public async Task<IEnumerable<string>> GetRecoveryCodesAsync(string userId)
    {
        using var db = Connect();
        var value = await db.QuerySingleOrDefaultAsync<string?>(
            "SELECT value FROM asp_net_user_tokens WHERE user_id = @UserId AND login_provider = '[AspNetUserStore]' AND name = 'RecoveryCodes'",
            new { UserId = userId });
        if (string.IsNullOrEmpty(value)) return [];
        return value.Split(';');
    }

    public async Task ReplaceRecoveryCodesAsync(string userId, IEnumerable<string> codes)
    {
        using var db = Connect();
        var value = string.Join(';', codes);
        await db.ExecuteAsync(@"
            INSERT INTO asp_net_user_tokens (user_id, login_provider, name, value)
            VALUES (@UserId, '[AspNetUserStore]', 'RecoveryCodes', @Value)
            ON CONFLICT (user_id, login_provider, name)
            DO UPDATE SET value = @Value",
            new { UserId = userId, Value = value });
    }

    public async Task<bool> RedeemRecoveryCodeAsync(string userId, string code)
    {
        var codes = (await GetRecoveryCodesAsync(userId)).ToList();
        if (!codes.Remove(code)) return false;
        await ReplaceRecoveryCodesAsync(userId, codes);
        return true;
    }

    public async Task<int> CountRecoveryCodesAsync(string userId)
    {
        return (await GetRecoveryCodesAsync(userId)).Count();
    }

    public async Task<string?> GetTokenAsync(string userId, string loginProvider, string name)
    {
        using var db = Connect();
        return await db.QuerySingleOrDefaultAsync<string?>(
            "SELECT value FROM asp_net_user_tokens WHERE user_id = @UserId AND login_provider = @LoginProvider AND name = @Name",
            new { UserId = userId, LoginProvider = loginProvider, Name = name });
    }

    public async Task SetTokenAsync(string userId, string loginProvider, string name, string? value)
    {
        using var db = Connect();
        await db.ExecuteAsync(@"
            INSERT INTO asp_net_user_tokens (user_id, login_provider, name, value)
            VALUES (@UserId, @LoginProvider, @Name, @Value)
            ON CONFLICT (user_id, login_provider, name)
            DO UPDATE SET value = @Value",
            new { UserId = userId, LoginProvider = loginProvider, Name = name, Value = value });
    }

    public async Task RemoveTokenAsync(string userId, string loginProvider, string name)
    {
        using var db = Connect();
        await db.ExecuteAsync(
            "DELETE FROM asp_net_user_tokens WHERE user_id = @UserId AND login_provider = @LoginProvider AND name = @Name",
            new { UserId = userId, LoginProvider = loginProvider, Name = name });
    }
}
ParseOptions.0.json�
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Infrastructure/obj/Release/net10.0/GeekOAuth.Infrastructure.GlobalUsings.g.cs�// <auto-generated/>
global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Net.Http;
global using System.Threading;
global using System.Threading.Tasks;
ParseOptions.0.json�
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Infrastructure/obj/Release/net10.0/.NETCoreApp,Version=v10.0.AssemblyAttributes.cs�// <autogenerated />
using System;
using System.Reflection;
[assembly: global::System.Runtime.Versioning.TargetFrameworkAttribute(".NETCoreApp,Version=v10.0", FrameworkDisplayName = ".NET 10.0")]
ParseOptions.0.json�	
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Infrastructure/obj/Release/net10.0/GeekOAuth.Infrastructure.AssemblyInfo.cs�//------------------------------------------------------------------------------
// <auto-generated>
//     This code was generated by a tool.
//
//     Changes to this file may cause incorrect behavior and will be lost if
//     the code is regenerated.
// </auto-generated>
//------------------------------------------------------------------------------

using System;
using System.Reflection;

[assembly: System.Reflection.AssemblyCompanyAttribute("GeekOAuth.Infrastructure")]
[assembly: System.Reflection.AssemblyConfigurationAttribute("Release")]
[assembly: System.Reflection.AssemblyFileVersionAttribute("1.0.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersionAttribute("1.0.0+f253d4ae929255bb196dcbc325b73935fe0c69ec")]
[assembly: System.Reflection.AssemblyProductAttribute("GeekOAuth.Infrastructure")]
[assembly: System.Reflection.AssemblyTitleAttribute("GeekOAuth.Infrastructure")]
[assembly: System.Reflection.AssemblyVersionAttribute("1.0.0.0")]

// Generated by the MSBuild WriteCodeFragment class.

ParseOptions.0.json