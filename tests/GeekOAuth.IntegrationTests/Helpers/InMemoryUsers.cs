using GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.IntegrationTests.Helpers;

/// <summary>A user store over a list, so the pages and account services run against the real UserManager and its real tokens.</summary>
internal sealed class InMemoryUsers :
    IUserEmailStore<ApplicationUser>,
    IUserPasswordStore<ApplicationUser>,
    IUserSecurityStampStore<ApplicationUser>,
    IUserTwoFactorStore<ApplicationUser>,
    IUserAuthenticatorKeyStore<ApplicationUser>,
    IUserTwoFactorRecoveryCodeStore<ApplicationUser>,
    IUserLockoutStore<ApplicationUser>,
    IUserAuthenticationTokenStore<ApplicationUser>,
    IUserPhoneNumberStore<ApplicationUser>,
    IUserRoleStore<ApplicationUser>
{
    private readonly List<ApplicationUser> _users = [];
    private readonly Dictionary<string, string?> _keys = [];
    private readonly Dictionary<string, List<string>> _recoveryCodes = [];

    public Task<IdentityResult> CreateAsync(ApplicationUser user, CancellationToken ct) { _users.Add(user); return Success; }
    public Task<IdentityResult> UpdateAsync(ApplicationUser user, CancellationToken ct) => Success;
    public Task<IdentityResult> DeleteAsync(ApplicationUser user, CancellationToken ct) { _users.Remove(user); return Success; }
    public Task<ApplicationUser?> FindByIdAsync(string userId, CancellationToken ct) => Task.FromResult(_users.Find(u => u.Id == userId));
    public Task<ApplicationUser?> FindByNameAsync(string name, CancellationToken ct) => Task.FromResult(_users.Find(u => u.NormalizedUserName == name));
    public Task<ApplicationUser?> FindByEmailAsync(string email, CancellationToken ct) => Task.FromResult(_users.Find(u => u.NormalizedEmail == email));

    public Task<string> GetUserIdAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.Id);
    public Task<string?> GetUserNameAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.UserName);
    public Task SetUserNameAsync(ApplicationUser user, string? name, CancellationToken ct) { user.UserName = name; return Task.CompletedTask; }
    public Task<string?> GetNormalizedUserNameAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.NormalizedUserName);
    public Task SetNormalizedUserNameAsync(ApplicationUser user, string? name, CancellationToken ct) { user.NormalizedUserName = name; return Task.CompletedTask; }

    public Task SetEmailAsync(ApplicationUser user, string? email, CancellationToken ct) { user.Email = email; return Task.CompletedTask; }
    public Task<string?> GetEmailAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.Email);
    public Task<bool> GetEmailConfirmedAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.EmailConfirmed);
    public Task SetEmailConfirmedAsync(ApplicationUser user, bool confirmed, CancellationToken ct) { user.EmailConfirmed = confirmed; return Task.CompletedTask; }
    public Task<string?> GetNormalizedEmailAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.NormalizedEmail);
    public Task SetNormalizedEmailAsync(ApplicationUser user, string? email, CancellationToken ct) { user.NormalizedEmail = email; return Task.CompletedTask; }

    public Task SetPasswordHashAsync(ApplicationUser user, string? hash, CancellationToken ct) { user.PasswordHash = hash; return Task.CompletedTask; }
    public Task<string?> GetPasswordHashAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.PasswordHash);
    public Task<bool> HasPasswordAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.PasswordHash is not null);
    public Task SetSecurityStampAsync(ApplicationUser user, string stamp, CancellationToken ct) { user.SecurityStamp = stamp; return Task.CompletedTask; }
    public Task<string?> GetSecurityStampAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.SecurityStamp);

    public Task SetTwoFactorEnabledAsync(ApplicationUser user, bool enabled, CancellationToken ct) { user.TwoFactorEnabled = enabled; return Task.CompletedTask; }
    public Task<bool> GetTwoFactorEnabledAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.TwoFactorEnabled);
    public Task SetAuthenticatorKeyAsync(ApplicationUser user, string key, CancellationToken ct) { _keys[user.Id] = key; return Task.CompletedTask; }
    public Task<string?> GetAuthenticatorKeyAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(_keys.GetValueOrDefault(user.Id));
    public Task ReplaceCodesAsync(ApplicationUser user, IEnumerable<string> codes, CancellationToken ct) { _recoveryCodes[user.Id] = [.. codes]; return Task.CompletedTask; }
    public Task<bool> RedeemCodeAsync(ApplicationUser user, string code, CancellationToken ct) => Task.FromResult(_recoveryCodes.TryGetValue(user.Id, out var codes) && codes.Remove(code));
    public Task<int> CountCodesAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(_recoveryCodes.TryGetValue(user.Id, out var codes) ? codes.Count : 0);

    // Lockout, as the real store keeps it: a failed password or code on the account pages counts toward it.
    public Task<DateTimeOffset?> GetLockoutEndDateAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.LockoutEnd);
    public Task SetLockoutEndDateAsync(ApplicationUser user, DateTimeOffset? lockoutEnd, CancellationToken ct) { user.LockoutEnd = lockoutEnd; return Task.CompletedTask; }
    public Task<int> IncrementAccessFailedCountAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(++user.AccessFailedCount);
    public Task ResetAccessFailedCountAsync(ApplicationUser user, CancellationToken ct) { user.AccessFailedCount = 0; return Task.CompletedTask; }
    public Task<int> GetAccessFailedCountAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.AccessFailedCount);
    public Task<bool> GetLockoutEnabledAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.LockoutEnabled);
    public Task SetLockoutEnabledAsync(ApplicationUser user, bool enabled, CancellationToken ct) { user.LockoutEnabled = enabled; return Task.CompletedTask; }

    // Tokens, as the real store keeps them: the authenticator key is the [AspNetUserStore] AuthenticatorKey token.
    private readonly Dictionary<(string User, string Provider, string Name), string?> _tokens = [];

    public Task SetTokenAsync(ApplicationUser user, string loginProvider, string name, string? value, CancellationToken ct)
    {
        if (IsAuthenticatorKey(loginProvider, name)) _keys[user.Id] = value;
        else _tokens[(user.Id, loginProvider, name)] = value;
        return Task.CompletedTask;
    }

    public Task RemoveTokenAsync(ApplicationUser user, string loginProvider, string name, CancellationToken ct)
    {
        if (IsAuthenticatorKey(loginProvider, name)) _keys.Remove(user.Id);
        else _tokens.Remove((user.Id, loginProvider, name));
        return Task.CompletedTask;
    }

    public Task<string?> GetTokenAsync(ApplicationUser user, string loginProvider, string name, CancellationToken ct) =>
        Task.FromResult(IsAuthenticatorKey(loginProvider, name) ? _keys.GetValueOrDefault(user.Id) : _tokens.GetValueOrDefault((user.Id, loginProvider, name)));

    private static bool IsAuthenticatorKey(string loginProvider, string name) => loginProvider == "[AspNetUserStore]" && name == "AuthenticatorKey";

    public Task SetPhoneNumberAsync(ApplicationUser user, string? phoneNumber, CancellationToken ct) { user.PhoneNumber = phoneNumber; return Task.CompletedTask; }
    public Task<string?> GetPhoneNumberAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.PhoneNumber);
    public Task<bool> GetPhoneNumberConfirmedAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(user.PhoneNumberConfirmed);
    public Task SetPhoneNumberConfirmedAsync(ApplicationUser user, bool confirmed, CancellationToken ct) { user.PhoneNumberConfirmed = confirmed; return Task.CompletedTask; }

    // Roles, as asp_net_roles and asp_net_user_roles keep them: a role is a row (normalized name → name), and giving one that
    // has no row throws, as the real repository does.
    private readonly Dictionary<string, string> _roles = [];
    private readonly HashSet<(string User, string NormalizedRole)> _userRoles = [];

    public IReadOnlyList<ApplicationUser> All => _users;

    public void EnsureRoles(IEnumerable<string> names)
    {
        foreach (var name in names)
            _roles.TryAdd(name.Normalize().ToUpperInvariant(), name);
    }

    public bool RoleExists(string normalizedRole) => _roles.ContainsKey(normalizedRole);

    public void AddToRole(string userId, string normalizedRole)
    {
        if (!_roles.ContainsKey(normalizedRole)) throw new InvalidOperationException($"There is no role {normalizedRole}.");
        _userRoles.Add((userId, normalizedRole));
    }

    public void RemoveFromRole(string userId, string normalizedRole) => _userRoles.Remove((userId, normalizedRole));

    public bool IsInRole(string userId, string normalizedRole) => _userRoles.Contains((userId, normalizedRole));

    public IList<string> RolesOf(string userId) =>
        [.. _userRoles.Where(r => r.User == userId).Select(r => _roles[r.NormalizedRole])];

    public IReadOnlyList<UserRoleRow> AllUserRoles() =>
        [.. _userRoles.Select(r => new UserRoleRow(r.User, _roles[r.NormalizedRole]))];

    public Task AddToRoleAsync(ApplicationUser user, string roleName, CancellationToken ct) { AddToRole(user.Id, roleName); return Task.CompletedTask; }
    public Task RemoveFromRoleAsync(ApplicationUser user, string roleName, CancellationToken ct) { RemoveFromRole(user.Id, roleName); return Task.CompletedTask; }
    public Task<IList<string>> GetRolesAsync(ApplicationUser user, CancellationToken ct) => Task.FromResult(RolesOf(user.Id));
    public Task<bool> IsInRoleAsync(ApplicationUser user, string roleName, CancellationToken ct) => Task.FromResult(IsInRole(user.Id, roleName));
    public Task<IList<ApplicationUser>> GetUsersInRoleAsync(string roleName, CancellationToken ct) =>
        Task.FromResult<IList<ApplicationUser>>([.. _users.Where(u => IsInRole(u.Id, roleName))]);

    public void Dispose() { }

    private static Task<IdentityResult> Success => Task.FromResult(IdentityResult.Success);
}
