…
_/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Data/IDbConnectionFactory.csŒusing System.Data;

namespace GeekOAuth.Abstractions.Data;

public interface IDbConnectionFactory
{
    IDbConnection CreateConnection();
}
ParseOptions.0.jsonË
\/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Models/ApplicationUser.csÕusing Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Abstractions.Models;

public class ApplicationUser : IdentityUser
{
    public string? DisplayName { get; set; }
    public string? Tenant { get; set; }
}
ParseOptions.0.jsonÃ
b/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Repositories/IUserRepository.csÇusing System.Security.Claims;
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

    Task<string?> GetAuthenticatorKeyAsync(string userId);
    Task SetAuthenticatorKeyAsync(string userId, string? key);

    Task<IList<string>> GetRolesAsync(string userId);
    Task AddToRoleAsync(string userId, string normalizedRoleName);
    Task RemoveFromRoleAsync(string userId, string normalizedRoleName);
    Task<bool> IsInRoleAsync(string userId, string normalizedRoleName);
    Task<IList<ApplicationUser>> GetUsersInRoleAsync(string normalizedRoleName);

    Task<IList<Claim>> GetClaimsAsync(string userId);
    Task AddClaimsAsync(string userId, IEnumerable<Claim> claims);
    Task RemoveClaimsAsync(string userId, IEnumerable<Claim> claims);
    Task ReplaceClaimAsync(string userId, Claim claim, Claim newClaim);

    Task<IEnumerable<string>> GetRecoveryCodesAsync(string userId);
    Task ReplaceRecoveryCodesAsync(string userId, IEnumerable<string> codes);
    Task<bool> RedeemRecoveryCodeAsync(string userId, string code);
    Task<int> CountRecoveryCodesAsync(string userId);

    Task<string?> GetTokenAsync(string userId, string loginProvider, string name);
    Task SetTokenAsync(string userId, string loginProvider, string name, string? value);
    Task RemoveTokenAsync(string userId, string loginProvider, string name);
}
ParseOptions.0.json¤
i/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Security/IUserAuthenticationService.cs¡using GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Abstractions.Security;

public interface IUserAuthenticationService
{
    /// <summary>
    /// Validates credentials with constant-time behavior for unknown emails,
    /// lockout enforcement, and automatic password rehash on upgrade.
    /// </summary>
    Task<AuthenticationAttemptResult> SignInAsync(
        string email,
        string password,
        bool rememberMe,
        CancellationToken cancellationToken = default);
}

public sealed record AuthenticationAttemptResult(
    SignInResult Result,
    ApplicationUser? User,
    bool PerformedDummyVerification);
ParseOptions.0.json‰
[/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Services/IAuditLogger.cs”namespace GeekOAuth.Abstractions.Services;

public interface IAuditLogger
{
    void LoginSuccess(string userId, string ip, string? clientId);
    void LoginFailure(string email, string ip, string reason, int lockoutCount);
    void TwoFactorSuccess(string userId, string ip);
    void TwoFactorFailure(string userId, string ip);
    void TokenIssued(string grantType, string clientId, string? userId, IEnumerable<string> scopes);
    void TokenRevoked(string token, string? clientId);
    void ClientRegistered(string clientId);
}
ParseOptions.0.json¸
`/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Services/IAuthEmailService.cs¾namespace GeekOAuth.Abstractions.Services;

public interface IAuthEmailService
{
    Task SendEmailConfirmationAsync(string email, string confirmationLink, CancellationToken cancellationToken = default);
    Task SendPasswordResetAsync(string email, string resetLink, CancellationToken cancellationToken = default);
}
ParseOptions.0.jsonÅ
b/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Services/IUserAccountService.csÉnamespace GeekOAuth.Abstractions.Services;

public interface IUserAccountService
{
    Task<AccountOperationResult> RegisterAsync(string email, string password, CancellationToken cancellationToken = default);
    Task<AccountOperationResult> ConfirmEmailAsync(string userId, string code, CancellationToken cancellationToken = default);
    Task<AccountOperationResult> RequestPasswordResetAsync(string email, CancellationToken cancellationToken = default);
    Task<AccountOperationResult> ResetPasswordAsync(string email, string code, string newPassword, CancellationToken cancellationToken = default);
}

public sealed record AccountOperationResult(bool Succeeded, string? Error = null, string? UserId = null);
ParseOptions.0.json€
/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/obj/Release/net10.0/GeekOAuth.Abstractions.GlobalUsings.g.csç// <auto-generated/>
global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Net.Http;
global using System.Threading;
global using System.Threading.Tasks;
ParseOptions.0.jsonå
†/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/obj/Release/net10.0/.NETCoreApp,Version=v10.0.AssemblyAttributes.csÄ// <autogenerated />
using System;
using System.Reflection;
[assembly: global::System.Runtime.Versioning.TargetFrameworkAttribute(".NETCoreApp,Version=v10.0", FrameworkDisplayName = ".NET 10.0")]
ParseOptions.0.json“	
}/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/obj/Release/net10.0/GeekOAuth.Abstractions.AssemblyInfo.csü//------------------------------------------------------------------------------
// <auto-generated>
//     This code was generated by a tool.
//
//     Changes to this file may cause incorrect behavior and will be lost if
//     the code is regenerated.
// </auto-generated>
//------------------------------------------------------------------------------

using System;
using System.Reflection;

[assembly: System.Reflection.AssemblyCompanyAttribute("GeekOAuth.Abstractions")]
[assembly: System.Reflection.AssemblyConfigurationAttribute("Release")]
[assembly: System.Reflection.AssemblyFileVersionAttribute("1.0.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersionAttribute("1.0.0+f253d4ae929255bb196dcbc325b73935fe0c69ec")]
[assembly: System.Reflection.AssemblyProductAttribute("GeekOAuth.Abstractions")]
[assembly: System.Reflection.AssemblyTitleAttribute("GeekOAuth.Abstractions")]
[assembly: System.Reflection.AssemblyVersionAttribute("1.0.0.0")]

// Generated by the MSBuild WriteCodeFragment class.

ParseOptions.0.json