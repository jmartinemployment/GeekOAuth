¹
/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/DependencyInjection/ApplicationServiceCollectionExtensions.cs using GeekOAuth.Abstractions.Security;
using GeekOAuth.Abstractions.Services;
using GeekOAuth.Application.Security;
using GeekOAuth.Application.Services;
using Microsoft.Extensions.DependencyInjection;

namespace GeekOAuth.Application.DependencyInjection;

public static class ApplicationServiceCollectionExtensions
{
    public static IServiceCollection AddGeekOAuthApplication(this IServiceCollection services)
    {
        services.AddSingleton<TimingSafePasswordVerifier>();
        services.AddScoped<IUserAuthenticationService, UserAuthenticationService>();
        services.AddScoped<IUserAccountService, UserAccountService>();
        services.AddSingleton<IAuthEmailService, AuthEmailService>();
        services.AddSingleton<IAuditLogger, AuditLogger>();

        return services;
    }
}
ParseOptions.0.jsonÂ	
h/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Security/TimingSafePasswordVerifier.csÀusing GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace GeekOAuth.Application.Security;

/// <summary>
/// Holds a precomputed password hash used solely to normalize login timing when the email is unknown.
/// </summary>
public sealed class TimingSafePasswordVerifier
{
    private static readonly PasswordHasher<ApplicationUser> Verifier = new();
    private readonly string _dummyHash;

    public TimingSafePasswordVerifier(IServiceScopeFactory scopeFactory)
    {
        using var scope = scopeFactory.CreateScope();
        var passwordHasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<ApplicationUser>>();
        _dummyHash = passwordHasher.HashPassword(
            new ApplicationUser { Id = Guid.Empty.ToString() },
            "GeekOAuth.TimingMitigation.Dummy!9x");
    }

    public void RunDummyVerification(string password) =>
        Verifier.VerifyHashedPassword(
            new ApplicationUser { Id = Guid.Empty.ToString() },
            _dummyHash,
            password);
}
ParseOptions.0.json¾
g/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Security/UserAuthenticationService.cs½using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using Microsoft.AspNetCore.Identity;
namespace GeekOAuth.Application.Security;

public sealed class UserAuthenticationService(
    IUserRepository userRepository,
    SignInManager<ApplicationUser> signInManager,
    UserManager<ApplicationUser> userManager,
    ILookupNormalizer lookupNormalizer,
    TimingSafePasswordVerifier timingVerifier) : IUserAuthenticationService
{
    public async Task<AuthenticationAttemptResult> SignInAsync(
        string email,
        string password,
        bool rememberMe,
        CancellationToken cancellationToken = default)
    {
        var normalizedEmail = lookupNormalizer.NormalizeEmail(email);
        if (string.IsNullOrEmpty(normalizedEmail))
        {
            timingVerifier.RunDummyVerification(password);
            return new AuthenticationAttemptResult(SignInResult.Failed, null, true);
        }

        var user = await userRepository.FindByEmailAsync(normalizedEmail);
        if (user is null)
        {
            timingVerifier.RunDummyVerification(password);
            return new AuthenticationAttemptResult(SignInResult.Failed, null, true);
        }

        if (!user.EmailConfirmed)
        {
            timingVerifier.RunDummyVerification(password);
            return new AuthenticationAttemptResult(SignInResult.NotAllowed, user, true);
        }

        if (await userManager.IsLockedOutAsync(user))
        {
            return new AuthenticationAttemptResult(SignInResult.LockedOut, user, false);
        }

        var result = await signInManager.PasswordSignInAsync(
            user,
            password,
            rememberMe,
            lockoutOnFailure: true);

        return new AuthenticationAttemptResult(result, user, false);
    }
}
ParseOptions.0.jsonë
Y/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Services/AuditLogger.csøusing GeekOAuth.Abstractions.Services;
using Serilog;

namespace GeekOAuth.Application.Services;

public sealed class AuditLogger : IAuditLogger
{
    private static readonly Serilog.ILogger Logger = Log.ForContext("SourceContext", "Audit");

    public void LoginSuccess(string userId, string ip, string? clientId) =>
        Logger.Information("LoginSuccess {@Event}", new { UserId = userId, IP = ip, ClientId = clientId, Timestamp = DateTimeOffset.UtcNow });

    public void LoginFailure(string email, string ip, string reason, int lockoutCount) =>
        Logger.Warning("LoginFailure {@Event}", new { Email = email, IP = ip, Reason = reason, LockoutCount = lockoutCount, Timestamp = DateTimeOffset.UtcNow });

    public void TwoFactorSuccess(string userId, string ip) =>
        Logger.Information("TwoFactorSuccess {@Event}", new { UserId = userId, IP = ip, Timestamp = DateTimeOffset.UtcNow });

    public void TwoFactorFailure(string userId, string ip) =>
        Logger.Warning("TwoFactorFailure {@Event}", new { UserId = userId, IP = ip, Timestamp = DateTimeOffset.UtcNow });

    public void TokenIssued(string grantType, string clientId, string? userId, IEnumerable<string> scopes) =>
        Logger.Information("TokenIssued {@Event}", new { GrantType = grantType, ClientId = clientId, UserId = userId, Scopes = scopes, Timestamp = DateTimeOffset.UtcNow });

    public void TokenRevoked(string token, string? clientId) =>
        Logger.Information("TokenRevoked {@Event}", new { Token = token[..Math.Min(8, token.Length)] + "â€¦", ClientId = clientId, Timestamp = DateTimeOffset.UtcNow });

    public void ClientRegistered(string clientId) =>
        Logger.Information("ClientRegistered {@Event}", new { ClientId = clientId, Timestamp = DateTimeOffset.UtcNow });
}
ParseOptions.0.jsonÐ
^/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Services/AuthEmailService.csØusing System.Net;
using System.Net.Mail;
using GeekOAuth.Abstractions.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Serilog;

namespace GeekOAuth.Application.Services;

public sealed class AuthEmailService(IConfiguration config, IHostEnvironment environment) : IAuthEmailService
{
    private static readonly Serilog.ILogger Logger = Log.ForContext<AuthEmailService>();

    public Task SendEmailConfirmationAsync(string email, string confirmationLink, CancellationToken cancellationToken = default) =>
        SendAsync(email, "Confirm your Geek account", $"Confirm your email:\n\n{confirmationLink}", cancellationToken);

    public Task SendPasswordResetAsync(string email, string resetLink, CancellationToken cancellationToken = default) =>
        SendAsync(email, "Reset your Geek password", $"Reset your password:\n\n{resetLink}", cancellationToken);

    private async Task SendAsync(string to, string subject, string body, CancellationToken cancellationToken)
    {
        if (environment.IsDevelopment() || string.IsNullOrWhiteSpace(config["SMTP_HOST"]))
        {
            Logger.Information("Auth email (dev/log): To={To} Subject={Subject} Body={Body}", to, subject, body);
            return;
        }

        using var client = new SmtpClient(config["SMTP_HOST"], int.Parse(config["SMTP_PORT"] ?? "587", System.Globalization.CultureInfo.InvariantCulture))
        {
            EnableSsl = true,
            Credentials = new NetworkCredential(config["SMTP_USER"], config["SMTP_PASSWORD"]),
        };

        using var message = new MailMessage(config["SMTP_FROM"] ?? config["SMTP_USER"]!, to, subject, body);
        await client.SendMailAsync(message, cancellationToken);
    }
}
ParseOptions.0.jsonô#
`/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Services/UserAccountService.csú"using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.AspNetCore.WebUtilities;
using Serilog;
using System.Text;

namespace GeekOAuth.Application.Services;

public sealed class UserAccountService(
    UserManager<ApplicationUser> userManager,
    IAuthEmailService emailService,
    IConfiguration config) : IUserAccountService
{
    public async Task<AccountOperationResult> RegisterAsync(string email, string password, CancellationToken cancellationToken = default)
    {
        var user = new ApplicationUser
        {
            UserName = email,
            Email = email,
            EmailConfirmed = false,
        };

        var result = await userManager.CreateAsync(user, password);
        if (!result.Succeeded)
            return new AccountOperationResult(false, string.Join("; ", result.Errors.Select(e => e.Description)));

        if (string.IsNullOrWhiteSpace(config["SMTP_HOST"]))
        {
            var confirmToken = await userManager.GenerateEmailConfirmationTokenAsync(user);
            await userManager.ConfirmEmailAsync(user, confirmToken);
            Log.Information("Email auto-confirmed for {Email} (SMTP_HOST not configured)", email);
        }
        else
        {
            var token = await userManager.GenerateEmailConfirmationTokenAsync(user);
            var link = BuildLink("Account/ConfirmEmail", "userId", user.Id, "code", token);
            await emailService.SendEmailConfirmationAsync(email, link, cancellationToken);
        }

        return new AccountOperationResult(true, UserId: user.Id);
    }

    public async Task<AccountOperationResult> ConfirmEmailAsync(string userId, string encodedCode, CancellationToken cancellationToken = default)
    {
        var user = await userManager.FindByIdAsync(userId);
        if (user is null)
            return new AccountOperationResult(false, "Invalid confirmation link.");

        string code;
        try
        {
            code = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(encodedCode));
        }
        catch (FormatException)
        {
            return new AccountOperationResult(false, "Invalid confirmation link.");
        }

        var result = await userManager.ConfirmEmailAsync(user, code);
        return result.Succeeded
            ? new AccountOperationResult(true, UserId: user.Id)
            : new AccountOperationResult(false, "Invalid or expired confirmation link.");
    }

    public async Task<AccountOperationResult> RequestPasswordResetAsync(string email, CancellationToken cancellationToken = default)
    {
        var user = await userManager.FindByEmailAsync(email);
        if (user is null)
            return new AccountOperationResult(true);

        var token = await userManager.GeneratePasswordResetTokenAsync(user);
        var link = BuildLink("Account/ResetPassword", "email", email, "code", token);
        await emailService.SendPasswordResetAsync(email, link, cancellationToken);

        return new AccountOperationResult(true);
    }

    public async Task<AccountOperationResult> ResetPasswordAsync(
        string email,
        string encodedCode,
        string newPassword,
        CancellationToken cancellationToken = default)
    {
        var user = await userManager.FindByEmailAsync(email);
        if (user is null)
            return new AccountOperationResult(false, "Invalid reset request.");

        string code;
        try
        {
            code = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(encodedCode));
        }
        catch (FormatException)
        {
            return new AccountOperationResult(false, "Invalid or expired reset link.");
        }

        var result = await userManager.ResetPasswordAsync(user, code, newPassword);
        return result.Succeeded
            ? new AccountOperationResult(true, UserId: user.Id)
            : new AccountOperationResult(false, string.Join("; ", result.Errors.Select(e => e.Description)));
    }

    private string BuildLink(string page, string idParam, string idValue, string codeParam, string codeValue)
    {
        var issuer = config["ISSUER_URL"]?.TrimEnd('/') ?? "https://localhost:5001";
        var encodedCode = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(codeValue));
        return $"{issuer}/{page}?{idParam}={Uri.EscapeDataString(idValue)}&{codeParam}={encodedCode}";
    }
}
ParseOptions.0.jsonþ
}/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/obj/Release/net10.0/GeekOAuth.Application.GlobalUsings.g.csç// <auto-generated/>
global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Net.Http;
global using System.Threading;
global using System.Threading.Tasks;
ParseOptions.0.jsonä
…/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/obj/Release/net10.0/.NETCoreApp,Version=v10.0.AssemblyAttributes.csÄ// <autogenerated />
using System;
using System.Reflection;
[assembly: global::System.Runtime.Versioning.TargetFrameworkAttribute(".NETCoreApp,Version=v10.0", FrameworkDisplayName = ".NET 10.0")]
ParseOptions.0.jsonŽ	
{/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/obj/Release/net10.0/GeekOAuth.Application.AssemblyInfo.csù//------------------------------------------------------------------------------
// <auto-generated>
//     This code was generated by a tool.
//
//     Changes to this file may cause incorrect behavior and will be lost if
//     the code is regenerated.
// </auto-generated>
//------------------------------------------------------------------------------

using System;
using System.Reflection;

[assembly: System.Reflection.AssemblyCompanyAttribute("GeekOAuth.Application")]
[assembly: System.Reflection.AssemblyConfigurationAttribute("Release")]
[assembly: System.Reflection.AssemblyFileVersionAttribute("1.0.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersionAttribute("1.0.0+f253d4ae929255bb196dcbc325b73935fe0c69ec")]
[assembly: System.Reflection.AssemblyProductAttribute("GeekOAuth.Application")]
[assembly: System.Reflection.AssemblyTitleAttribute("GeekOAuth.Application")]
[assembly: System.Reflection.AssemblyVersionAttribute("1.0.0.0")]

// Generated by the MSBuild WriteCodeFragment class.

ParseOptions.0.json