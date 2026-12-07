�X
c/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Controllers/AuthorizationController.cs�Wusing System.Security.Claims;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

// "AuthenticationTypes.Federation" = "AuthenticationTypes.Federation"
// Use the literal string to avoid adding Microsoft.IdentityModel.Tokens dependency


namespace GeekOAuth.Controllers;

[ApiController]
public class AuthorizationController(
    IOpenIddictApplicationManager appManager,
    IOpenIddictAuthorizationManager authManager,
    IOpenIddictScopeManager scopeManager,
    SignInManager<ApplicationUser> signInManager,
    UserManager<ApplicationUser> userManager,
    IAuditLogger audit) : ControllerBase
{
    [EnableRateLimiting("authorize-endpoint")]
    [HttpGet("~/connect/authorize")]
    [HttpPost("~/connect/authorize")]
    public async Task<IActionResult> Authorize()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("OpenIddict server request not found.");

        var result = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);

        // prompt=login (or max_age=0): force the credentials form even when a session cookie exists.
        if (result.Succeeded && (request.HasPromptValue(PromptValues.Login) || request.MaxAge is 0))
        {
            await signInManager.SignOutAsync();
            result = AuthenticateResult.Fail("Re-authentication required.");
        }

        if (!result.Succeeded)
        {
            // Browsers need 302 to login, not 401 + Location (Chrome shows "HTTP ERROR 401").
            // Drop prompt=login from the return URL so post-login authorize does not loop.
            var pairs = new List<KeyValuePair<string, string?>>();
            foreach (var parameter in Request.Query)
            {
                if (string.Equals(parameter.Key, "prompt", StringComparison.OrdinalIgnoreCase))
                    continue;
                foreach (var value in parameter.Value)
                    pairs.Add(new KeyValuePair<string, string?>(parameter.Key, value));
            }

            var returnUrl = $"{Request.PathBase}{Request.Path}{QueryString.Create(pairs)}";
            return LocalRedirect($"/Account/Login?ReturnUrl={Uri.EscapeDataString(returnUrl)}");
        }

        var user = await userManager.GetUserAsync(result.Principal)
            ?? throw new InvalidOperationException("User not found.");

        var application = await appManager.FindByClientIdAsync(request.ClientId!)
            ?? throw new InvalidOperationException("Application not found.");

        var authorizations = await authManager.FindAsync(
            subject: await userManager.GetUserIdAsync(user),
            client: await appManager.GetIdAsync(application),
            status: Statuses.Valid,
            type: AuthorizationTypes.Permanent,
            scopes: request.GetScopes()).ToListAsync();

        var resolvedConsentType = await appManager.GetConsentTypeAsync(application);
        if (resolvedConsentType != ConsentTypes.Implicit && !authorizations.Any())
        {
            return LocalRedirect($"/Consent?returnUrl={Uri.EscapeDataString(Request.PathBase + Request.Path + Request.QueryString)}");
        }

        var identity = new ClaimsIdentity(
            authenticationType: "AuthenticationTypes.Federation",
            nameType: Claims.Name,
            roleType: Claims.Role);

        identity.SetClaim(Claims.Subject, await userManager.GetUserIdAsync(user))
            .SetClaim(Claims.Email, await userManager.GetEmailAsync(user))
            .SetClaim(Claims.Name, await userManager.GetUserNameAsync(user))
            .SetClaims(Claims.Role, [.. await userManager.GetRolesAsync(user)]);

        if (!string.IsNullOrEmpty(user.DisplayName))
            identity.SetClaim("display_name", user.DisplayName);

        if (!string.IsNullOrEmpty(user.Tenant))
            identity.SetClaim("tenant", user.Tenant);

        identity.SetScopes(request.GetScopes());
        identity.SetResources(await scopeManager.ListResourcesAsync(identity.GetScopes()).ToListAsync());

        var authorization = authorizations.LastOrDefault();
        var clientId = await appManager.GetIdAsync(application)
            ?? throw new InvalidOperationException("Application identifier is missing.");

        authorization ??= await authManager.CreateAsync(
            identity: identity,
            subject: await userManager.GetUserIdAsync(user),
            client: clientId,
            type: AuthorizationTypes.Permanent,
            scopes: identity.GetScopes());

        identity.SetAuthorizationId(await authManager.GetIdAsync(authorization));
        identity.SetDestinations(GetDestinations);

        audit.TokenIssued("authorization_code", request.ClientId!, user.Id, identity.GetScopes());

        return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    [EnableRateLimiting("token-endpoint")]
    [HttpPost("~/connect/token")]
    public async Task<IActionResult> Exchange()
    {
        var request = HttpContext.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("OpenIddict server request not found.");

        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType())
        {
            var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            var user = await userManager.FindByIdAsync(result.Principal!.GetClaim(Claims.Subject)!);

            if (user is null)
            {
                return Forbid(
                    authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
                    properties: new AuthenticationProperties(new Dictionary<string, string?>
                    {
                        [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidGrant,
                        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "User no longer exists.",
                    }));
            }

            var identity = new ClaimsIdentity(result.Principal!.Claims,
                authenticationType: "AuthenticationTypes.Federation",
                nameType: Claims.Name,
                roleType: Claims.Role);

            identity.SetClaim(Claims.Subject, await userManager.GetUserIdAsync(user))
                .SetClaim(Claims.Email, await userManager.GetEmailAsync(user))
                .SetClaim(Claims.Name, await userManager.GetUserNameAsync(user))
                .SetClaims(Claims.Role, [.. await userManager.GetRolesAsync(user)]);

            if (!string.IsNullOrEmpty(user.Tenant))
                identity.SetClaim("tenant", user.Tenant);

            identity.SetDestinations(GetDestinations);

            audit.TokenIssued(request.GrantType!, request.ClientId ?? "unknown", user.Id, identity.GetScopes());

            return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        if (request.IsClientCredentialsGrantType())
        {
            var identity = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

            identity.SetClaim(Claims.Subject, request.ClientId);
            identity.SetClaim(Claims.ClientId, request.ClientId);

            // S2S role claim — resource servers use this for fine-grained authorization
            var application = await appManager.FindByClientIdAsync(request.ClientId!);
            if (application is not null)
            {
                var displayName = await appManager.GetDisplayNameAsync(application);
                identity.SetClaim("svc_role", request.ClientId);
                identity.SetClaim("svc_name", displayName);
            }

            identity.SetScopes(request.GetScopes());
            identity.SetResources(await scopeManager.ListResourcesAsync(identity.GetScopes()).ToListAsync());
            identity.SetDestinations(_ => [Destinations.AccessToken]);

            audit.TokenIssued("client_credentials", request.ClientId!, null, identity.GetScopes());

            return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        throw new InvalidOperationException("Unsupported grant type.");
    }

    [HttpGet("~/connect/userinfo")]
    [HttpPost("~/connect/userinfo")]
    public async Task<IActionResult> Userinfo()
    {
        var claimsPrincipal = (await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal!;
        var user = await userManager.FindByIdAsync(claimsPrincipal.GetClaim(Claims.Subject)!);

        if (user is null)
            return Challenge(authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

        var claims = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            [Claims.Subject] = await userManager.GetUserIdAsync(user),
            [Claims.Email] = await userManager.GetEmailAsync(user),
            [Claims.EmailVerified] = await userManager.IsEmailConfirmedAsync(user),
            [Claims.Name] = await userManager.GetUserNameAsync(user),
        };

        if (!string.IsNullOrEmpty(user.DisplayName))
            claims["display_name"] = user.DisplayName;

        if (!string.IsNullOrEmpty(user.Tenant))
            claims["tenant"] = user.Tenant;

        return Ok(claims);
    }

    [HttpGet("~/connect/logout")]
    [HttpPost("~/connect/logout")]
    public async Task<IActionResult> Logout()
    {
        var request = HttpContext.GetOpenIddictServerRequest();
        await signInManager.SignOutAsync();

        // Honor validated post_logout_redirect_uri so apps can end SSO and return home.
        var redirectUri = request?.PostLogoutRedirectUri;
        if (string.IsNullOrEmpty(redirectUri))
            redirectUri = "/";

        return SignOut(
            authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            properties: new AuthenticationProperties { RedirectUri = redirectUri });
    }

    private static IEnumerable<string> GetDestinations(Claim claim)
    {
        return claim.Type switch
        {
            Claims.Name or Claims.Subject => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Email => claim.Subject?.HasScope(Scopes.Email) == true
                ? [Destinations.AccessToken, Destinations.IdentityToken]
                : [],
            Claims.Role => claim.Subject?.HasScope(Scopes.Roles) == true
                ? [Destinations.AccessToken, Destinations.IdentityToken]
                : [],
            "tenant" or "display_name" => [Destinations.AccessToken, Destinations.IdentityToken],
            _ => [Destinations.AccessToken],
        };
    }
}
ParseOptions.0.json�
X/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Data/OpenIddictDbContext.cs�using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace GeekOAuth.Server.Data;

public class OpenIddictDbContext(DbContextOptions<OpenIddictDbContext> options)
    : DbContext(options), IDataProtectionKeyContext
{
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();
}
ParseOptions.0.json�
_/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Data/OpenIddictDbContextFactory.cs�using GeekOAuth.Server.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace GeekOAuth.Server.Data;

public class OpenIddictDbContextFactory : IDesignTimeDbContextFactory<OpenIddictDbContext>
{
    public OpenIddictDbContext CreateDbContext(string[] args)
    {
        var connectionString = Environment.GetEnvironmentVariable("DATABASE_URL")
            ?? "Host=localhost;Database=geek_oauth_dev;Username=postgres;Password=postgres";

        var dataSource = DatabaseConnection.CreateDataSource(connectionString);

        var options = new DbContextOptionsBuilder<OpenIddictDbContext>()
            .UseNpgsql(dataSource)
            .UseOpenIddict()
            .Options;

        return new OpenIddictDbContext(options);
    }
}
ParseOptions.0.json�
]/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Extensions/IdentityExtensions.cs�using GeekOAuth.Abstractions.Models;
using GeekOAuth.Infrastructure.Repositories;
using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Server.Extensions;

public static class IdentityExtensions
{
    public static IServiceCollection AddGeekIdentity(this IServiceCollection services, IHostEnvironment environment)
    {
        services.AddIdentityCore<ApplicationUser>(options =>
        {
            options.Password.RequiredLength = 8;
            options.Password.RequireDigit = true;
            options.Password.RequireNonAlphanumeric = true;
            options.Password.RequireUppercase = true;
            options.Password.RequireLowercase = true;
            options.Password.RequiredUniqueChars = 4;

            options.Lockout.MaxFailedAccessAttempts = 5;
            options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
            options.Lockout.AllowedForNewUsers = true;

            options.User.RequireUniqueEmail = true;

            options.SignIn.RequireConfirmedEmail = true;
            options.SignIn.RequireConfirmedAccount = true;
        })
        .AddRoles<IdentityRole>()
        .AddSignInManager()
        .AddDefaultTokenProviders()
        .AddUserStore<DapperUserStore>();

        var isDevelopment = environment.IsDevelopment();

        services.AddAuthentication(IdentityConstants.ApplicationScheme)
            .AddCookie(IdentityConstants.ApplicationScheme, options =>
            {
                options.Cookie.Name = isDevelopment ? "geek-auth-dev" : "__Host-geek-auth";
                options.Cookie.HttpOnly = true;
                options.Cookie.SecurePolicy = isDevelopment
                    ? CookieSecurePolicy.SameAsRequest
                    : CookieSecurePolicy.Always;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.IsEssential = true;
                options.ExpireTimeSpan = TimeSpan.FromHours(8);
                options.SlidingExpiration = true;
                options.LoginPath = "/Account/Login";
                options.LogoutPath = "/Account/Logout";
                options.AccessDeniedPath = "/Account/Login";
            });

        services.Configure<PasswordHasherOptions>(options =>
        {
            options.IterationCount = 600_000;
        });

        return services;
    }
}
ParseOptions.0.json�
_/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Extensions/OpenIddictExtensions.cs�using GeekOAuth.Server.Data;
using GeekOAuth.Server.Infrastructure;

namespace GeekOAuth.Server.Extensions;

public static class OpenIddictExtensions
{
    public static IServiceCollection AddGeekOpenIddict(
        this IServiceCollection services,
        IConfiguration config,
        IHostEnvironment environment)
    {
        services.AddOpenIddict()
            .AddCore(options =>
            {
                options.UseEntityFrameworkCore()
                    .UseDbContext<OpenIddictDbContext>();
                options.ReplaceApplicationManager<
                    OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication,
                    ContentWriterAwareApplicationManager>();
            })
            .AddServer(options =>
            {
                options.SetIssuer(new Uri(config["ISSUER_URL"]
                    ?? throw new InvalidOperationException("ISSUER_URL is required")));

                options.SetAuthorizationEndpointUris("/connect/authorize")
                    .SetTokenEndpointUris("/connect/token")
                    .SetUserInfoEndpointUris("/connect/userinfo")
                    .SetRevocationEndpointUris("/connect/revoke")
                    .SetEndSessionEndpointUris("/connect/logout");

                options.AllowAuthorizationCodeFlow()
                    .AllowClientCredentialsFlow()
                    .AllowRefreshTokenFlow();

                options.RequireProofKeyForCodeExchange();

                options.SetAccessTokenLifetime(TimeSpan.FromMinutes(15))
                    .SetIdentityTokenLifetime(TimeSpan.FromMinutes(5))
                    .SetRefreshTokenLifetime(TimeSpan.FromDays(14));

                options.DisableAccessTokenEncryption();

                var (signingCert, encryptionCert) = SigningCertificateLoader.Load(config);

                if (signingCert is not null)
                    options.AddSigningCertificate(signingCert);
                else if (environment.IsDevelopment())
                    options.AddEphemeralSigningKey();
                else
                    throw new InvalidOperationException("SIGNING_CERT_BASE64 is required outside Development.");

                if (encryptionCert is not null)
                    options.AddEncryptionCertificate(encryptionCert);
                else if (signingCert is not null)
                    options.AddEncryptionCertificate(signingCert);
                else if (environment.IsDevelopment())
                    options.AddEphemeralEncryptionKey();
                else
                    throw new InvalidOperationException(
                        "ENCRYPTION_CERT_BASE64 or SIGNING_CERT_BASE64 is required outside Development.");

                var aspNetCore = options.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough()
                    .EnableUserInfoEndpointPassthrough()
                    .EnableEndSessionEndpointPassthrough()
                    .EnableStatusCodePagesIntegration();

                // TLS may terminate at the edge (Railway) or be absent for local HTTP dev/tests.
                aspNetCore.DisableTransportSecurityRequirement();
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseAspNetCore();
            });

        return services;
    }
}
ParseOptions.0.json�
^/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Extensions/RateLimitExtensions.cs�using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Server.Extensions;

public static class RateLimitExtensions
{
    public static IServiceCollection AddGeekRateLimiting(this IServiceCollection services)
    {
        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

            options.OnRejected = async (context, cancellationToken) =>
            {
                context.HttpContext.Response.Headers.RetryAfter = "60";
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                    context.HttpContext.Response.Headers.RetryAfter = ((int)retryAfter.TotalSeconds).ToString();
                await ValueTask.CompletedTask;
            };

            options.AddPolicy("token-endpoint", httpContext =>
                RateLimitPartition.GetSlidingWindowLimiter(
                    GetPartitionKey(httpContext),
                    _ => new SlidingWindowRateLimiterOptions
                    {
                        // Vercel serverless shares egress IPs — keep this high enough for
                        // production PKCE exchanges from app hosts.
                        PermitLimit = 120,
                        Window = TimeSpan.FromMinutes(1),
                        SegmentsPerWindow = 6,
                        QueueLimit = 0,
                    }));

            options.AddPolicy("login-page", httpContext =>
                RateLimitPartition.GetSlidingWindowLimiter(
                    GetPartitionKey(httpContext),
                    _ => new SlidingWindowRateLimiterOptions
                    {
                        PermitLimit = 10,
                        Window = TimeSpan.FromMinutes(1),
                        SegmentsPerWindow = 4,
                        QueueLimit = 0,
                    }));

            options.AddPolicy("authorize-endpoint", httpContext =>
                RateLimitPartition.GetSlidingWindowLimiter(
                    GetPartitionKey(httpContext),
                    _ => new SlidingWindowRateLimiterOptions
                    {
                        PermitLimit = 120,
                        Window = TimeSpan.FromMinutes(1),
                        SegmentsPerWindow = 6,
                        QueueLimit = 0,
                    }));
        });

        return services;
    }

    private static string GetPartitionKey(HttpContext httpContext) =>
        httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
}
ParseOptions.0.json�
]/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/ForwardedHeadersConfiguration.cs�using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

namespace GeekOAuth.Server;

/// <summary>
/// Configures <see cref="ForwardedHeadersOptions"/> with an explicit trusted-proxy list.
/// Never clears KnownIPNetworks/KnownProxies unless at least one trusted hop is configured.
/// </summary>
public static class ForwardedHeadersConfiguration
{
    public const string TrustedProxyCidrsKey = "TRUSTED_PROXY_CIDRS";
    public const string TrustedProxyIpsKey = "TRUSTED_PROXY_IPS";

    public static void Apply(
        ForwardedHeadersOptions options,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        _ = environment;
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;

        var cidrs = SplitCsv(configuration[TrustedProxyCidrsKey]);
        var ips = SplitCsv(configuration[TrustedProxyIpsKey]);

        if (cidrs.Count == 0 && ips.Count == 0)
        {
            // Keep ASP.NET defaults (loopback). Do not trust arbitrary clients as proxies.
            return;
        }

        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();

        foreach (var cidr in cidrs)
        {
            if (TryParseCidr(cidr, out var network))
                options.KnownIPNetworks.Add(network);
        }

        foreach (var ipText in ips)
        {
            if (IPAddress.TryParse(ipText, out var ip))
                options.KnownProxies.Add(ip);
        }
    }

    private static List<string> SplitCsv(string? raw) =>
        string.IsNullOrWhiteSpace(raw)
            ? []
            : raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(s => s.Length > 0)
                .ToList();

    private static bool TryParseCidr(string cidr, out System.Net.IPNetwork network)
    {
        network = default!;
        var parts = cidr.Split('/', 2, StringSplitOptions.TrimEntries);
        if (parts.Length != 2)
            return false;
        if (!IPAddress.TryParse(parts[0], out var prefix))
            return false;
        if (!int.TryParse(parts[1], out var prefixLength))
            return false;

        try
        {
            network = new System.Net.IPNetwork(prefix, prefixLength);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
ParseOptions.0.json�

n/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Infrastructure/ApplicationStartedHostedService.cs�	using Serilog;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>
/// Runs work after Kestrel is listening — avoids OpenIddict/DB startup deadlocks.
/// </summary>
public abstract class ApplicationStartedHostedService(IHostApplicationLifetime lifetime) : IHostedService
{
    private static readonly SemaphoreSlim StartupGate = new(1, 1);

    public Task StartAsync(CancellationToken cancellationToken)
    {
        lifetime.ApplicationStarted.Register(() =>
        {
            _ = RunWhenStartedAsync();
        });

        return Task.CompletedTask;
    }

    private async Task RunWhenStartedAsync()
    {
        await StartupGate.WaitAsync();
        try
        {
            await ExecuteAsync(CancellationToken.None);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "{Seeder} failed during application startup", GetType().Name);
            throw;
        }
        finally
        {
            StartupGate.Release();
        }
    }

    protected abstract Task ExecuteAsync(CancellationToken cancellationToken);

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
ParseOptions.0.json�
[/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Infrastructure/ClientSeeder.cs�using System.Globalization;
using OpenIddict.Abstractions;
using Serilog;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace GeekOAuth.Server.Infrastructure;

public class ClientSeeder(
    IServiceScopeFactory scopeFactory,
    IConfiguration config,
    IHostApplicationLifetime lifetime) : ApplicationStartedHostedService(lifetime)
{
    private static readonly string M2mAccessTokenLifetime = TimeSpan.FromMinutes(60).ToString("c", CultureInfo.InvariantCulture);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var appManager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

        await OidcPublicClientSeeds.SeedPublicClientsAsync(scope.ServiceProvider, ct);

        try
        {
            await SeedGeekApiClient(appManager, ct);
            await SeedWebsiteClient(appManager, ct);
            await SeedGeekGtmClient(appManager, ct);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "M2M OAuth clients were not seeded — set CLIENT_SECRET_GEEKAPI, CLIENT_SECRET_GEEKWEBSITE, and optionally CLIENT_SECRET_GEEKGTM");
        }
    }

    private async Task SeedGeekApiClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        var secret = config["CLIENT_SECRET_GEEKAPI"]
            ?? throw new InvalidOperationException("CLIENT_SECRET_GEEKAPI is required");
        await SeedM2mClient(appManager, "geekapi", "GeekAPI (M2M)", secret, ct);
    }

    private async Task SeedWebsiteClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        var secret = config["CLIENT_SECRET_GEEKWEBSITE"]
            ?? throw new InvalidOperationException("CLIENT_SECRET_GEEKWEBSITE is required");
        await SeedM2mClient(appManager, "geekatyourspot-website", "GeekatYourSpot Website", secret, ct);
    }

    private async Task SeedGeekGtmClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        var secret = config["CLIENT_SECRET_GEEKGTM"];
        if (string.IsNullOrWhiteSpace(secret))
        {
            Log.Information("CLIENT_SECRET_GEEKGTM not set — skipping geekgtm M2M client seed");
            return;
        }

        await SeedM2mClient(appManager, "geekgtm", "Geek GTM MCP", secret, ct);
    }

    private static async Task SeedM2mClient(
        IOpenIddictApplicationManager appManager,
        string clientId,
        string displayName,
        string secret,
        CancellationToken ct)
    {
        if (await appManager.FindByClientIdAsync(clientId, ct) is not null) return;

        await appManager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientSecret = secret,
            ClientType = ClientTypes.Confidential,
            DisplayName = displayName,
            Permissions =
            {
                Permissions.Endpoints.Token,
                Permissions.GrantTypes.ClientCredentials,
                Permissions.Prefixes.Scope + "internal.api",
            },
            Settings =
            {
                [Settings.TokenLifetimes.AccessToken] = M2mAccessTokenLifetime,
            },
        }, ct);
    }

}
ParseOptions.0.json�.
s/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Infrastructure/ContentWriterAwareApplicationManager.cs�-using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Core;
using OpenIddict.EntityFrameworkCore.Models;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>
/// Allows Content Writer V3 Vercel preview deployments to use per-branch redirect URIs
/// (e.g. content-writer-v3-git-main-….vercel.app) without registering each one.
/// </summary>
public sealed partial class ContentWriterAwareApplicationManager(
    IOpenIddictApplicationCache<OpenIddictEntityFrameworkCoreApplication> cache,
    ILogger<OpenIddictApplicationManager<OpenIddictEntityFrameworkCoreApplication>> logger,
    IOptionsMonitor<OpenIddictCoreOptions> options,
    IOpenIddictApplicationStore<OpenIddictEntityFrameworkCoreApplication> store)
    : OpenIddictApplicationManager<OpenIddictEntityFrameworkCoreApplication>(cache, logger, options, store)
{
    public override async ValueTask<bool> ValidateRedirectUriAsync(
        OpenIddictEntityFrameworkCoreApplication application,
        string uri,
        CancellationToken cancellationToken = default)
    {
        if (await base.ValidateRedirectUriAsync(application, uri, cancellationToken))
            return true;

        var clientId = await GetClientIdAsync(application, cancellationToken);
        return IsPreviewAwareClient(clientId) && IsAllowedVercelCallback(clientId, uri);
    }

    public override async ValueTask<bool> ValidatePostLogoutRedirectUriAsync(
        OpenIddictEntityFrameworkCoreApplication application,
        string uri,
        CancellationToken cancellationToken = default)
    {
        if (await base.ValidatePostLogoutRedirectUriAsync(application, uri, cancellationToken))
            return true;

        var clientId = await GetClientIdAsync(application, cancellationToken);
        return IsPreviewAwareClient(clientId) && IsAllowedVercelPostLogout(clientId, uri);
    }

    private static bool IsPreviewAwareClient(string? clientId) =>
        clientId is "content-writer-v3" or "geek-content-workflow" or "geek-content-creator"
            or "geek-content-creator-v2" or "geek-crawler";

    private static bool IsAllowedVercelCallback(string? clientId, string uri) =>
        clientId switch
        {
            "content-writer-v3" => ContentWriterVercelCallback().IsMatch(uri),
            "geek-content-workflow" => GeekContentWorkflowVercelCallback().IsMatch(uri),
            "geek-content-creator" => GeekContentCreatorVercelCallback().IsMatch(uri),
            "geek-content-creator-v2" => GeekContentCreatorV2VercelCallback().IsMatch(uri),
            "geek-crawler" => GeekCrawlerVercelCallback().IsMatch(uri),
            _ => false,
        };

    private static bool IsAllowedVercelPostLogout(string? clientId, string uri) =>
        clientId switch
        {
            "content-writer-v3" => ContentWriterVercelPostLogout().IsMatch(uri),
            "geek-content-workflow" => GeekContentWorkflowVercelPostLogout().IsMatch(uri),
            "geek-content-creator" => GeekContentCreatorVercelPostLogout().IsMatch(uri),
            "geek-content-creator-v2" => GeekContentCreatorV2VercelPostLogout().IsMatch(uri),
            "geek-crawler" => GeekCrawlerVercelPostLogout().IsMatch(uri),
            _ => false,
        };

    // Production: content-writer-v3.vercel.app
    // Previews require a '-' separator: content-writer-v3-git-main-….vercel.app
    // (without '-', content-writer-v3evil.vercel.app would incorrectly match)
    [GeneratedRegex(@"^https://content-writer-v3(-[\w.-]+)?\.vercel\.app/auth/callback$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContentWriterVercelCallback();

    [GeneratedRegex(@"^https://content-writer-v3(-[\w.-]+)?\.vercel\.app/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContentWriterVercelPostLogout();

    [GeneratedRegex(@"^https://geek-content-workflow(-[\w.-]+)?\.vercel\.app/auth/callback$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeekContentWorkflowVercelCallback();

    [GeneratedRegex(@"^https://geek-content-workflow(-[\w.-]+)?\.vercel\.app/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeekContentWorkflowVercelPostLogout();

    [GeneratedRegex(@"^https://geek-content-creator(-[\w.-]+)?\.vercel\.app/auth/callback$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeekContentCreatorVercelCallback();

    [GeneratedRegex(@"^https://geek-content-creator(-[\w.-]+)?\.vercel\.app/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeekContentCreatorVercelPostLogout();

    // Production / team: content-creator-v2.vercel.app, content-creator-v2-phi.vercel.app
    // Previews: content-creator-v2-git-…vercel.app (hyphen-required suffix)
    [GeneratedRegex(@"^https://content-creator-v2(-[\w.-]+)?\.vercel\.app/auth/callback$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeekContentCreatorV2VercelCallback();

    [GeneratedRegex(@"^https://content-creator-v2(-[\w.-]+)?\.vercel\.app/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeekContentCreatorV2VercelPostLogout();

    [GeneratedRegex(@"^https://geek-crawler(-[\w.-]+)?\.vercel\.app/auth/callback$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeekCrawlerVercelCallback();

    [GeneratedRegex(@"^https://geek-crawler(-[\w.-]+)?\.vercel\.app/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeekCrawlerVercelPostLogout();
}
ParseOptions.0.json�
a/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Infrastructure/DatabaseConnection.cs�using Npgsql;

namespace GeekOAuth.Server.Infrastructure;

internal static class DatabaseConnection
{
    public static NpgsqlDataSource CreateDataSource(string databaseUrl)
    {
        var normalized = NormalizeConnectionString(databaseUrl);
        return new NpgsqlDataSourceBuilder(normalized).Build();
    }

    /// <summary>
    /// Railway and other hosts provide postgresql:// URIs; NpgsqlDataSourceBuilder expects keyword format.
    /// </summary>
    internal static string NormalizeConnectionString(string connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new InvalidOperationException("DATABASE_URL is empty.");

        if (!connectionString.Contains("://", StringComparison.Ordinal))
            return connectionString;

        var uri = new Uri(connectionString);
        var userInfo = uri.UserInfo.Split(':', 2);

        var sslMode = uri.Host.Contains(".railway.internal", StringComparison.Ordinal)
            ? SslMode.Disable
            : SslMode.Require;

        var builder = new NpgsqlConnectionStringBuilder
        {
            Host = uri.Host,
            Port = uri.Port > 0 ? uri.Port : 5432,
            Database = uri.AbsolutePath.TrimStart('/'),
            Username = Uri.UnescapeDataString(userInfo[0]),
            SslMode = sslMode,
        };

        if (userInfo.Length > 1)
            builder.Password = Uri.UnescapeDataString(userInfo[1]);

        return builder.ConnectionString;
    }
}
ParseOptions.0.json�
b/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Infrastructure/OidcClientBootstrap.cs�namespace GeekOAuth.Server.Infrastructure;

internal static class OidcClientBootstrap
{
    public static Task SeedPublicClientsAsync(IServiceProvider services, CancellationToken ct = default) =>
        OidcPublicClientSeeds.SeedPublicClientsAsync(services, ct);
}
ParseOptions.0.json��
d/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Infrastructure/OidcPublicClientSeeds.cs��using OpenIddict.Abstractions;
using Serilog;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>
/// Public PKCE clients required for Geek SEO web and Electron — seeded at startup before listening.
/// </summary>
internal static class OidcPublicClientSeeds
{
    /// <summary>
    /// Content Creator's clients, projects and their billing data.
    /// </summary>
    /// <remarks>
    /// Granted to geek-content-creator-v2 only. GeekAPI requires it on every project route and
    /// answers 403 without it, so this authority being shared across Geek apps does not make one
    /// app's token good for another app's client records.
    /// </remarks>
    private const string ContentCreatorManageScope = "content-creator.manage";

    public static async Task SeedPublicClientsAsync(IServiceProvider services, CancellationToken ct = default)
    {
        await using var scope = services.CreateAsyncScope();
        var appManager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        await SeedElectronClient(appManager, ct);
        await SeedGeekSeoWebClient(appManager, ct);
        await SeedGeekAdminClient(appManager, ct);
        await SeedGeekContentWorkflowClient(appManager, ct);
        await SeedContentWriterV3Client(appManager, ct);
        await SeedGeekContentCreatorClient(appManager, ct);
        await SeedGeekContentCreatorV2Client(appManager, ct);
        await SeedGeekCrawlerClient(appManager, ct);
        await SeedGeekImageGeneratorClient(appManager, ct);
    }

    private static async Task SeedElectronClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "geek-seo-electron";
        if (await appManager.FindByClientIdAsync(clientId, ct) is not null) return;

        await appManager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Geek SEO Electron",
            RedirectUris = { new Uri("http://127.0.0.1") },
            PostLogoutRedirectUris = { new Uri("http://127.0.0.1") },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
                Permissions.Prefixes.Scope + "devices.manage",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        }, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }

    private static async Task SeedGeekSeoWebClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "geekseo";
        if (await appManager.FindByClientIdAsync(clientId, ct) is not null) return;

        await appManager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Geek SEO (Web)",
            RedirectUris =
            {
                new Uri("https://seo.geekatyourspot.com/auth/callback"),
                new Uri("http://localhost:3000/auth/callback"),
            },
            PostLogoutRedirectUris =
            {
                new Uri("https://seo.geekatyourspot.com/"),
                new Uri("http://localhost:3000/"),
            },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        }, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }

    private static async Task SeedGeekAdminClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "geek-admin";
        if (await appManager.FindByClientIdAsync(clientId, ct) is not null) return;

        await appManager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Geek Blog Admin",
            RedirectUris =
            {
                new Uri("https://admin.geekatyourspot.com/auth/callback"),
                new Uri("http://localhost:3002/auth/callback"),
            },
            PostLogoutRedirectUris =
            {
                new Uri("https://admin.geekatyourspot.com/"),
                new Uri("http://localhost:3002/"),
            },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        }, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }

    private static async Task SeedGeekContentWorkflowClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "geek-content-workflow";
        Uri[] redirectUris =
        [
            new("https://geekcontentworkflow.geekatyourspot.com/auth/callback"),
            new("https://geek-content-workflow.vercel.app/auth/callback"),
            new("http://localhost:3000/auth/callback"),
        ];
        Uri[] postLogoutRedirectUris =
        [
            new("https://geekcontentworkflow.geekatyourspot.com/"),
            new("https://geek-content-workflow.vercel.app/"),
            new("http://localhost:3000/"),
        ];

        var existing = await appManager.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await appManager.PopulateAsync(descriptor, existing, ct);
            descriptor.RedirectUris.Clear();
            foreach (var uri in redirectUris)
                descriptor.RedirectUris.Add(uri);
            descriptor.PostLogoutRedirectUris.Clear();
            foreach (var uri in postLogoutRedirectUris)
                descriptor.PostLogoutRedirectUris.Add(uri);
            await appManager.UpdateAsync(existing, descriptor, ct);
            Log.Information("OpenIddict client {ClientId} redirect URIs updated", clientId);
            return;
        }

        await appManager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Geek Content Workflow",
            RedirectUris =
            {
                redirectUris[0], redirectUris[1], redirectUris[2],
            },
            PostLogoutRedirectUris =
            {
                postLogoutRedirectUris[0], postLogoutRedirectUris[1], postLogoutRedirectUris[2],
            },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        }, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }

    private static async Task SeedGeekContentCreatorClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "geek-content-creator";
        Uri[] redirectUris =
        [
            new("https://geek-content-creator.geekatyourspot.com/auth/callback"),
            new("https://geek-content-creator.vercel.app/auth/callback"),
            new("http://localhost:3003/auth/callback"),
        ];
        Uri[] postLogoutRedirectUris =
        [
            new("https://geek-content-creator.geekatyourspot.com/"),
            new("https://geek-content-creator.vercel.app/"),
            new("http://localhost:3003/"),
        ];

        var existing = await appManager.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await appManager.PopulateAsync(descriptor, existing, ct);
            descriptor.RedirectUris.Clear();
            foreach (var uri in redirectUris)
                descriptor.RedirectUris.Add(uri);
            descriptor.PostLogoutRedirectUris.Clear();
            foreach (var uri in postLogoutRedirectUris)
                descriptor.PostLogoutRedirectUris.Add(uri);
            await appManager.UpdateAsync(existing, descriptor, ct);
            Log.Information("OpenIddict client {ClientId} redirect URIs updated", clientId);
            return;
        }

        await appManager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Geek Content Creator",
            RedirectUris =
            {
                redirectUris[0], redirectUris[1], redirectUris[2],
            },
            PostLogoutRedirectUris =
            {
                postLogoutRedirectUris[0], postLogoutRedirectUris[1], postLogoutRedirectUris[2],
            },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        }, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }

    private static async Task SeedGeekContentCreatorV2Client(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "geek-content-creator-v2";
        // OpenIddict matches redirect_uri exactly — no prefix patterns, unlike the CSP host
        // allowlist in SecurityHeadersMiddleware. Every host the app is actually served from has to
        // be listed here or sign-in fails with ID2043.
        //
        // The project-alias hosts below are what Vercel serves this project on today. They are
        // stable aliases, not per-deployment URLs (those carry a build hash and change every push).
        Uri[] redirectUris =
        [
            new("https://content-creator-v2-phi.vercel.app/auth/callback"),
            new("https://content-creator-v2.vercel.app/auth/callback"),
            new("https://content-creator-v2-jeff-martins-projects-66716453.vercel.app/auth/callback"),
            new("https://content-creator-v2-git-main-jeff-martins-projects-66716453.vercel.app/auth/callback"),
            new("http://localhost:3004/auth/callback"),
        ];
        Uri[] postLogoutRedirectUris =
        [
            new("https://content-creator-v2-phi.vercel.app/"),
            new("https://content-creator-v2.vercel.app/"),
            new("https://content-creator-v2-jeff-martins-projects-66716453.vercel.app/"),
            new("https://content-creator-v2-git-main-jeff-martins-projects-66716453.vercel.app/"),
            new("http://localhost:3004/"),
        ];

        var existing = await appManager.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await appManager.PopulateAsync(descriptor, existing, ct);
            descriptor.RedirectUris.Clear();
            foreach (var uri in redirectUris)
                descriptor.RedirectUris.Add(uri);
            descriptor.PostLogoutRedirectUris.Clear();
            foreach (var uri in postLogoutRedirectUris)
                descriptor.PostLogoutRedirectUris.Add(uri);
            // Permissions are reconciled here too, not only on create. This client already exists
            // in every environment that matters, so a scope added to the create path alone would
            // never reach it: the app would request content-creator.manage, OpenIddict would
            // refuse to issue it, and GeekAPI would answer 403 to a user who looks correctly
            // signed in. Same class of bug as the one noted below about redirect URIs, on the
            // other field.
            var contentCreatorScope = Permissions.Prefixes.Scope + ContentCreatorManageScope;
            if (!descriptor.Permissions.Contains(contentCreatorScope))
            {
                descriptor.Permissions.Add(contentCreatorScope);
                Log.Information(
                    "OpenIddict client {ClientId} granted scope {Scope}",
                    clientId,
                    ContentCreatorManageScope);
            }
            await appManager.UpdateAsync(existing, descriptor, ct);
            Log.Information("OpenIddict client {ClientId} redirect URIs and permissions updated", clientId);
            return;
        }

        // Built from the arrays rather than indexed into them: the previous form listed
        // redirectUris[0..2] explicitly, so adding a host here would have been silently dropped on a
        // fresh create while working on update — the two paths disagreeing about the same client.
        var descriptorToCreate = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Geek Content Creator v2",
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
                Permissions.Prefixes.Scope + ContentCreatorManageScope,
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        };
        foreach (var uri in redirectUris)
            descriptorToCreate.RedirectUris.Add(uri);
        foreach (var uri in postLogoutRedirectUris)
            descriptorToCreate.PostLogoutRedirectUris.Add(uri);

        await appManager.CreateAsync(descriptorToCreate, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }

    private static async Task SeedGeekCrawlerClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "geek-crawler";
        Uri[] redirectUris =
        [
            new("https://geek-crawler.vercel.app/auth/callback"),
            new("http://localhost:3000/auth/callback"),
            new("http://localhost:3001/auth/callback"),
            new("http://localhost:3005/auth/callback"),
            new("http://127.0.0.1:3000/auth/callback"),
            new("http://127.0.0.1:3001/auth/callback"),
        ];
        Uri[] postLogoutRedirectUris =
        [
            new("https://geek-crawler.vercel.app/"),
            new("http://localhost:3000/"),
            new("http://localhost:3001/"),
            new("http://localhost:3005/"),
            new("http://127.0.0.1:3000/"),
            new("http://127.0.0.1:3001/"),
        ];

        var existing = await appManager.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await appManager.PopulateAsync(descriptor, existing, ct);
            descriptor.RedirectUris.Clear();
            foreach (var uri in redirectUris)
                descriptor.RedirectUris.Add(uri);
            descriptor.PostLogoutRedirectUris.Clear();
            foreach (var uri in postLogoutRedirectUris)
                descriptor.PostLogoutRedirectUris.Add(uri);
            await appManager.UpdateAsync(existing, descriptor, ct);
            Log.Information("OpenIddict client {ClientId} redirect URIs updated", clientId);
            return;
        }

        var create = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Geek-Crawler",
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        };
        foreach (var uri in redirectUris)
            create.RedirectUris.Add(uri);
        foreach (var uri in postLogoutRedirectUris)
            create.PostLogoutRedirectUris.Add(uri);
        await appManager.CreateAsync(create, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }

    private static async Task SeedGeekImageGeneratorClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "geek-image-generator";
        Uri[] redirectUris =
        [
            new("https://geek-image-generator.geekatyourspot.com/auth/callback"),
            new("https://image-generator.geekatyourspot.com/auth/callback"),
            new("http://localhost:3000/auth/callback"),
        ];
        Uri[] postLogoutRedirectUris =
        [
            new("https://geek-image-generator.geekatyourspot.com/"),
            new("https://image-generator.geekatyourspot.com/"),
            new("http://localhost:3000/"),
        ];

        var existing = await appManager.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await appManager.PopulateAsync(descriptor, existing, ct);
            descriptor.RedirectUris.Clear();
            foreach (var uri in redirectUris)
                descriptor.RedirectUris.Add(uri);
            descriptor.PostLogoutRedirectUris.Clear();
            foreach (var uri in postLogoutRedirectUris)
                descriptor.PostLogoutRedirectUris.Add(uri);
            await appManager.UpdateAsync(existing, descriptor, ct);
            Log.Information("OpenIddict client {ClientId} redirect URIs updated", clientId);
            return;
        }

        await appManager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Geek Image Generator",
            RedirectUris =
            {
                redirectUris[0], redirectUris[1], redirectUris[2],
            },
            PostLogoutRedirectUris =
            {
                postLogoutRedirectUris[0], postLogoutRedirectUris[1], postLogoutRedirectUris[2],
            },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        }, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }

    private static async Task SeedContentWriterV3Client(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        const string clientId = "content-writer-v3";
        Uri[] redirectUris =
        [
            new("https://content-writer.geekatyourspot.com/auth/callback"),
            new("https://content-writer-v3.vercel.app/auth/callback"),
            new("https://content-writer-v3-git-main-jeff-martins-projects-66716453.vercel.app/auth/callback"),
            new("http://localhost:3000/auth/callback"),
        ];
        Uri[] postLogoutRedirectUris =
        [
            new("https://content-writer.geekatyourspot.com/"),
            new("https://content-writer-v3.vercel.app/"),
            new("https://content-writer-v3-git-main-jeff-martins-projects-66716453.vercel.app/"),
            new("http://localhost:3000/"),
        ];

        var existing = await appManager.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await appManager.PopulateAsync(descriptor, existing, ct);
            descriptor.RedirectUris.Clear();
            foreach (var uri in redirectUris)
                descriptor.RedirectUris.Add(uri);
            descriptor.PostLogoutRedirectUris.Clear();
            foreach (var uri in postLogoutRedirectUris)
                descriptor.PostLogoutRedirectUris.Add(uri);
            await appManager.UpdateAsync(existing, descriptor, ct);
            Log.Information("OpenIddict client {ClientId} redirect URIs updated", clientId);
            return;
        }

        await appManager.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = ClientTypes.Public,
            DisplayName = "Content Writer V3",
            RedirectUris =
            {
                redirectUris[0], redirectUris[1], redirectUris[2], redirectUris[3],
            },
            PostLogoutRedirectUris =
            {
                postLogoutRedirectUris[0], postLogoutRedirectUris[1], postLogoutRedirectUris[2], postLogoutRedirectUris[3],
            },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.EndSession,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Prefixes.Scope + "openid",
                Permissions.Scopes.Profile,
                Permissions.Scopes.Email,
                Permissions.Prefixes.Scope + "offline_access",
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange },
            ConsentType = ConsentTypes.Implicit,
        }, ct);
        Log.Information("OpenIddict client {ClientId} created", clientId);
    }
}
ParseOptions.0.json�
Z/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Infrastructure/ScopeSeeder.cs�using OpenIddict.Abstractions;

namespace GeekOAuth.Server.Infrastructure;

public class ScopeSeeder(
    IServiceScopeFactory scopeFactory,
    IHostApplicationLifetime lifetime) : ApplicationStartedHostedService(lifetime)
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var scopeManager = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();

        var scopes = new[]
        {
            new OpenIddictScopeDescriptor { Name = "openid",          DisplayName = "OpenID" },
            new OpenIddictScopeDescriptor { Name = "profile",         DisplayName = "Profile" },
            new OpenIddictScopeDescriptor { Name = "email",           DisplayName = "Email address" },
            new OpenIddictScopeDescriptor { Name = "offline_access",  DisplayName = "Offline access (refresh tokens)" },
            new OpenIddictScopeDescriptor { Name = "internal.api",    DisplayName = "Platform internal API" },
            new OpenIddictScopeDescriptor { Name = "devices.manage",  DisplayName = "Manage trusted devices" },
            // Content Creator's clients, projects and the billing data on them. This authority is
            // shared across Geek apps, so a valid token says only that someone signed in; this is
            // what says they were granted that data. GeekAPI returns 403 without it.
            new OpenIddictScopeDescriptor
            {
                Name = "content-creator.manage",
                DisplayName = "Manage Content Creator clients and projects",
            },
        };

        foreach (var descriptor in scopes)
        {
            if (await scopeManager.FindByNameAsync(descriptor.Name!, ct) is null)
                await scopeManager.CreateAsync(descriptor, ct);
        }
    }
}
ParseOptions.0.json�
g/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Infrastructure/SigningCertificateLoader.cs�using System.Security.Cryptography.X509Certificates;

namespace GeekOAuth.Server.Infrastructure;

public static class SigningCertificateLoader
{
    public static (X509Certificate2? Signing, X509Certificate2? Encryption) Load(IConfiguration config)
    {
        var signing = LoadCert(config["SIGNING_CERT_BASE64"], config["SIGNING_CERT_PASSWORD"]);
        var encryption = LoadCert(config["ENCRYPTION_CERT_BASE64"], config["ENCRYPTION_CERT_PASSWORD"]);
        return (signing, encryption);
    }

    private static X509Certificate2? LoadCert(string? base64, string? password)
    {
        if (string.IsNullOrWhiteSpace(base64)) return null;

        var bytes = Convert.FromBase64String(base64);
        return string.IsNullOrWhiteSpace(password)
            ? X509CertificateLoader.LoadPkcs12(bytes, null)
            : X509CertificateLoader.LoadPkcs12(bytes, password);
    }
}
ParseOptions.0.json�6
d/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Middleware/SecurityHeadersMiddleware.cs�5namespace GeekOAuth.Server.Middleware;

public sealed class SecurityHeadersMiddleware(
    RequestDelegate next,
    IHostEnvironment environment,
    IConfiguration configuration)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;

        if (!environment.IsDevelopment())
        {
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload";
        }

        headers["X-Frame-Options"] = "DENY";
        headers["X-Content-Type-Options"] = "nosniff";
        headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
        headers["Content-Security-Policy"] = BuildContentSecurityPolicy(context);
        headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()";
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Resource-Policy"] = "same-origin";
        headers["X-Permitted-Cross-Domain-Policies"] = "none";

        await next(context);
    }

    private string BuildContentSecurityPolicy(HttpContext context)
    {
        // Chrome validates the entire redirect chain after a form POST. Login posts to
        // /Account/Login, then redirects through /connect/authorize to the client's
        // redirect_uri. Those cross-origin hops must be listed in form-action.
        var formActionOrigins = ResolveFormActionOrigins(context);
        var formAction = formActionOrigins.Length > 0
            ? $"form-action 'self' {string.Join(' ', formActionOrigins)}"
            : "form-action 'self'";

        return string.Join("; ",
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data:",
            "frame-ancestors 'none'",
            "base-uri 'self'",
            formAction);
    }

    private string[] ResolveFormActionOrigins(HttpContext context)
    {
        var raw = configuration["FORM_ACTION_ORIGINS"]
            ?? configuration["CORS_ORIGINS"]
            ?? string.Empty;

        var origins = raw
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();

        if (environment.IsDevelopment())
        {
            origins.Add("http://localhost:3000");
            origins.Add("http://localhost:3003");
            origins.Add("http://localhost:3004");
            origins.Add("http://localhost:3005");
            origins.Add("http://127.0.0.1:3000");
            origins.Add("http://127.0.0.1:3005");
        }

        TryAddTrustedClientOrigin(origins, context.Request.Query["redirect_uri"].FirstOrDefault());

        // Login page carries ReturnUrl=/connect/authorize?...&redirect_uri=...
        var returnUrl = context.Request.Query["ReturnUrl"].FirstOrDefault();
        if (!string.IsNullOrEmpty(returnUrl))
        {
            var decoded = Uri.UnescapeDataString(returnUrl);
            var redirectUri = ExtractQueryValue(decoded, "redirect_uri");
            TryAddTrustedClientOrigin(origins, redirectUri);
        }

        return origins.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static void TryAddTrustedClientOrigin(List<string> origins, string? redirectUri)
    {
        if (!Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri))
            return;

        // Local apps (Geek-Crawler on :3005, etc.) authenticate against prod auth over http://localhost.
        // Chrome CSP form-action must include that exact origin or Login POSTs are blocked.
        if (uri.Scheme == Uri.UriSchemeHttp
            && (uri.IsLoopback || uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase)))
        {
            origins.Add(uri.IsDefaultPort
                ? $"{uri.Scheme}://{uri.Host}"
                : $"{uri.Scheme}://{uri.Host}:{uri.Port}");
            return;
        }

        if (uri.Scheme != Uri.UriSchemeHttps)
            return;

        if (IsTrustedClientHost(uri.Host))
            origins.Add($"{uri.Scheme}://{uri.Host}");
    }

    /// <summary>
    /// Hosts allowed to appear in form-action when they are the redirect_uri of the request in
    /// hand. Our own apex and its subdomains qualify: every first-party app lives there, and
    /// listing them one at a time meant each new host (geek-content-creator, then
    /// geek-image-generator) broke sign-in with a CSP violation until someone edited an env var.
    /// Vercel preview hosts stay enumerated — that domain is not ours, so it is not blanket-trusted.
    /// </summary>
    private static bool IsTrustedClientHost(string host) =>
        IsOwnDomain(host)
        || host.Equals("content-writer-v3.vercel.app", StringComparison.OrdinalIgnoreCase)
        || (host.StartsWith("content-writer-v3-", StringComparison.OrdinalIgnoreCase)
            && host.EndsWith(".vercel.app", StringComparison.OrdinalIgnoreCase))
        || host.Equals("geek-content-workflow.vercel.app", StringComparison.OrdinalIgnoreCase)
        || (host.StartsWith("geek-content-workflow-", StringComparison.OrdinalIgnoreCase)
            && host.EndsWith(".vercel.app", StringComparison.OrdinalIgnoreCase))
        || host.Equals("geek-content-creator.vercel.app", StringComparison.OrdinalIgnoreCase)
        || (host.StartsWith("geek-content-creator-", StringComparison.OrdinalIgnoreCase)
            && host.EndsWith(".vercel.app", StringComparison.OrdinalIgnoreCase))
        || host.Equals("content-creator-v2.vercel.app", StringComparison.OrdinalIgnoreCase)
        || (host.StartsWith("content-creator-v2-", StringComparison.OrdinalIgnoreCase)
            && host.EndsWith(".vercel.app", StringComparison.OrdinalIgnoreCase))
        || host.Equals("geek-crawler.vercel.app", StringComparison.OrdinalIgnoreCase)
        || (host.StartsWith("geek-crawler-", StringComparison.OrdinalIgnoreCase)
            && host.EndsWith(".vercel.app", StringComparison.OrdinalIgnoreCase));

    private static bool IsOwnDomain(string host) =>
        host.Equals("geekatyourspot.com", StringComparison.OrdinalIgnoreCase)
        || host.EndsWith(".geekatyourspot.com", StringComparison.OrdinalIgnoreCase);

    private static string? ExtractQueryValue(string relativeOrAbsolute, string key)
    {
        var queryIndex = relativeOrAbsolute.IndexOf('?', StringComparison.Ordinal);
        var query = queryIndex >= 0 ? relativeOrAbsolute[(queryIndex + 1)..] : relativeOrAbsolute;
        foreach (var part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0) continue;
            if (!part[..eq].Equals(key, StringComparison.OrdinalIgnoreCase)) continue;
            return Uri.UnescapeDataString(part[(eq + 1)..]);
        }

        return null;
    }
}
ParseOptions.0.json�L
g/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Migrations/20260525160330_InitialCreate.cs�Kusing System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace GeekOAuth.Migrations
{
    /// <inheritdoc />
    public partial class InitialCreate : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "DataProtectionKeys",
                columns: table => new
                {
                    Id = table.Column<int>(type: "integer", nullable: false)
                        .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                    FriendlyName = table.Column<string>(type: "text", nullable: true),
                    Xml = table.Column<string>(type: "text", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_DataProtectionKeys", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "OpenIddictApplications",
                columns: table => new
                {
                    Id = table.Column<string>(type: "text", nullable: false),
                    ApplicationType = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    ClientId = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    ClientSecret = table.Column<string>(type: "text", nullable: true),
                    ClientType = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    ConcurrencyToken = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    ConsentType = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    DisplayName = table.Column<string>(type: "text", nullable: true),
                    DisplayNames = table.Column<string>(type: "text", nullable: true),
                    JsonWebKeySet = table.Column<string>(type: "text", nullable: true),
                    Permissions = table.Column<string>(type: "text", nullable: true),
                    PostLogoutRedirectUris = table.Column<string>(type: "text", nullable: true),
                    Properties = table.Column<string>(type: "text", nullable: true),
                    RedirectUris = table.Column<string>(type: "text", nullable: true),
                    Requirements = table.Column<string>(type: "text", nullable: true),
                    Settings = table.Column<string>(type: "text", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_OpenIddictApplications", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "OpenIddictScopes",
                columns: table => new
                {
                    Id = table.Column<string>(type: "text", nullable: false),
                    ConcurrencyToken = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    Description = table.Column<string>(type: "text", nullable: true),
                    Descriptions = table.Column<string>(type: "text", nullable: true),
                    DisplayName = table.Column<string>(type: "text", nullable: true),
                    DisplayNames = table.Column<string>(type: "text", nullable: true),
                    Name = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    Properties = table.Column<string>(type: "text", nullable: true),
                    Resources = table.Column<string>(type: "text", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_OpenIddictScopes", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "OpenIddictAuthorizations",
                columns: table => new
                {
                    Id = table.Column<string>(type: "text", nullable: false),
                    ApplicationId = table.Column<string>(type: "text", nullable: true),
                    ConcurrencyToken = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    CreationDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    Properties = table.Column<string>(type: "text", nullable: true),
                    Scopes = table.Column<string>(type: "text", nullable: true),
                    Status = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    Subject = table.Column<string>(type: "character varying(400)", maxLength: 400, nullable: true),
                    Type = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_OpenIddictAuthorizations", x => x.Id);
                    table.ForeignKey(
                        name: "FK_OpenIddictAuthorizations_OpenIddictApplications_Application~",
                        column: x => x.ApplicationId,
                        principalTable: "OpenIddictApplications",
                        principalColumn: "Id");
                });

            migrationBuilder.CreateTable(
                name: "OpenIddictTokens",
                columns: table => new
                {
                    Id = table.Column<string>(type: "text", nullable: false),
                    ApplicationId = table.Column<string>(type: "text", nullable: true),
                    AuthorizationId = table.Column<string>(type: "text", nullable: true),
                    ConcurrencyToken = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    CreationDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    ExpirationDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    Payload = table.Column<string>(type: "text", nullable: true),
                    Properties = table.Column<string>(type: "text", nullable: true),
                    RedemptionDate = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    ReferenceId = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    Status = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    Subject = table.Column<string>(type: "character varying(400)", maxLength: 400, nullable: true),
                    Type = table.Column<string>(type: "character varying(150)", maxLength: 150, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_OpenIddictTokens", x => x.Id);
                    table.ForeignKey(
                        name: "FK_OpenIddictTokens_OpenIddictApplications_ApplicationId",
                        column: x => x.ApplicationId,
                        principalTable: "OpenIddictApplications",
                        principalColumn: "Id");
                    table.ForeignKey(
                        name: "FK_OpenIddictTokens_OpenIddictAuthorizations_AuthorizationId",
                        column: x => x.AuthorizationId,
                        principalTable: "OpenIddictAuthorizations",
                        principalColumn: "Id");
                });

            migrationBuilder.CreateIndex(
                name: "IX_OpenIddictApplications_ClientId",
                table: "OpenIddictApplications",
                column: "ClientId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_OpenIddictAuthorizations_ApplicationId_Status_Subject_Type",
                table: "OpenIddictAuthorizations",
                columns: new[] { "ApplicationId", "Status", "Subject", "Type" });

            migrationBuilder.CreateIndex(
                name: "IX_OpenIddictScopes_Name",
                table: "OpenIddictScopes",
                column: "Name",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_OpenIddictTokens_ApplicationId_Status_Subject_Type",
                table: "OpenIddictTokens",
                columns: new[] { "ApplicationId", "Status", "Subject", "Type" });

            migrationBuilder.CreateIndex(
                name: "IX_OpenIddictTokens_AuthorizationId",
                table: "OpenIddictTokens",
                column: "AuthorizationId");

            migrationBuilder.CreateIndex(
                name: "IX_OpenIddictTokens_ReferenceId",
                table: "OpenIddictTokens",
                column: "ReferenceId",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "DataProtectionKeys");

            migrationBuilder.DropTable(
                name: "OpenIddictScopes");

            migrationBuilder.DropTable(
                name: "OpenIddictTokens");

            migrationBuilder.DropTable(
                name: "OpenIddictAuthorizations");

            migrationBuilder.DropTable(
                name: "OpenIddictApplications");
        }
    }
}
ParseOptions.0.json�V
p/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Migrations/20260525160330_InitialCreate.Designer.cs�U// <auto-generated />
using System;
using GeekOAuth.Server.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace GeekOAuth.Migrations
{
    [DbContext(typeof(OpenIddictDbContext))]
    [Migration("20260525160330_InitialCreate")]
    partial class InitialCreate
    {
        /// <inheritdoc />
        protected override void BuildTargetModel(ModelBuilder modelBuilder)
        {
#pragma warning disable 612, 618
            modelBuilder
                .HasAnnotation("ProductVersion", "10.0.8")
                .HasAnnotation("Relational:MaxIdentifierLength", 63);

            NpgsqlModelBuilderExtensions.UseIdentityByDefaultColumns(modelBuilder);

            modelBuilder.Entity("Microsoft.AspNetCore.DataProtection.EntityFrameworkCore.DataProtectionKey", b =>
                {
                    b.Property<int>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("integer");

                    NpgsqlPropertyBuilderExtensions.UseIdentityByDefaultColumn(b.Property<int>("Id"));

                    b.Property<string>("FriendlyName")
                        .HasColumnType("text");

                    b.Property<string>("Xml")
                        .HasColumnType("text");

                    b.HasKey("Id");

                    b.ToTable("DataProtectionKeys");
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication", b =>
                {
                    b.Property<string>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("text");

                    b.Property<string>("ApplicationType")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("ClientId")
                        .HasMaxLength(100)
                        .HasColumnType("character varying(100)");

                    b.Property<string>("ClientSecret")
                        .HasColumnType("text");

                    b.Property<string>("ClientType")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("ConcurrencyToken")
                        .IsConcurrencyToken()
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("ConsentType")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("DisplayName")
                        .HasColumnType("text");

                    b.Property<string>("DisplayNames")
                        .HasColumnType("text");

                    b.Property<string>("JsonWebKeySet")
                        .HasColumnType("text");

                    b.Property<string>("Permissions")
                        .HasColumnType("text");

                    b.Property<string>("PostLogoutRedirectUris")
                        .HasColumnType("text");

                    b.Property<string>("Properties")
                        .HasColumnType("text");

                    b.Property<string>("RedirectUris")
                        .HasColumnType("text");

                    b.Property<string>("Requirements")
                        .HasColumnType("text");

                    b.Property<string>("Settings")
                        .HasColumnType("text");

                    b.HasKey("Id");

                    b.HasIndex("ClientId")
                        .IsUnique();

                    b.ToTable("OpenIddictApplications", (string)null);
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization", b =>
                {
                    b.Property<string>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("text");

                    b.Property<string>("ApplicationId")
                        .HasColumnType("text");

                    b.Property<string>("ConcurrencyToken")
                        .IsConcurrencyToken()
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<DateTime?>("CreationDate")
                        .HasColumnType("timestamp with time zone");

                    b.Property<string>("Properties")
                        .HasColumnType("text");

                    b.Property<string>("Scopes")
                        .HasColumnType("text");

                    b.Property<string>("Status")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("Subject")
                        .HasMaxLength(400)
                        .HasColumnType("character varying(400)");

                    b.Property<string>("Type")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.HasKey("Id");

                    b.HasIndex("ApplicationId", "Status", "Subject", "Type");

                    b.ToTable("OpenIddictAuthorizations", (string)null);
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreScope", b =>
                {
                    b.Property<string>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("text");

                    b.Property<string>("ConcurrencyToken")
                        .IsConcurrencyToken()
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("Description")
                        .HasColumnType("text");

                    b.Property<string>("Descriptions")
                        .HasColumnType("text");

                    b.Property<string>("DisplayName")
                        .HasColumnType("text");

                    b.Property<string>("DisplayNames")
                        .HasColumnType("text");

                    b.Property<string>("Name")
                        .HasMaxLength(200)
                        .HasColumnType("character varying(200)");

                    b.Property<string>("Properties")
                        .HasColumnType("text");

                    b.Property<string>("Resources")
                        .HasColumnType("text");

                    b.HasKey("Id");

                    b.HasIndex("Name")
                        .IsUnique();

                    b.ToTable("OpenIddictScopes", (string)null);
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreToken", b =>
                {
                    b.Property<string>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("text");

                    b.Property<string>("ApplicationId")
                        .HasColumnType("text");

                    b.Property<string>("AuthorizationId")
                        .HasColumnType("text");

                    b.Property<string>("ConcurrencyToken")
                        .IsConcurrencyToken()
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<DateTime?>("CreationDate")
                        .HasColumnType("timestamp with time zone");

                    b.Property<DateTime?>("ExpirationDate")
                        .HasColumnType("timestamp with time zone");

                    b.Property<string>("Payload")
                        .HasColumnType("text");

                    b.Property<string>("Properties")
                        .HasColumnType("text");

                    b.Property<DateTime?>("RedemptionDate")
                        .HasColumnType("timestamp with time zone");

                    b.Property<string>("ReferenceId")
                        .HasMaxLength(100)
                        .HasColumnType("character varying(100)");

                    b.Property<string>("Status")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("Subject")
                        .HasMaxLength(400)
                        .HasColumnType("character varying(400)");

                    b.Property<string>("Type")
                        .HasMaxLength(150)
                        .HasColumnType("character varying(150)");

                    b.HasKey("Id");

                    b.HasIndex("AuthorizationId");

                    b.HasIndex("ReferenceId")
                        .IsUnique();

                    b.HasIndex("ApplicationId", "Status", "Subject", "Type");

                    b.ToTable("OpenIddictTokens", (string)null);
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization", b =>
                {
                    b.HasOne("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication", "Application")
                        .WithMany("Authorizations")
                        .HasForeignKey("ApplicationId");

                    b.Navigation("Application");
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreToken", b =>
                {
                    b.HasOne("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication", "Application")
                        .WithMany("Tokens")
                        .HasForeignKey("ApplicationId");

                    b.HasOne("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization", "Authorization")
                        .WithMany("Tokens")
                        .HasForeignKey("AuthorizationId");

                    b.Navigation("Application");

                    b.Navigation("Authorization");
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication", b =>
                {
                    b.Navigation("Authorizations");

                    b.Navigation("Tokens");
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization", b =>
                {
                    b.Navigation("Tokens");
                });
#pragma warning restore 612, 618
        }
    }
}
ParseOptions.0.json�U
k/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Migrations/OpenIddictDbContextModelSnapshot.cs�T// <auto-generated />
using System;
using GeekOAuth.Server.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace GeekOAuth.Migrations
{
    [DbContext(typeof(OpenIddictDbContext))]
    partial class OpenIddictDbContextModelSnapshot : ModelSnapshot
    {
        protected override void BuildModel(ModelBuilder modelBuilder)
        {
#pragma warning disable 612, 618
            modelBuilder
                .HasAnnotation("ProductVersion", "10.0.8")
                .HasAnnotation("Relational:MaxIdentifierLength", 63);

            NpgsqlModelBuilderExtensions.UseIdentityByDefaultColumns(modelBuilder);

            modelBuilder.Entity("Microsoft.AspNetCore.DataProtection.EntityFrameworkCore.DataProtectionKey", b =>
                {
                    b.Property<int>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("integer");

                    NpgsqlPropertyBuilderExtensions.UseIdentityByDefaultColumn(b.Property<int>("Id"));

                    b.Property<string>("FriendlyName")
                        .HasColumnType("text");

                    b.Property<string>("Xml")
                        .HasColumnType("text");

                    b.HasKey("Id");

                    b.ToTable("DataProtectionKeys");
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication", b =>
                {
                    b.Property<string>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("text");

                    b.Property<string>("ApplicationType")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("ClientId")
                        .HasMaxLength(100)
                        .HasColumnType("character varying(100)");

                    b.Property<string>("ClientSecret")
                        .HasColumnType("text");

                    b.Property<string>("ClientType")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("ConcurrencyToken")
                        .IsConcurrencyToken()
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("ConsentType")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("DisplayName")
                        .HasColumnType("text");

                    b.Property<string>("DisplayNames")
                        .HasColumnType("text");

                    b.Property<string>("JsonWebKeySet")
                        .HasColumnType("text");

                    b.Property<string>("Permissions")
                        .HasColumnType("text");

                    b.Property<string>("PostLogoutRedirectUris")
                        .HasColumnType("text");

                    b.Property<string>("Properties")
                        .HasColumnType("text");

                    b.Property<string>("RedirectUris")
                        .HasColumnType("text");

                    b.Property<string>("Requirements")
                        .HasColumnType("text");

                    b.Property<string>("Settings")
                        .HasColumnType("text");

                    b.HasKey("Id");

                    b.HasIndex("ClientId")
                        .IsUnique();

                    b.ToTable("OpenIddictApplications", (string)null);
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization", b =>
                {
                    b.Property<string>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("text");

                    b.Property<string>("ApplicationId")
                        .HasColumnType("text");

                    b.Property<string>("ConcurrencyToken")
                        .IsConcurrencyToken()
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<DateTime?>("CreationDate")
                        .HasColumnType("timestamp with time zone");

                    b.Property<string>("Properties")
                        .HasColumnType("text");

                    b.Property<string>("Scopes")
                        .HasColumnType("text");

                    b.Property<string>("Status")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("Subject")
                        .HasMaxLength(400)
                        .HasColumnType("character varying(400)");

                    b.Property<string>("Type")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.HasKey("Id");

                    b.HasIndex("ApplicationId", "Status", "Subject", "Type");

                    b.ToTable("OpenIddictAuthorizations", (string)null);
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreScope", b =>
                {
                    b.Property<string>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("text");

                    b.Property<string>("ConcurrencyToken")
                        .IsConcurrencyToken()
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("Description")
                        .HasColumnType("text");

                    b.Property<string>("Descriptions")
                        .HasColumnType("text");

                    b.Property<string>("DisplayName")
                        .HasColumnType("text");

                    b.Property<string>("DisplayNames")
                        .HasColumnType("text");

                    b.Property<string>("Name")
                        .HasMaxLength(200)
                        .HasColumnType("character varying(200)");

                    b.Property<string>("Properties")
                        .HasColumnType("text");

                    b.Property<string>("Resources")
                        .HasColumnType("text");

                    b.HasKey("Id");

                    b.HasIndex("Name")
                        .IsUnique();

                    b.ToTable("OpenIddictScopes", (string)null);
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreToken", b =>
                {
                    b.Property<string>("Id")
                        .ValueGeneratedOnAdd()
                        .HasColumnType("text");

                    b.Property<string>("ApplicationId")
                        .HasColumnType("text");

                    b.Property<string>("AuthorizationId")
                        .HasColumnType("text");

                    b.Property<string>("ConcurrencyToken")
                        .IsConcurrencyToken()
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<DateTime?>("CreationDate")
                        .HasColumnType("timestamp with time zone");

                    b.Property<DateTime?>("ExpirationDate")
                        .HasColumnType("timestamp with time zone");

                    b.Property<string>("Payload")
                        .HasColumnType("text");

                    b.Property<string>("Properties")
                        .HasColumnType("text");

                    b.Property<DateTime?>("RedemptionDate")
                        .HasColumnType("timestamp with time zone");

                    b.Property<string>("ReferenceId")
                        .HasMaxLength(100)
                        .HasColumnType("character varying(100)");

                    b.Property<string>("Status")
                        .HasMaxLength(50)
                        .HasColumnType("character varying(50)");

                    b.Property<string>("Subject")
                        .HasMaxLength(400)
                        .HasColumnType("character varying(400)");

                    b.Property<string>("Type")
                        .HasMaxLength(150)
                        .HasColumnType("character varying(150)");

                    b.HasKey("Id");

                    b.HasIndex("AuthorizationId");

                    b.HasIndex("ReferenceId")
                        .IsUnique();

                    b.HasIndex("ApplicationId", "Status", "Subject", "Type");

                    b.ToTable("OpenIddictTokens", (string)null);
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization", b =>
                {
                    b.HasOne("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication", "Application")
                        .WithMany("Authorizations")
                        .HasForeignKey("ApplicationId");

                    b.Navigation("Application");
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreToken", b =>
                {
                    b.HasOne("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication", "Application")
                        .WithMany("Tokens")
                        .HasForeignKey("ApplicationId");

                    b.HasOne("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization", "Authorization")
                        .WithMany("Tokens")
                        .HasForeignKey("AuthorizationId");

                    b.Navigation("Application");

                    b.Navigation("Authorization");
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreApplication", b =>
                {
                    b.Navigation("Authorizations");

                    b.Navigation("Tokens");
                });

            modelBuilder.Entity("OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization", b =>
                {
                    b.Navigation("Tokens");
                });
#pragma warning restore 612, 618
        }
    }
}
ParseOptions.0.json�
a/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ConfirmEmail.cshtml.cs�using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace GeekOAuth.Pages.Account;

public class ConfirmEmailModel(IUserAccountService accounts) : PageModel
{
    public string? Message { get; private set; }
    public bool Succeeded { get; private set; }

    public async Task<IActionResult> OnGetAsync(string? userId, string? code)
    {
        if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(code))
        {
            Message = "Invalid confirmation link.";
            return Page();
        }

        var result = await accounts.ConfirmEmailAsync(userId, code);
        Succeeded = result.Succeeded;
        Message = result.Succeeded
            ? "Your email is confirmed. You can sign in now."
            : result.Error ?? "Confirmation failed.";

        return Page();
    }
}
ParseOptions.0.json�
h/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml.cs�using System.ComponentModel.DataAnnotations;
using System.Text;
using System.Text.Encodings.Web;
using GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

[Authorize]
[EnableRateLimiting("login-page")]
public class EnableAuthenticatorModel(UserManager<ApplicationUser> userManager) : PageModel
{
    public string SharedKey { get; private set; } = string.Empty;
    public string AuthenticatorUri { get; private set; } = string.Empty;
    public string[] RecoveryCodes { get; private set; } = [];
    public bool CodesGenerated { get; private set; }

    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");

        await LoadSharedKeyAndQrCodeUriAsync(user);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null) return RedirectToPage("Login");

        var code = Input.Code.Replace(" ", string.Empty).Replace("-", string.Empty);
        var isValid = await userManager.VerifyTwoFactorTokenAsync(
            user,
            TokenOptions.DefaultAuthenticatorProvider,
            code);

        if (!isValid)
        {
            ErrorMessage = "Invalid verification code.";
            await LoadSharedKeyAndQrCodeUriAsync(user);
            return Page();
        }

        await userManager.SetTwoFactorEnabledAsync(user, true);
        RecoveryCodes = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, 10)).ToArray();
        CodesGenerated = true;
        return Page();
    }

    private async Task LoadSharedKeyAndQrCodeUriAsync(ApplicationUser user)
    {
        var unformattedKey = await userManager.GetAuthenticatorKeyAsync(user);
        if (string.IsNullOrEmpty(unformattedKey))
        {
            await userManager.ResetAuthenticatorKeyAsync(user);
            unformattedKey = await userManager.GetAuthenticatorKeyAsync(user);
        }

        SharedKey = FormatKey(unformattedKey!);
        AuthenticatorUri = GenerateQrCodeUri(user.Email!, unformattedKey!);
    }

    private static string FormatKey(string unformattedKey)
    {
        var result = new StringBuilder();
        var currentPosition = 0;
        while (currentPosition + 4 < unformattedKey.Length)
        {
            result.Append(unformattedKey.AsSpan(currentPosition, 4)).Append(' ');
            currentPosition += 4;
        }
        if (currentPosition < unformattedKey.Length)
            result.Append(unformattedKey.AsSpan(currentPosition));
        return result.ToString().ToLowerInvariant();
    }

    private string GenerateQrCodeUri(string email, string unformattedKey)
    {
        const string issuer = "GeekOAuth";
        return $"otpauth://totp/{UrlEncoder.Default.Encode(issuer)}:{UrlEncoder.Default.Encode(email)}?secret={unformattedKey}&issuer={UrlEncoder.Default.Encode(issuer)}&digits=6";
    }

    public class InputModel
    {
        [Required, StringLength(6, MinimumLength = 6)]
        public string Code { get; set; } = string.Empty;
    }
}
ParseOptions.0.json�
c/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml.cs�using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

[EnableRateLimiting("login-page")]
public class ForgotPasswordModel(IUserAccountService accounts) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();
    public bool EmailSent { get; private set; }

    public void OnGet() { }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid) return Page();

        await accounts.RequestPasswordResetAsync(Input.Email);
        EmailSent = true;
        return Page();
    }

    public class InputModel
    {
        [Required, EmailAddress]
        public string Email { get; set; } = string.Empty;
    }
}
ParseOptions.0.json�&
Z/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml.cs�%using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Serilog;

namespace GeekOAuth.Pages.Account;

[EnableRateLimiting("login-page")]
public class LoginModel(
    IUserAuthenticationService authentication,
    UserManager<ApplicationUser> userManager,
    IAuditLogger audit) : PageModel
{
    private const string ReturnUrlTempDataKey = "LoginReturnUrl";

    [BindProperty] public InputModel Input { get; set; } = new();
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }
    public string? ErrorMessage { get; set; }
    public string? SuccessMessage { get; set; }

    public IActionResult OnGet(string? message = null)
    {
        if (message == "signed-in")
            SuccessMessage = "You are signed in. Return to your application and click Sign in again to continue.";

        // Persist across POST so password managers / stripped hidden fields cannot drop the OAuth return URL.
        if (!string.IsNullOrEmpty(ReturnUrl))
            TempData[ReturnUrlTempDataKey] = ReturnUrl;
        else if (TempData.Peek(ReturnUrlTempDataKey) is string saved && !string.IsNullOrEmpty(saved))
            ReturnUrl = saved;

        Log.Information("Login GET ReturnUrlPresent={Present} Len={Len} Authenticated={Auth}",
            !string.IsNullOrEmpty(ReturnUrl), ReturnUrl?.Length ?? 0, User.Identity?.IsAuthenticated == true);

        if (!string.IsNullOrEmpty(ReturnUrl) && User.Identity?.IsAuthenticated == true)
            return LocalRedirect(ReturnUrl);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (string.IsNullOrEmpty(ReturnUrl) && TempData[ReturnUrlTempDataKey] is string saved)
            ReturnUrl = saved;
        else if (!string.IsNullOrEmpty(ReturnUrl))
            TempData[ReturnUrlTempDataKey] = ReturnUrl;

        if (!ModelState.IsValid) return Page();

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        var attempt = await authentication.SignInAsync(Input.Email, Input.Password, Input.RememberMe);

        if (attempt.Result.Succeeded)
        {
            audit.LoginSuccess(attempt.User?.Id ?? "unknown", ip, null);
            var isLocal = !string.IsNullOrEmpty(ReturnUrl) && Url.IsLocalUrl(ReturnUrl);
            Log.Information("Login success ReturnUrlPresent={Present} IsLocal={IsLocal} Len={Len}",
                !string.IsNullOrEmpty(ReturnUrl), isLocal, ReturnUrl?.Length ?? 0);

            if (isLocal)
            {
                TempData.Remove(ReturnUrlTempDataKey);
                return LocalRedirect(ReturnUrl!);
            }

            return RedirectToPage("/Account/Login", new { message = "signed-in" });
        }

        // Keep ReturnUrl available after a failed attempt re-render.
        if (!string.IsNullOrEmpty(ReturnUrl))
            TempData[ReturnUrlTempDataKey] = ReturnUrl;

        if (attempt.Result.RequiresTwoFactor)
            return RedirectToPage("TwoFactor", new { returnUrl = ReturnUrl });

        if (attempt.Result.IsLockedOut)
        {
            var remaining = 15;
            if (attempt.User is not null)
            {
                var lockoutEnd = await userManager.GetLockoutEndDateAsync(attempt.User);
                if (lockoutEnd.HasValue)
                    remaining = (int)Math.Ceiling((lockoutEnd.Value - DateTimeOffset.UtcNow).TotalMinutes);
            }

            ErrorMessage = $"Account locked. Try again in {remaining} minute(s).";
            audit.LoginFailure(Input.Email, ip, "Lockout", 5);
            return Page();
        }

        if (attempt.Result.IsNotAllowed)
        {
            ErrorMessage = "Confirm your email before signing in. Check your inbox for the confirmation link, or register again if SMTP is not set up yet.";
            audit.LoginFailure(Input.Email, ip, "NotAllowed", 0);
            return Page();
        }

        ErrorMessage = "Invalid email or password.";
        var failCount = 0;
        if (attempt.User is not null)
            failCount = await userManager.GetAccessFailedCountAsync(attempt.User);

        audit.LoginFailure(Input.Email, ip, "InvalidCredentials", failCount);
        return Page();
    }

    public class InputModel
    {
        [Required, EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required, DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        public bool RememberMe { get; set; }
    }
}
ParseOptions.0.json�
[/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Logout.cshtml.cs�using GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Server.AspNetCore;
using Microsoft.AspNetCore.Authentication;

namespace GeekOAuth.Pages.Account;

public class LogoutModel(SignInManager<ApplicationUser> signInManager) : PageModel
{
    public async Task<IActionResult> OnGetAsync()
    {
        await signInManager.SignOutAsync();
        Response.Cookies.Delete("remember-device");

        return SignOut(
            authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            properties: new AuthenticationProperties { RedirectUri = "/" });
    }
}
ParseOptions.0.json�
]/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml.cs�
using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

[EnableRateLimiting("login-page")]
public class RegisterModel(IUserAccountService accounts) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }
    public bool RegistrationSent { get; private set; }

    public void OnGet() { }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid) return Page();

        var result = await accounts.RegisterAsync(Input.Email, Input.Password);
        if (!result.Succeeded)
        {
            ErrorMessage = result.Error ?? "Registration failed.";
            return Page();
        }

        RegistrationSent = true;
        return Page();
    }

    public class InputModel
    {
        [Required, EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), MinLength(8)]
        public string Password { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), Compare(nameof(Password))]
        public string ConfirmPassword { get; set; } = string.Empty;
    }
}
ParseOptions.0.json�
b/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml.cs�using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;

namespace GeekOAuth.Pages.Account;

[EnableRateLimiting("login-page")]
public class ResetPasswordModel(IUserAccountService accounts) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();
    public string? ErrorMessage { get; set; }
    public bool ResetComplete { get; private set; }

    public IActionResult OnGet(string? email, string? code)
    {
        if (string.IsNullOrEmpty(email) || string.IsNullOrEmpty(code))
            return RedirectToPage("ForgotPassword");

        Input.Email = email;
        Input.Code = code;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid) return Page();

        var result = await accounts.ResetPasswordAsync(Input.Email, Input.Code, Input.Password);
        if (!result.Succeeded)
        {
            ErrorMessage = result.Error ?? "Reset failed.";
            return Page();
        }

        ResetComplete = true;
        return Page();
    }

    public class InputModel
    {
        public string Email { get; set; } = string.Empty;
        public string Code { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), MinLength(8)]
        public string Password { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), Compare(nameof(Password))]
        public string ConfirmPassword { get; set; } = string.Empty;
    }
}
ParseOptions.0.json�
^/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml.cs�using System.ComponentModel.DataAnnotations;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace GeekOAuth.Pages.Account;

[EnableRateLimiting("login-page")]
public class TwoFactorModel(
    SignInManager<ApplicationUser> signInManager,
    IAuditLogger audit) : PageModel
{
    [BindProperty] public InputModel Input { get; set; } = new();
    [BindProperty] public string? ReturnUrl { get; set; }
    public string? ErrorMessage { get; set; }

    public async Task<IActionResult> OnGetAsync(string? returnUrl = null)
    {
        var user = await signInManager.GetTwoFactorAuthenticationUserAsync();
        if (user is null) return RedirectToPage("Login");

        ReturnUrl = returnUrl;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid) return Page();

        var user = await signInManager.GetTwoFactorAuthenticationUserAsync();
        if (user is null) return RedirectToPage("Login");

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var code = Input.Code.Replace(" ", string.Empty).Replace("-", string.Empty);

        var result = await signInManager.TwoFactorAuthenticatorSignInAsync(
            code, isPersistent: false, rememberClient: Input.RememberDevice);

        if (result.Succeeded)
        {
            audit.TwoFactorSuccess(user.Id, ip);
            return LocalRedirect(ReturnUrl ?? Url.Content("~/"));
        }

        audit.TwoFactorFailure(user.Id, ip);
        ErrorMessage = "Invalid authenticator code.";
        return Page();
    }

    public class InputModel
    {
        [Required, StringLength(6, MinimumLength = 6)]
        public string Code { get; set; } = string.Empty;

        public bool RememberDevice { get; set; }
    }
}
ParseOptions.0.json�
T/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml.cs�
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;

namespace GeekOAuth.Pages;

public class ConsentModel(IOpenIddictApplicationManager appManager) : PageModel
{
    public string ApplicationName { get; set; } = string.Empty;
    public IList<string> Scopes { get; set; } = [];
    public string? ReturnUrl { get; set; }

    public async Task<IActionResult> OnGetAsync(string? returnUrl = null)
    {
        ReturnUrl = returnUrl;

        var request = HttpContext.GetOpenIddictServerRequest();
        if (request?.ClientId is not null)
        {
            var app = await appManager.FindByClientIdAsync(request.ClientId);
            if (app is not null)
                ApplicationName = await appManager.GetDisplayNameAsync(app) ?? request.ClientId;

            Scopes = request.GetScopes()
                .Where(s => s is not "openid" and not "offline_access")
                .ToList();
        }

        return Page();
    }

    public IActionResult OnPost(string consent, string? returnUrl = null)
    {
        if (consent == "deny")
        {
            return Forbid(OpenIddict.Server.AspNetCore.OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }

        return LocalRedirect(returnUrl ?? Url.Content("~/"));
    }
}
ParseOptions.0.json�
R/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml.cs�using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;

namespace GeekOAuth.Pages;

public class ErrorModel : PageModel
{
    public string? Error { get; set; }
    public string? ErrorDescription { get; set; }

    public void OnGet()
    {
        var response = HttpContext.GetOpenIddictServerResponse();
        Error = response?.Error;
        ErrorDescription = response?.ErrorDescription;
    }
}
ParseOptions.0.json�;
G/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Program.cs�:using GeekOAuth.Application.DependencyInjection;
using GeekOAuth.Infrastructure.DependencyInjection;
using GeekOAuth.Server.Data;
using GeekOAuth.Server.Extensions;
using GeekOAuth.Server.Infrastructure;
using GeekOAuth.Server.Middleware;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Npgsql;
using Serilog;

Log.Logger = new LoggerConfiguration()
    .WriteTo.Console()
    .CreateBootstrapLogger();

try
{
    var builder = WebApplication.CreateBuilder(args);

    builder.Host.UseSerilog((ctx, services, config) =>
        config.ReadFrom.Configuration(ctx.Configuration)
              .ReadFrom.Services(services));

    var connectionString = builder.Configuration["DATABASE_URL"]
        ?? throw new InvalidOperationException("DATABASE_URL is required");

    var dataSource = DatabaseConnection.CreateDataSource(connectionString);

    builder.Services.AddDbContext<OpenIddictDbContext>(options =>
    {
        options.UseNpgsql(dataSource);
        options.UseOpenIddict();
    });

    builder.Services.AddGeekOAuthInfrastructure(dataSource);
    builder.Services.AddGeekOAuthApplication();
    builder.Services.AddGeekIdentity(builder.Environment);
    builder.Services.AddGeekOpenIddict(builder.Configuration, builder.Environment);

    builder.Services.AddDataProtection()
        .PersistKeysToDbContext<OpenIddictDbContext>()
        .SetApplicationName(builder.Configuration["DATA_PROTECTION_PURPOSE"] ?? "GeekOAuth")
        .SetDefaultKeyLifetime(TimeSpan.FromDays(90));

    builder.Services.Configure<ForwardedHeadersOptions>(options =>
    {
        // Fail closed: never clear KnownIPNetworks/KnownProxies unless explicit trusted hops
        // are configured. Clearing them treats every client as a trusted proxy and lets
        // X-Forwarded-For bypass rate limits. See docs/forwarded-headers-trust.md.
        GeekOAuth.Server.ForwardedHeadersConfiguration.Apply(options, builder.Configuration, builder.Environment);
    });

    builder.Services.AddHsts(options =>
    {
        options.MaxAge = TimeSpan.FromDays(365);
        options.IncludeSubDomains = true;
        options.Preload = true;
    });

    builder.Services.AddGeekRateLimiting();

    var corsOrigins = (builder.Configuration["CORS_ORIGINS"] ?? string.Empty)
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    builder.Services.AddCors(options =>
        options.AddDefaultPolicy(policy =>
            policy.SetIsOriginAllowed(origin =>
                  {
                      if (corsOrigins.Contains(origin, StringComparer.OrdinalIgnoreCase))
                          return true;
                      // Content Writer V3 production + Vercel preview deployments
                      // Preview hosts must use the hyphen separator (content-writer-v3-…).
                      // Do not allow prefix-collision hosts like content-writer-v3evil.vercel.app.
                      return Uri.TryCreate(origin, UriKind.Absolute, out var uri)
                             && uri.Scheme == Uri.UriSchemeHttps
                             && (uri.Host.Equals("content-writer-v3.vercel.app", StringComparison.OrdinalIgnoreCase)
                                 || (uri.Host.StartsWith("content-writer-v3-", StringComparison.OrdinalIgnoreCase)
                                     && uri.Host.EndsWith(".vercel.app", StringComparison.OrdinalIgnoreCase)
                                     && uri.Host.Length > "content-writer-v3-".Length));
                  })
                  .AllowAnyHeader()
                  .AllowAnyMethod()
                  .AllowCredentials()));

    builder.Services.AddAntiforgery(options =>
    {
        var isDev = builder.Environment.IsDevelopment();
        options.Cookie.Name = isDev ? "geek-af-dev" : "__Host-geek-af";
        options.Cookie.SecurePolicy = isDev ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
    });

    builder.Services.AddRazorPages();
    builder.Services.AddControllers();

    builder.Services.AddHostedService<ScopeSeeder>();
    builder.Services.AddHostedService<ClientSeeder>();

    builder.Services.AddHealthChecks()
        .AddNpgSql(DatabaseConnection.NormalizeConnectionString(connectionString), name: "postgres");

    var app = builder.Build();

    using (var scope = app.Services.CreateScope())
    {
        var db = scope.ServiceProvider.GetRequiredService<OpenIddictDbContext>();
        await MigrateDatabaseWithRetryAsync(db);
        await OidcClientBootstrap.SeedPublicClientsAsync(scope.ServiceProvider);
    }

    app.UseForwardedHeaders();

    if (!app.Environment.IsDevelopment())
    {
        app.UseHsts();
        app.UseExceptionHandler("/Error");
    }

    app.UseSerilogRequestLogging();
    app.UseHttpsRedirection();
    app.UseMiddleware<SecurityHeadersMiddleware>();
    app.UseStaticFiles();
    app.UseRouting();
    app.UseCors();
    app.UseRateLimiter();
    app.UseAuthentication();
    app.UseAuthorization();

    app.MapRazorPages();
    app.MapControllers();

    app.MapGet("/", (HttpContext context) =>
        context.User.Identity?.IsAuthenticated == true
            ? Results.Redirect("/Account/Login?message=signed-in")
            : Results.Redirect("/Account/Login"));

    app.MapHealthChecks("/health", new Microsoft.AspNetCore.Diagnostics.HealthChecks.HealthCheckOptions
    {
        ResponseWriter = async (context, report) =>
        {
            context.Response.ContentType = "application/json";
            var result = System.Text.Json.JsonSerializer.Serialize(new
            {
                status = report.Status == HealthStatus.Healthy ? "Healthy" : "Unhealthy",
                db = report.Entries.TryGetValue("postgres", out var pg) ? pg.Status.ToString() : "unknown",
                timestamp = DateTimeOffset.UtcNow,
            });
            await context.Response.WriteAsync(result);
        },
    });

    await app.RunAsync();
}
catch (HostAbortedException)
{
    // WebApplicationFactory stops the host during integration tests — do not flush Serilog here
    // or the static logger freezes and subsequent test host startups fail.
    throw;
}
catch (Exception ex)
{
    Log.Fatal(ex, "GeekOAuth host terminated unexpectedly");
    throw;
}

public partial class Program
{
    private static async Task MigrateDatabaseWithRetryAsync(OpenIddictDbContext db)
    {
        const int maxAttempts = 12;

        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            try
            {
                await db.Database.MigrateAsync();
                return;
            }
            catch (Exception ex) when (attempt < maxAttempts && IsTransientDatabaseError(ex))
            {
                var delay = TimeSpan.FromSeconds(Math.Min(attempt * 3, 30));
                Log.Warning(ex, "Database not ready (attempt {Attempt}/{Max}); retrying in {Delay}s",
                    attempt, maxAttempts, delay.TotalSeconds);
                await Task.Delay(delay);
            }
        }
    }

    private static bool IsTransientDatabaseError(Exception ex) =>
        ex is NpgsqlException or TimeoutException
        || (ex.InnerException is not null && IsTransientDatabaseError(ex.InnerException));
}
ParseOptions.0.json�
s/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/GeekOAuth.Server.GlobalUsings.g.cs�// <auto-generated/>
global using Microsoft.AspNetCore.Builder;
global using Microsoft.AspNetCore.Hosting;
global using Microsoft.AspNetCore.Http;
global using Microsoft.AspNetCore.Routing;
global using Microsoft.Extensions.Configuration;
global using Microsoft.Extensions.DependencyInjection;
global using Microsoft.Extensions.Hosting;
global using Microsoft.Extensions.Logging;
global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Net.Http;
global using System.Net.Http.Json;
global using System.Threading;
global using System.Threading.Tasks;
ParseOptions.0.json�
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/.NETCoreApp,Version=v10.0.AssemblyAttributes.cs�// <autogenerated />
using System;
using System.Reflection;
[assembly: global::System.Runtime.Versioning.TargetFrameworkAttribute(".NETCoreApp,Version=v10.0", FrameworkDisplayName = ".NET 10.0")]
ParseOptions.0.json�	
q/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/GeekOAuth.Server.AssemblyInfo.cs�//------------------------------------------------------------------------------
// <auto-generated>
//     This code was generated by a tool.
//
//     Changes to this file may cause incorrect behavior and will be lost if
//     the code is regenerated.
// </auto-generated>
//------------------------------------------------------------------------------

using System;
using System.Reflection;

[assembly: System.Reflection.AssemblyCompanyAttribute("GeekOAuth.Server")]
[assembly: System.Reflection.AssemblyConfigurationAttribute("Release")]
[assembly: System.Reflection.AssemblyFileVersionAttribute("1.0.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersionAttribute("1.0.0+f253d4ae929255bb196dcbc325b73935fe0c69ec")]
[assembly: System.Reflection.AssemblyProductAttribute("GeekOAuth.Server")]
[assembly: System.Reflection.AssemblyTitleAttribute("GeekOAuth.Server")]
[assembly: System.Reflection.AssemblyVersionAttribute("1.0.0.0")]
[assembly: System.Runtime.CompilerServices.InternalsVisibleTo("GeekOAuth.IntegrationTests")]

// Generated by the MSBuild WriteCodeFragment class.

ParseOptions.0.json�
v/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/GeekOAuth.Server.RazorAssemblyInfo.cs�//------------------------------------------------------------------------------
// <auto-generated>
//     This code was generated by a tool.
//
//     Changes to this file may cause incorrect behavior and will be lost if
//     the code is regenerated.
// </auto-generated>
//------------------------------------------------------------------------------

using System;
using System.Reflection;

[assembly: Microsoft.AspNetCore.Mvc.ApplicationParts.ProvideApplicationPartFactoryAttribute(("Microsoft.AspNetCore.Mvc.ApplicationParts.ConsolidatedAssemblyApplicationPartFact" +
    "ory, Microsoft.AspNetCore.Mvc.Razor"))]

// Generated by the MSBuild WriteCodeFragment class.

ParseOptions.0.json��	
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/System.Text.RegularExpressions.Generator/System.Text.RegularExpressions.Generator.RegexGenerator/RegexGenerator.g.cs��	// <auto-generated/>
#nullable enable
#pragma warning disable

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://content-writer-v3(-[\\w.-]+)?\\.vercel\\.app/auth/callback$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Ww].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Ii].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match '3'.<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Uu].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Ll] exactly 2 times.<br/>
        /// ○ Match a character in the set [Bb].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex ContentWriterVercelCallback() => global::System.Text.RegularExpressions.Generated.ContentWriterVercelCallback_0.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://content-writer-v3(-[\\w.-]+)?\\.vercel\\.app/?$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Ww].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Ii].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match '3'.<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/' atomically, optionally.<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex ContentWriterVercelPostLogout() => global::System.Text.RegularExpressions.Generated.ContentWriterVercelPostLogout_1.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://geek-content-workflow(-[\\w.-]+)?\\.vercel\\.app/auth/callback$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Gg].<br/>
        /// ○ Match a character in the set [Ee] exactly 2 times.<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Ww].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match a character in the set [Ff].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Ww].<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Uu].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Ll] exactly 2 times.<br/>
        /// ○ Match a character in the set [Bb].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex GeekContentWorkflowVercelCallback() => global::System.Text.RegularExpressions.Generated.GeekContentWorkflowVercelCallback_2.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://geek-content-workflow(-[\\w.-]+)?\\.vercel\\.app/?$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Gg].<br/>
        /// ○ Match a character in the set [Ee] exactly 2 times.<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Ww].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match a character in the set [Ff].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Ww].<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/' atomically, optionally.<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex GeekContentWorkflowVercelPostLogout() => global::System.Text.RegularExpressions.Generated.GeekContentWorkflowVercelPostLogout_3.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://geek-content-creator(-[\\w.-]+)?\\.vercel\\.app/auth/callback$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Gg].<br/>
        /// ○ Match a character in the set [Ee] exactly 2 times.<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Uu].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Ll] exactly 2 times.<br/>
        /// ○ Match a character in the set [Bb].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex GeekContentCreatorVercelCallback() => global::System.Text.RegularExpressions.Generated.GeekContentCreatorVercelCallback_4.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://geek-content-creator(-[\\w.-]+)?\\.vercel\\.app/?$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Gg].<br/>
        /// ○ Match a character in the set [Ee] exactly 2 times.<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/' atomically, optionally.<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex GeekContentCreatorVercelPostLogout() => global::System.Text.RegularExpressions.Generated.GeekContentCreatorVercelPostLogout_5.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://content-creator-v2(-[\\w.-]+)?\\.vercel\\.app/auth/callback$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match '2'.<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Uu].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Ll] exactly 2 times.<br/>
        /// ○ Match a character in the set [Bb].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex GeekContentCreatorV2VercelCallback() => global::System.Text.RegularExpressions.Generated.GeekContentCreatorV2VercelCallback_6.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://content-creator-v2(-[\\w.-]+)?\\.vercel\\.app/?$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Nn].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Oo].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match '2'.<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/' atomically, optionally.<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex GeekContentCreatorV2VercelPostLogout() => global::System.Text.RegularExpressions.Generated.GeekContentCreatorV2VercelPostLogout_7.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://geek-crawler(-[\\w.-]+)?\\.vercel\\.app/auth/callback$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Gg].<br/>
        /// ○ Match a character in the set [Ee] exactly 2 times.<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Ww].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Uu].<br/>
        /// ○ Match a character in the set [Tt].<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match '/'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Ll] exactly 2 times.<br/>
        /// ○ Match a character in the set [Bb].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex GeekCrawlerVercelCallback() => global::System.Text.RegularExpressions.Generated.GeekCrawlerVercelCallback_8.Instance;
    }
}

namespace GeekOAuth.Server.Infrastructure
{
    partial class ContentWriterAwareApplicationManager
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>^https://geek-crawler(-[\\w.-]+)?\\.vercel\\.app/?$</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase | RegexOptions.CultureInvariant</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// ○ Match if at the beginning of the string.<br/>
        /// ○ Match a character in the set [Hh].<br/>
        /// ○ Match a character in the set [Tt] exactly 2 times.<br/>
        /// ○ Match a character in the set [Pp].<br/>
        /// ○ Match a character in the set [Ss].<br/>
        /// ○ Match the string "://".<br/>
        /// ○ Match a character in the set [Gg].<br/>
        /// ○ Match a character in the set [Ee] exactly 2 times.<br/>
        /// ○ Match a character in the set [Kk\u212A].<br/>
        /// ○ Match '-'.<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Ww].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Optional (greedy).<br/>
        ///     ○ 1st capture group.<br/>
        ///         ○ Match '-'.<br/>
        ///         ○ Match a character in the set [\-.\w] greedily at least once.<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Vv].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Rr].<br/>
        /// ○ Match a character in the set [Cc].<br/>
        /// ○ Match a character in the set [Ee].<br/>
        /// ○ Match a character in the set [Ll].<br/>
        /// ○ Match '.'.<br/>
        /// ○ Match a character in the set [Aa].<br/>
        /// ○ Match a character in the set [Pp] exactly 2 times.<br/>
        /// ○ Match '/' atomically, optionally.<br/>
        /// ○ Match if at the end of the string or if before an ending newline.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex GeekCrawlerVercelPostLogout() => global::System.Text.RegularExpressions.Generated.GeekCrawlerVercelPostLogout_9.Instance;
    }
}

namespace System.Text.RegularExpressions.Generated
{
    using System;
    using System.Buffers;
    using System.CodeDom.Compiler;
    using System.Collections;
    using System.ComponentModel;
    using System.Globalization;
    using System.Runtime.CompilerServices;
    using System.Text.RegularExpressions;
    using System.Threading;

    /// <summary>Custom <see cref="Regex"/>-derived type for the ContentWriterVercelCallback method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class ContentWriterVercelCallback_0 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly ContentWriterVercelCallback_0 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private ContentWriterVercelCallback_0()
        {
            base.pattern = "^https://content-writer-v3(-[\\w.-]+)?\\.vercel\\.app/auth/callback$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 50 characters.
                    if (pos <= inputSpan.Length - 50)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 25 ||
                        !slice.StartsWith("https://content-writer-v3", StringComparison.OrdinalIgnoreCase)) // Match the string "https://content-writer-v3" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 25;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 25 ||
                        !slice.StartsWith(".vercel.app/auth/callbac", StringComparison.OrdinalIgnoreCase) || // Match the string ".vercel.app/auth/callbac" (ordinal case-insensitive)
                        ((((ch = slice[24]) | 0x20) != 'k') & (ch != 'K'))) // Match a character in the set [Kk\u212A].
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (26 < slice.Length || (25 < slice.Length && slice[25] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 25;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the ContentWriterVercelPostLogout method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class ContentWriterVercelPostLogout_1 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly ContentWriterVercelPostLogout_1 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private ContentWriterVercelPostLogout_1()
        {
            base.pattern = "^https://content-writer-v3(-[\\w.-]+)?\\.vercel\\.app/?$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 36 characters.
                    if (pos <= inputSpan.Length - 36)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 25 ||
                        !slice.StartsWith("https://content-writer-v3", StringComparison.OrdinalIgnoreCase)) // Match the string "https://content-writer-v3" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 25;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 11 ||
                        !slice.StartsWith(".vercel.app", StringComparison.OrdinalIgnoreCase)) // Match the string ".vercel.app" (ordinal case-insensitive)
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match '/' atomically, optionally.
                    {
                        if ((uint)slice.Length > (uint)11 && slice[11] == '/')
                        {
                            slice = slice.Slice(1);
                            pos++;
                        }
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (12 < slice.Length || (11 < slice.Length && slice[11] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 11;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the GeekContentWorkflowVercelCallback method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class GeekContentWorkflowVercelCallback_2 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly GeekContentWorkflowVercelCallback_2 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private GeekContentWorkflowVercelCallback_2()
        {
            base.pattern = "^https://geek-content-workflow(-[\\w.-]+)?\\.vercel\\.app/auth/callback$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 54 characters.
                    if (pos <= inputSpan.Length - 54)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 29 ||
                        !slice.StartsWith("https://gee", StringComparison.OrdinalIgnoreCase) || // Match the string "https://gee" (ordinal case-insensitive)
                        ((((ch = slice[11]) | 0x20) != 'k') & (ch != 'K')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(12).StartsWith("-content-wor", StringComparison.OrdinalIgnoreCase) || // Match the string "-content-wor" (ordinal case-insensitive)
                        ((((ch = slice[24]) | 0x20) != 'k') & (ch != 'K')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(25).StartsWith("flow", StringComparison.OrdinalIgnoreCase)) // Match the string "flow" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 29;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 25 ||
                        !slice.StartsWith(".vercel.app/auth/callbac", StringComparison.OrdinalIgnoreCase) || // Match the string ".vercel.app/auth/callbac" (ordinal case-insensitive)
                        ((((ch = slice[24]) | 0x20) != 'k') & (ch != 'K'))) // Match a character in the set [Kk\u212A].
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (26 < slice.Length || (25 < slice.Length && slice[25] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 25;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the GeekContentWorkflowVercelPostLogout method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class GeekContentWorkflowVercelPostLogout_3 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly GeekContentWorkflowVercelPostLogout_3 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private GeekContentWorkflowVercelPostLogout_3()
        {
            base.pattern = "^https://geek-content-workflow(-[\\w.-]+)?\\.vercel\\.app/?$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 40 characters.
                    if (pos <= inputSpan.Length - 40)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 29 ||
                        !slice.StartsWith("https://gee", StringComparison.OrdinalIgnoreCase) || // Match the string "https://gee" (ordinal case-insensitive)
                        ((((ch = slice[11]) | 0x20) != 'k') & (ch != 'K')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(12).StartsWith("-content-wor", StringComparison.OrdinalIgnoreCase) || // Match the string "-content-wor" (ordinal case-insensitive)
                        ((((ch = slice[24]) | 0x20) != 'k') & (ch != 'K')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(25).StartsWith("flow", StringComparison.OrdinalIgnoreCase)) // Match the string "flow" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 29;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 11 ||
                        !slice.StartsWith(".vercel.app", StringComparison.OrdinalIgnoreCase)) // Match the string ".vercel.app" (ordinal case-insensitive)
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match '/' atomically, optionally.
                    {
                        if ((uint)slice.Length > (uint)11 && slice[11] == '/')
                        {
                            slice = slice.Slice(1);
                            pos++;
                        }
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (12 < slice.Length || (11 < slice.Length && slice[11] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 11;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the GeekContentCreatorVercelCallback method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class GeekContentCreatorVercelCallback_4 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly GeekContentCreatorVercelCallback_4 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private GeekContentCreatorVercelCallback_4()
        {
            base.pattern = "^https://geek-content-creator(-[\\w.-]+)?\\.vercel\\.app/auth/callback$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 53 characters.
                    if (pos <= inputSpan.Length - 53)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 28 ||
                        !slice.StartsWith("https://gee", StringComparison.OrdinalIgnoreCase) || // Match the string "https://gee" (ordinal case-insensitive)
                        ((((ch = slice[11]) | 0x20) != 'k') & (ch != 'K')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(12).StartsWith("-content-creator", StringComparison.OrdinalIgnoreCase)) // Match the string "-content-creator" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 28;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 25 ||
                        !slice.StartsWith(".vercel.app/auth/callbac", StringComparison.OrdinalIgnoreCase) || // Match the string ".vercel.app/auth/callbac" (ordinal case-insensitive)
                        ((((ch = slice[24]) | 0x20) != 'k') & (ch != 'K'))) // Match a character in the set [Kk\u212A].
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (26 < slice.Length || (25 < slice.Length && slice[25] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 25;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the GeekContentCreatorVercelPostLogout method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class GeekContentCreatorVercelPostLogout_5 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly GeekContentCreatorVercelPostLogout_5 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private GeekContentCreatorVercelPostLogout_5()
        {
            base.pattern = "^https://geek-content-creator(-[\\w.-]+)?\\.vercel\\.app/?$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 39 characters.
                    if (pos <= inputSpan.Length - 39)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 28 ||
                        !slice.StartsWith("https://gee", StringComparison.OrdinalIgnoreCase) || // Match the string "https://gee" (ordinal case-insensitive)
                        ((((ch = slice[11]) | 0x20) != 'k') & (ch != 'K')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(12).StartsWith("-content-creator", StringComparison.OrdinalIgnoreCase)) // Match the string "-content-creator" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 28;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 11 ||
                        !slice.StartsWith(".vercel.app", StringComparison.OrdinalIgnoreCase)) // Match the string ".vercel.app" (ordinal case-insensitive)
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match '/' atomically, optionally.
                    {
                        if ((uint)slice.Length > (uint)11 && slice[11] == '/')
                        {
                            slice = slice.Slice(1);
                            pos++;
                        }
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (12 < slice.Length || (11 < slice.Length && slice[11] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 11;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the GeekContentCreatorV2VercelCallback method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class GeekContentCreatorV2VercelCallback_6 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly GeekContentCreatorV2VercelCallback_6 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private GeekContentCreatorV2VercelCallback_6()
        {
            base.pattern = "^https://content-creator-v2(-[\\w.-]+)?\\.vercel\\.app/auth/callback$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 51 characters.
                    if (pos <= inputSpan.Length - 51)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 26 ||
                        !slice.StartsWith("https://content-creator-v2", StringComparison.OrdinalIgnoreCase)) // Match the string "https://content-creator-v2" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 26;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 25 ||
                        !slice.StartsWith(".vercel.app/auth/callbac", StringComparison.OrdinalIgnoreCase) || // Match the string ".vercel.app/auth/callbac" (ordinal case-insensitive)
                        ((((ch = slice[24]) | 0x20) != 'k') & (ch != 'K'))) // Match a character in the set [Kk\u212A].
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (26 < slice.Length || (25 < slice.Length && slice[25] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 25;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the GeekContentCreatorV2VercelPostLogout method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class GeekContentCreatorV2VercelPostLogout_7 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly GeekContentCreatorV2VercelPostLogout_7 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private GeekContentCreatorV2VercelPostLogout_7()
        {
            base.pattern = "^https://content-creator-v2(-[\\w.-]+)?\\.vercel\\.app/?$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 37 characters.
                    if (pos <= inputSpan.Length - 37)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 26 ||
                        !slice.StartsWith("https://content-creator-v2", StringComparison.OrdinalIgnoreCase)) // Match the string "https://content-creator-v2" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 26;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 11 ||
                        !slice.StartsWith(".vercel.app", StringComparison.OrdinalIgnoreCase)) // Match the string ".vercel.app" (ordinal case-insensitive)
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match '/' atomically, optionally.
                    {
                        if ((uint)slice.Length > (uint)11 && slice[11] == '/')
                        {
                            slice = slice.Slice(1);
                            pos++;
                        }
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (12 < slice.Length || (11 < slice.Length && slice[11] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 11;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the GeekCrawlerVercelCallback method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class GeekCrawlerVercelCallback_8 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly GeekCrawlerVercelCallback_8 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private GeekCrawlerVercelCallback_8()
        {
            base.pattern = "^https://geek-crawler(-[\\w.-]+)?\\.vercel\\.app/auth/callback$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 45 characters.
                    if (pos <= inputSpan.Length - 45)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 20 ||
                        !slice.StartsWith("https://gee", StringComparison.OrdinalIgnoreCase) || // Match the string "https://gee" (ordinal case-insensitive)
                        ((((ch = slice[11]) | 0x20) != 'k') & (ch != 'K')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(12).StartsWith("-crawler", StringComparison.OrdinalIgnoreCase)) // Match the string "-crawler" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 20;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 25 ||
                        !slice.StartsWith(".vercel.app/auth/callbac", StringComparison.OrdinalIgnoreCase) || // Match the string ".vercel.app/auth/callbac" (ordinal case-insensitive)
                        ((((ch = slice[24]) | 0x20) != 'k') & (ch != 'K'))) // Match a character in the set [Kk\u212A].
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (26 < slice.Length || (25 < slice.Length && slice[25] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 25;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Custom <see cref="Regex"/>-derived type for the GeekCrawlerVercelPostLogout method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class GeekCrawlerVercelPostLogout_9 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly GeekCrawlerVercelPostLogout_9 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private GeekCrawlerVercelPostLogout_9()
        {
            base.pattern = "^https://geek-crawler(-[\\w.-]+)?\\.vercel\\.app/?$";
            base.roptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // The pattern is anchored.  Validate the current position and try to match at it only.
                    if (TryFindNextPossibleStartingPosition(inputSpan) && !TryMatchAtCurrentPosition(inputSpan))
                    {
                        base.runtextpos = inputSpan.Length;
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 31 characters.
                    if (pos <= inputSpan.Length - 31)
                    {
                        // The pattern leads with a beginning (\A) anchor.
                        if (pos == 0)
                        {
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    int loop_iteration = 0;
                    int stackpos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    // Match if at the beginning of the string.
                    if (pos != 0)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    if ((uint)slice.Length < 20 ||
                        !slice.StartsWith("https://gee", StringComparison.OrdinalIgnoreCase) || // Match the string "https://gee" (ordinal case-insensitive)
                        ((((ch = slice[11]) | 0x20) != 'k') & (ch != 'K')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(12).StartsWith("-crawler", StringComparison.OrdinalIgnoreCase)) // Match the string "-crawler" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Optional (greedy).
                    //{
                        pos += 20;
                        slice = inputSpan.Slice(pos);
                        loop_iteration = 0;
                        
                        LoopBody:
                        Utilities.StackPush(ref base.runstack!, ref stackpos, base.Crawlpos(), pos);
                        
                        loop_iteration++;
                        
                        // 1st capture group.
                        //{
                            int capture_starting_pos = pos;
                            
                            // Match '-'.
                            if (slice.IsEmpty || slice[0] != '-')
                            {
                                goto LoopIterationNoMatch;
                            }
                            
                            // Match a character in the set [\-.\w] greedily at least once.
                            //{
                                pos++;
                                slice = inputSpan.Slice(pos);
                                charloop_starting_pos = pos;
                                
                                int iteration = 0;
                                while ((uint)iteration < (uint)slice.Length && ((ch = slice[iteration]) < 128 ? ("\0\0怀Ͽ\ufffe蟿\ufffe߿"[ch >> 4] & (1 << (ch & 0xF))) != 0 : RegexRunner.CharInClass((char)ch, "\0\u0002\n-/\0\u0002\u0004\u0005\u0003\u0001\u0006\t\u0013\0")))
                                {
                                    iteration++;
                                }
                                
                                if (iteration == 0)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                
                                slice = slice.Slice(iteration);
                                pos += iteration;
                                
                                charloop_ending_pos = pos;
                                charloop_starting_pos++;
                                goto CharLoopEnd;
                                
                                CharLoopBacktrack:
                                UncaptureUntil(base.runstack![--stackpos]);
                                Utilities.StackPop(base.runstack!, ref stackpos, out charloop_ending_pos, out charloop_starting_pos);
                                
                                if (Utilities.s_hasTimeout)
                                {
                                    base.CheckTimeout();
                                }
                                
                                if (charloop_starting_pos >= charloop_ending_pos)
                                {
                                    goto LoopIterationNoMatch;
                                }
                                pos = --charloop_ending_pos;
                                slice = inputSpan.Slice(pos);
                                
                                CharLoopEnd:
                                Utilities.StackPush(ref base.runstack!, ref stackpos, charloop_starting_pos, charloop_ending_pos, base.Crawlpos());
                            //}
                            
                            base.Capture(1, capture_starting_pos, pos);
                            
                            Utilities.StackPush(ref base.runstack!, ref stackpos, capture_starting_pos);
                            goto CaptureSkipBacktrack;
                            
                            CaptureBacktrack:
                            capture_starting_pos = base.runstack![--stackpos];
                            goto CharLoopBacktrack;
                            
                            CaptureSkipBacktrack:;
                        //}
                        
                        
                        // The loop has an upper bound of 1. Continue iterating greedily if it hasn't yet been reached.
                        if (loop_iteration == 0)
                        {
                            goto LoopBody;
                        }
                        goto LoopEnd;
                        
                        // The loop iteration failed. Put state back to the way it was before the iteration.
                        LoopIterationNoMatch:
                        if (--loop_iteration < 0)
                        {
                            // Unable to match the remainder of the expression after exhausting the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        pos = base.runstack![--stackpos];
                        UncaptureUntil(base.runstack![--stackpos]);
                        slice = inputSpan.Slice(pos);
                        goto LoopEnd;
                        
                        LoopBacktrack:
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (loop_iteration == 0)
                        {
                            // No iterations of the loop remain to backtrack into. Fail the loop.
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        goto CaptureBacktrack;
                        LoopEnd:;
                    //}
                    
                    if ((uint)slice.Length < 11 ||
                        !slice.StartsWith(".vercel.app", StringComparison.OrdinalIgnoreCase)) // Match the string ".vercel.app" (ordinal case-insensitive)
                    {
                        goto LoopBacktrack;
                    }
                    
                    // Match '/' atomically, optionally.
                    {
                        if ((uint)slice.Length > (uint)11 && slice[11] == '/')
                        {
                            slice = slice.Slice(1);
                            pos++;
                        }
                    }
                    
                    // Match if at the end of the string or if before an ending newline.
                    if (12 < slice.Length || (11 < slice.Length && slice[11] != '\n'))
                    {
                        goto LoopBacktrack;
                    }
                    
                    // The input matched.
                    pos += 11;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Helper methods used by generated <see cref="Regex"/>-derived implementations.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file static class Utilities
    {
        /// <summary>Default timeout value set in <see cref="AppContext"/>, or <see cref="Regex.InfiniteMatchTimeout"/> if none was set.</summary>
        internal static readonly TimeSpan s_defaultTimeout = AppContext.GetData("REGEX_DEFAULT_MATCH_TIMEOUT") is TimeSpan timeout ? timeout : Regex.InfiniteMatchTimeout;
        
        /// <summary>Whether <see cref="s_defaultTimeout"/> is non-infinite.</summary>
        internal static readonly bool s_hasTimeout = s_defaultTimeout != Regex.InfiniteMatchTimeout;
        
        /// <summary>Pops 2 values from the backtracking stack.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void StackPop(int[] stack, ref int pos, out int arg0, out int arg1)
        {
            arg0 = stack[--pos];
            arg1 = stack[--pos];
        }
        
        /// <summary>Pushes 1 value onto the backtracking stack.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void StackPush(ref int[] stack, ref int pos, int arg0)
        {
            // If there's space available for the value, store it.
            int[] s = stack;
            int p = pos;
            if ((uint)p < (uint)s.Length)
            {
                s[p] = arg0;
                pos++;
                return;
            }
        
            // Otherwise, resize the stack to make room and try again.
            WithResize(ref stack, ref pos, arg0);
        
            // <summary>Resize the backtracking stack array and push 1 value onto the stack.</summary>
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void WithResize(ref int[] stack, ref int pos, int arg0)
            {
                Array.Resize(ref stack, (pos + 0) * 2);
                StackPush(ref stack, ref pos, arg0);
            }
        }
        
        /// <summary>Pushes 2 values onto the backtracking stack.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void StackPush(ref int[] stack, ref int pos, int arg0, int arg1)
        {
            // If there's space available for all 2 values, store them.
            int[] s = stack;
            int p = pos;
            if ((uint)(p + 1) < (uint)s.Length)
            {
                s[p] = arg0;
                s[p + 1] = arg1;
                pos += 2;
                return;
            }
        
            // Otherwise, resize the stack to make room and try again.
            WithResize(ref stack, ref pos, arg0, arg1);
        
            // <summary>Resize the backtracking stack array and push 2 values onto the stack.</summary>
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void WithResize(ref int[] stack, ref int pos, int arg0, int arg1)
            {
                Array.Resize(ref stack, (pos + 1) * 2);
                StackPush(ref stack, ref pos, arg0, arg1);
            }
        }
        
        /// <summary>Pushes 3 values onto the backtracking stack.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void StackPush(ref int[] stack, ref int pos, int arg0, int arg1, int arg2)
        {
            // If there's space available for all 3 values, store them.
            int[] s = stack;
            int p = pos;
            if ((uint)(p + 2) < (uint)s.Length)
            {
                s[p] = arg0;
                s[p + 1] = arg1;
                s[p + 2] = arg2;
                pos += 3;
                return;
            }
        
            // Otherwise, resize the stack to make room and try again.
            WithResize(ref stack, ref pos, arg0, arg1, arg2);
        
            // <summary>Resize the backtracking stack array and push 3 values onto the stack.</summary>
            [MethodImpl(MethodImplOptions.NoInlining)]
            static void WithResize(ref int[] stack, ref int pos, int arg0, int arg1, int arg2)
            {
                Array.Resize(ref stack, (pos + 2) * 2);
                StackPush(ref stack, ref pos, arg0, arg1, arg2);
            }
        }
    }
}
ParseOptions.0.json�&
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Account_ConfirmEmail_cshtml.g.cs�$#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ConfirmEmail.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "51241927bfd970dcb27369332d133fd5866d901050ea75677965d0af1d90ba37"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Account.Pages_Account_ConfirmEmail), @"mvc.1.0.razor-page", @"/Pages/Account/ConfirmEmail.cshtml")]
namespace GeekOAuth.Pages.Account
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Account/ConfirmEmail.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Account_ConfirmEmail : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ConfirmEmail.cshtml"

    ViewData["Title"] = "Confirm email";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Confirm email</h1>\n    <p class=\"auth-hint\" role=\"status\">");
            Write(
#nullable restore
#line (9,41)-(9,54) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ConfirmEmail.cshtml"
Model.Message

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</p>\n");
#nullable restore
#line (10,6)-(12,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ConfirmEmail.cshtml"
if (Model.Succeeded)
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <a class=\"auth-button\" href=\"/Account/Login\">Sign in</a>\n");
#nullable restore
#line (13,1)-(14,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ConfirmEmail.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.Account.ConfirmEmailModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.ConfirmEmailModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.ConfirmEmailModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,49) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ConfirmEmail.cshtml"
GeekOAuth.Pages.Account.ConfirmEmailModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json�s
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Account_EnableAuthenticator_cshtml.g.cs�q#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "83703345518a53e6d33cde2295d71c88b685f8549f6668acd1389fb499f4027a"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Account.Pages_Account_EnableAuthenticator), @"mvc.1.0.razor-page", @"/Pages/Account/EnableAuthenticator.cshtml")]
namespace GeekOAuth.Pages.Account
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Account/EnableAuthenticator.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Account_EnableAuthenticator : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_0 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("one-time-code"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_1 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("method", "post", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        #line hidden
        #pragma warning disable 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperExecutionContext __tagHelperExecutionContext;
        #pragma warning restore 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner __tagHelperRunner = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner();
        #pragma warning disable 0169
        private string __tagHelperStringValueBuffer;
        #pragma warning restore 0169
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __backed__tagHelperScopeManager = null;
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __tagHelperScopeManager
        {
            get
            {
                if (__backed__tagHelperScopeManager == null)
                {
                    __backed__tagHelperScopeManager = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager(StartTagHelperWritingScope, EndTagHelperWritingScope);
                }
                return __backed__tagHelperScopeManager;
            }
        }
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper;
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"

    ViewData["Title"] = "Two-factor authentication";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Set up authenticator</h1>\n\n");
#nullable restore
#line (10,6)-(12,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
if (Model.CodesGenerated)
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <p class=\"auth-hint\" role=\"status\">Save these recovery codes in a secure place:</p>\n        <ul class=\"auth-codes\" aria-label=\"Recovery codes\">\n");
#nullable restore
#line (14,14)-(16,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
foreach (var code in Model.RecoveryCodes)
            {

#line default
#line hidden
#nullable disable

            WriteLiteral("                <li>");
            Write(
#nullable restore
#line (16,22)-(16,26) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
code

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</li>\n");
#nullable restore
#line (17,1)-(18,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
            }

#line default
#line hidden
#nullable disable

            WriteLiteral("        </ul>\n        <a class=\"auth-button\" href=\"/\">Done</a>\n");
#nullable restore
#line (20,1)-(23,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
    }
    else
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <p class=\"auth-hint\">Scan this URI in your authenticator app, or enter the key manually.</p>\n        <p class=\"auth-mono\">");
            Write(
#nullable restore
#line (24,31)-(24,53) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
Model.AuthenticatorUri

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</p>\n        <p class=\"auth-mono\">Key: ");
            Write(
#nullable restore
#line (25,36)-(25,51) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
Model.SharedKey

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</p>\n");
#nullable restore
#line (27,10)-(29,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
if (!string.IsNullOrEmpty(Model.ErrorMessage))
        {

#line default
#line hidden
#nullable disable

            WriteLiteral("            <div class=\"auth-error\" role=\"alert\">");
            Write(
#nullable restore
#line (29,51)-(29,69) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
Model.ErrorMessage

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</div>\n");
#nullable restore
#line (30,1)-(30,10) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
        }

#line default
#line hidden
#nullable disable

            WriteLiteral("        ");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("form", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "83703345518a53e6d33cde2295d71c88b685f8549f6668acd1389fb499f4027a7487", async() => {
                WriteLiteral("\n            <div class=\"auth-field\">\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "83703345518a53e6d33cde2295d71c88b685f8549f6668acd1389fb499f4027a7821", async() => {
                    WriteLiteral("Verification code");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (34,33)-(34,43) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
Input.Code

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "83703345518a53e6d33cde2295d71c88b685f8549f6668acd1389fb499f4027a9457", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (35,33)-(35,43) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
Input.Code

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_0);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            </div>\n            <button type=\"submit\" class=\"auth-button\">Verify</button>\n        ");
            }
            );
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper.Method = (string)__tagHelperAttribute_1.Value;
            __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_1);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n");
#nullable restore
#line (39,1)-(40,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.Account.EnableAuthenticatorModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.EnableAuthenticatorModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.EnableAuthenticatorModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,56) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/EnableAuthenticator.cshtml"
GeekOAuth.Pages.Account.EnableAuthenticatorModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json�f
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Account_ForgotPassword_cshtml.g.cs�d#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "d1fb3e3acdc23da2152e7116b627078afac29ec369cb4904f757af37224c971e"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Account.Pages_Account_ForgotPassword), @"mvc.1.0.razor-page", @"/Pages/Account/ForgotPassword.cshtml")]
namespace GeekOAuth.Pages.Account
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Account/ForgotPassword.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Account_ForgotPassword : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_0 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "email", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_1 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("email"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_2 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("method", "post", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        #line hidden
        #pragma warning disable 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperExecutionContext __tagHelperExecutionContext;
        #pragma warning restore 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner __tagHelperRunner = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner();
        #pragma warning disable 0169
        private string __tagHelperStringValueBuffer;
        #pragma warning restore 0169
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __backed__tagHelperScopeManager = null;
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __tagHelperScopeManager
        {
            get
            {
                if (__backed__tagHelperScopeManager == null)
                {
                    __backed__tagHelperScopeManager = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager(StartTagHelperWritingScope, EndTagHelperWritingScope);
                }
                return __backed__tagHelperScopeManager;
            }
        }
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper;
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml"

    ViewData["Title"] = "Forgot password";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Forgot password</h1>\n");
#nullable restore
#line (9,6)-(11,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml"
if (Model.EmailSent)
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <p class=\"auth-hint\" role=\"status\">If that email exists, a reset link was sent. In Development, check the server console.</p>\n        <p><a href=\"/Account/Login\">Back to sign in</a></p>\n");
#nullable restore
#line (13,1)-(16,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml"
    }
    else
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        ");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("form", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "d1fb3e3acdc23da2152e7116b627078afac29ec369cb4904f757af37224c971e5314", async() => {
                WriteLiteral("\n            <div class=\"auth-field\">\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "d1fb3e3acdc23da2152e7116b627078afac29ec369cb4904f757af37224c971e5648", async() => {
                    WriteLiteral("Email");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (18,33)-(18,44) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "d1fb3e3acdc23da2152e7116b627078afac29ec369cb4904f757af37224c971e7268", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (19,33)-(19,44) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_0.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_0);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_1);
                BeginWriteTagHelperAttribute();
                __tagHelperStringValueBuffer = EndWriteTagHelperAttribute();
                __tagHelperExecutionContext.AddHtmlAttribute("autofocus", Html.Raw(__tagHelperStringValueBuffer), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.Minimized);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            </div>\n            <button type=\"submit\" class=\"auth-button\">Send reset link</button>\n        ");
            }
            );
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper.Method = (string)__tagHelperAttribute_2.Value;
            __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_2);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n        <p class=\"auth-footer\"><a href=\"/Account/Login\">Back to sign in</a></p>\n");
#nullable restore
#line (24,1)-(25,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.Account.ForgotPasswordModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.ForgotPasswordModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.ForgotPasswordModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,51) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ForgotPassword.cshtml"
GeekOAuth.Pages.Account.ForgotPasswordModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json��
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Account_Login_cshtml.g.cs��#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Account.Pages_Account_Login), @"mvc.1.0.razor-page", @"/Pages/Account/Login.cshtml")]
namespace GeekOAuth.Pages.Account
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Account/Login.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Account_Login : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_0 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "email", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_1 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("email"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_2 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("aria-describedby", new global::Microsoft.AspNetCore.Html.HtmlString("email-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_3 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("id", new global::Microsoft.AspNetCore.Html.HtmlString("email-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_4 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("role", new global::Microsoft.AspNetCore.Html.HtmlString("alert"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_5 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("class", new global::Microsoft.AspNetCore.Html.HtmlString("auth-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_6 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "password", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_7 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("current-password"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_8 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("aria-describedby", new global::Microsoft.AspNetCore.Html.HtmlString("password-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_9 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("id", new global::Microsoft.AspNetCore.Html.HtmlString("password-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_10 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "checkbox", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_11 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "hidden", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_12 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("method", "post", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_13 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("on"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        #line hidden
        #pragma warning disable 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperExecutionContext __tagHelperExecutionContext;
        #pragma warning restore 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner __tagHelperRunner = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner();
        #pragma warning disable 0169
        private string __tagHelperStringValueBuffer;
        #pragma warning restore 0169
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __backed__tagHelperScopeManager = null;
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __tagHelperScopeManager
        {
            get
            {
                if (__backed__tagHelperScopeManager == null)
                {
                    __backed__tagHelperScopeManager = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager(StartTagHelperWritingScope, EndTagHelperWritingScope);
                }
                return __backed__tagHelperScopeManager;
            }
        }
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.ValidationMessageTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper;
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"

    ViewData["Title"] = "Sign in";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Sign in</h1>\n\n");
#nullable restore
#line (10,6)-(12,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
if (!string.IsNullOrEmpty(Model.SuccessMessage))
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <div class=\"auth-success\" role=\"status\">");
            Write(
#nullable restore
#line (12,50)-(12,70) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Model.SuccessMessage

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</div>\n");
#nullable restore
#line (13,1)-(14,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("\n");
#nullable restore
#line (15,6)-(17,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
if (!string.IsNullOrEmpty(Model.ErrorMessage))
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <div class=\"auth-error\" role=\"alert\">");
            Write(
#nullable restore
#line (17,47)-(17,65) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Model.ErrorMessage

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</div>\n");
#nullable restore
#line (18,1)-(19,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("\n    ");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("form", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da10038", async() => {
                WriteLiteral("\n        <div class=\"auth-field\">\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da10365", async() => {
                    WriteLiteral("Email");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (22,29)-(22,40) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da11973", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (23,29)-(23,40) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_0.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_0);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_1);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_2);
                BeginWriteTagHelperAttribute();
                __tagHelperStringValueBuffer = EndWriteTagHelperAttribute();
                __tagHelperExecutionContext.AddHtmlAttribute("autofocus", Html.Raw(__tagHelperStringValueBuffer), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.Minimized);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("span", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da14239", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.ValidationMessageTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (24,39)-(24,50) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-validation-for", __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_3);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_4);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_5);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n        </div>\n\n        <div class=\"auth-field\">\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da16186", async() => {
                    WriteLiteral("Password");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (28,29)-(28,43) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Input.Password

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da17800", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (29,29)-(29,43) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Input.Password

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_6.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_6);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_7);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_8);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("span", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da19748", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.ValidationMessageTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (30,39)-(30,53) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Input.Password

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-validation-for", __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_9);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_4);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_5);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n        </div>\n\n        <div class=\"auth-field auth-checkbox\">\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da21712", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (34,29)-(34,45) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Input.RememberMe

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_10.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_10);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da23492", async() => {
                    WriteLiteral("Keep me signed in");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (35,29)-(35,45) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
Input.RememberMe

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n        </div>\n\n        ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "37f218e364a4141a1e72f7005fd6fe4c3d86b8d331dbe9abc52f8f18a75173da25131", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_11.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_11);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (38,39)-(38,48) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
ReturnUrl

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n        <button type=\"submit\" class=\"auth-button\">Sign in</button>\n    ");
            }
            );
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper.Method = (string)__tagHelperAttribute_12.Value;
            __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_12);
            __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_13);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n    <p class=\"auth-footer\"><a href=\"/Account/ForgotPassword\">Forgot password?</a> · <a href=\"/Account/Register\">Create account</a></p>\n</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.Account.LoginModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.LoginModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.LoginModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,42) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Login.cshtml"
GeekOAuth.Pages.Account.LoginModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json�
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Account_Logout_cshtml.g.cs�#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Logout.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "d614f668c34f88a59bc8cd4b4f86a08c7095edfbb54cb56a22db1c32857651ac"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Account.Pages_Account_Logout), @"mvc.1.0.razor-page", @"/Pages/Account/Logout.cshtml")]
namespace GeekOAuth.Pages.Account
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Account/Logout.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Account_Logout : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Logout.cshtml"

    ViewData["Title"] = "Signed out";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Signed out</h1>\n    <p>You have been signed out.</p>\n</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.Account.LogoutModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.LogoutModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.LogoutModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,43) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Logout.cshtml"
GeekOAuth.Pages.Account.LogoutModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json��
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Account_Register_cshtml.g.cs��#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Account.Pages_Account_Register), @"mvc.1.0.razor-page", @"/Pages/Account/Register.cshtml")]
namespace GeekOAuth.Pages.Account
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Account/Register.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Account_Register : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_0 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "email", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_1 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("email"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_2 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("aria-describedby", new global::Microsoft.AspNetCore.Html.HtmlString("email-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_3 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("id", new global::Microsoft.AspNetCore.Html.HtmlString("email-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_4 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("role", new global::Microsoft.AspNetCore.Html.HtmlString("alert"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_5 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("class", new global::Microsoft.AspNetCore.Html.HtmlString("auth-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_6 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "password", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_7 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("new-password"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_8 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("aria-describedby", new global::Microsoft.AspNetCore.Html.HtmlString("password-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_9 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("id", new global::Microsoft.AspNetCore.Html.HtmlString("password-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_10 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("method", "post", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        #line hidden
        #pragma warning disable 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperExecutionContext __tagHelperExecutionContext;
        #pragma warning restore 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner __tagHelperRunner = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner();
        #pragma warning disable 0169
        private string __tagHelperStringValueBuffer;
        #pragma warning restore 0169
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __backed__tagHelperScopeManager = null;
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __tagHelperScopeManager
        {
            get
            {
                if (__backed__tagHelperScopeManager == null)
                {
                    __backed__tagHelperScopeManager = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager(StartTagHelperWritingScope, EndTagHelperWritingScope);
                }
                return __backed__tagHelperScopeManager;
            }
        }
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.ValidationMessageTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper;
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"

    ViewData["Title"] = "Create account";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Create account</h1>\n\n");
#nullable restore
#line (10,6)-(12,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
if (Model.RegistrationSent)
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <p class=\"auth-hint\" role=\"status\">Check your email for a confirmation link. In Development, the link is also written to the server console.</p>\n        <p><a href=\"/Account/Login\">Back to sign in</a></p>\n");
#nullable restore
#line (14,1)-(17,9) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
    }
    else
    {
        

#line default
#line hidden
#nullable disable

#nullable restore
#line (17,10)-(19,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
if (!string.IsNullOrEmpty(Model.ErrorMessage))
        {

#line default
#line hidden
#nullable disable

            WriteLiteral("            <div class=\"auth-error\" role=\"alert\">");
            Write(
#nullable restore
#line (19,51)-(19,69) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Model.ErrorMessage

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</div>\n");
#nullable restore
#line (20,1)-(20,10) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
        }

#line default
#line hidden
#nullable disable

            WriteLiteral("        ");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("form", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f9027", async() => {
                WriteLiteral("\n            <div class=\"auth-field\">\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f9361", async() => {
                    WriteLiteral("Email");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (24,33)-(24,44) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f10975", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (25,33)-(25,44) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_0.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_0);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_1);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_2);
                BeginWriteTagHelperAttribute();
                __tagHelperStringValueBuffer = EndWriteTagHelperAttribute();
                __tagHelperExecutionContext.AddHtmlAttribute("autofocus", Html.Raw(__tagHelperStringValueBuffer), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.Minimized);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("span", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f13248", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.ValidationMessageTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (26,43)-(26,54) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-validation-for", __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_3);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_4);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_5);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            </div>\n            <div class=\"auth-field\">\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f15208", async() => {
                    WriteLiteral("Password");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (29,33)-(29,47) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Input.Password

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f16829", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (30,33)-(30,47) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Input.Password

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_6.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_6);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_7);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_8);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("span", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f18784", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.ValidationMessageTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (31,43)-(31,57) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Input.Password

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-validation-for", __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_9);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_4);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_5);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            </div>\n            <div class=\"auth-field\">\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f20747", async() => {
                    WriteLiteral("Confirm password");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (34,33)-(34,54) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Input.ConfirmPassword

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "bf39175c3101cf3cb8e3a16043fc3a27bcc33f218d258282ba8a8d921b67e91f22383", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (35,33)-(35,54) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
Input.ConfirmPassword

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_6.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_6);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_7);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            </div>\n            <button type=\"submit\" class=\"auth-button\">Create account</button>\n        ");
            }
            );
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper.Method = (string)__tagHelperAttribute_10.Value;
            __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_10);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n        <p class=\"auth-footer\"><a href=\"/Account/Login\">Already have an account?</a></p>\n");
#nullable restore
#line (40,1)-(41,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.Account.RegisterModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.RegisterModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.RegisterModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,45) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/Register.cshtml"
GeekOAuth.Pages.Account.RegisterModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.jsonã
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Account_ResetPassword_cshtml.g.csˡ#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "ecb56553c5884c020f21623b808c14d0ed3867e9b1f2de232947e8ddd5709e7a"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Account.Pages_Account_ResetPassword), @"mvc.1.0.razor-page", @"/Pages/Account/ResetPassword.cshtml")]
namespace GeekOAuth.Pages.Account
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Account/ResetPassword.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Account_ResetPassword : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_0 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "hidden", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_1 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "password", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_2 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("new-password"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_3 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("method", "post", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        #line hidden
        #pragma warning disable 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperExecutionContext __tagHelperExecutionContext;
        #pragma warning restore 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner __tagHelperRunner = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner();
        #pragma warning disable 0169
        private string __tagHelperStringValueBuffer;
        #pragma warning restore 0169
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __backed__tagHelperScopeManager = null;
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __tagHelperScopeManager
        {
            get
            {
                if (__backed__tagHelperScopeManager == null)
                {
                    __backed__tagHelperScopeManager = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager(StartTagHelperWritingScope, EndTagHelperWritingScope);
                }
                return __backed__tagHelperScopeManager;
            }
        }
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper;
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"

    ViewData["Title"] = "Reset password";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Reset password</h1>\n");
#nullable restore
#line (9,6)-(11,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
if (Model.ResetComplete)
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <p class=\"auth-hint\" role=\"status\">Your password was updated.</p>\n        <a class=\"auth-button\" href=\"/Account/Login\">Sign in</a>\n");
#nullable restore
#line (13,1)-(16,9) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
    }
    else
    {
        

#line default
#line hidden
#nullable disable

#nullable restore
#line (16,10)-(18,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
if (!string.IsNullOrEmpty(Model.ErrorMessage))
        {

#line default
#line hidden
#nullable disable

            WriteLiteral("            <div class=\"auth-error\" role=\"alert\">");
            Write(
#nullable restore
#line (18,51)-(18,69) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
Model.ErrorMessage

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</div>\n");
#nullable restore
#line (19,1)-(19,10) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
        }

#line default
#line hidden
#nullable disable

            WriteLiteral("        ");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("form", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "ecb56553c5884c020f21623b808c14d0ed3867e9b1f2de232947e8ddd5709e7a6361", async() => {
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "ecb56553c5884c020f21623b808c14d0ed3867e9b1f2de232947e8ddd5709e7a6651", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_0.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_0);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (21,43)-(21,54) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
Input.Email

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "ecb56553c5884c020f21623b808c14d0ed3867e9b1f2de232947e8ddd5709e7a8431", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_0.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_0);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (22,43)-(22,53) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
Input.Code

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            <div class=\"auth-field\">\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "ecb56553c5884c020f21623b808c14d0ed3867e9b1f2de232947e8ddd5709e7a10254", async() => {
                    WriteLiteral("New password");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (24,33)-(24,47) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
Input.Password

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "ecb56553c5884c020f21623b808c14d0ed3867e9b1f2de232947e8ddd5709e7a11884", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (25,33)-(25,47) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
Input.Password

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_1.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_1);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_2);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            </div>\n            <div class=\"auth-field\">\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "ecb56553c5884c020f21623b808c14d0ed3867e9b1f2de232947e8ddd5709e7a13818", async() => {
                    WriteLiteral("Confirm password");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (28,33)-(28,54) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
Input.ConfirmPassword

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n                ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "ecb56553c5884c020f21623b808c14d0ed3867e9b1f2de232947e8ddd5709e7a15459", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (29,33)-(29,54) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
Input.ConfirmPassword

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_1.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_1);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_2);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            </div>\n            <button type=\"submit\" class=\"auth-button\">Update password</button>\n        ");
            }
            );
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper.Method = (string)__tagHelperAttribute_3.Value;
            __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_3);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n");
#nullable restore
#line (33,1)-(34,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.Account.ResetPasswordModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.ResetPasswordModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.ResetPasswordModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,50) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/ResetPassword.cshtml"
GeekOAuth.Pages.Account.ResetPasswordModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json��
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Account_TwoFactor_cshtml.g.cs��#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "67cc112c4744d6edaf729cc646d930d7dab0e6b3351b7f299162dd8a2749e0b1"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Account.Pages_Account_TwoFactor), @"mvc.1.0.razor-page", @"/Pages/Account/TwoFactor.cshtml")]
namespace GeekOAuth.Pages.Account
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Account/TwoFactor.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Account_TwoFactor : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_0 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "text", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_1 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("inputmode", new global::Microsoft.AspNetCore.Html.HtmlString("numeric"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_2 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("autocomplete", new global::Microsoft.AspNetCore.Html.HtmlString("one-time-code"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_3 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("maxlength", new global::Microsoft.AspNetCore.Html.HtmlString("6"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_4 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("aria-describedby", new global::Microsoft.AspNetCore.Html.HtmlString("twofactor-hint code-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_5 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("id", new global::Microsoft.AspNetCore.Html.HtmlString("code-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_6 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("role", new global::Microsoft.AspNetCore.Html.HtmlString("alert"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_7 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("class", new global::Microsoft.AspNetCore.Html.HtmlString("auth-validation"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_8 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "checkbox", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_9 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", "hidden", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_10 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("method", "post", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        #line hidden
        #pragma warning disable 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperExecutionContext __tagHelperExecutionContext;
        #pragma warning restore 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner __tagHelperRunner = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner();
        #pragma warning disable 0169
        private string __tagHelperStringValueBuffer;
        #pragma warning restore 0169
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __backed__tagHelperScopeManager = null;
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __tagHelperScopeManager
        {
            get
            {
                if (__backed__tagHelperScopeManager == null)
                {
                    __backed__tagHelperScopeManager = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager(StartTagHelperWritingScope, EndTagHelperWritingScope);
                }
                return __backed__tagHelperScopeManager;
            }
        }
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.ValidationMessageTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper;
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"

    ViewData["Title"] = "Two-factor authentication";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Two-factor authentication</h1>\n    <p class=\"auth-hint\" id=\"twofactor-hint\">Enter the 6-digit code from your authenticator app.</p>\n\n");
#nullable restore
#line (11,6)-(13,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
if (!string.IsNullOrEmpty(Model.ErrorMessage))
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <div class=\"auth-error\" role=\"alert\">");
            Write(
#nullable restore
#line (13,47)-(13,65) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
Model.ErrorMessage

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</div>\n");
#nullable restore
#line (14,1)-(15,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("\n    ");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("form", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "67cc112c4744d6edaf729cc646d930d7dab0e6b3351b7f299162dd8a2749e0b18403", async() => {
                WriteLiteral("\n        <div class=\"auth-field\">\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "67cc112c4744d6edaf729cc646d930d7dab0e6b3351b7f299162dd8a2749e0b18729", async() => {
                    WriteLiteral("Authenticator code");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (18,29)-(18,39) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
Input.Code

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "67cc112c4744d6edaf729cc646d930d7dab0e6b3351b7f299162dd8a2749e0b110352", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (19,29)-(19,39) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
Input.Code

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_0.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_0);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_1);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_2);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_3);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_4);
                BeginWriteTagHelperAttribute();
                __tagHelperStringValueBuffer = EndWriteTagHelperAttribute();
                __tagHelperExecutionContext.AddHtmlAttribute("autofocus", Html.Raw(__tagHelperStringValueBuffer), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.Minimized);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("span", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "67cc112c4744d6edaf729cc646d930d7dab0e6b3351b7f299162dd8a2749e0b112793", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.ValidationMessageTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (21,39)-(21,49) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
Input.Code

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-validation-for", __Microsoft_AspNetCore_Mvc_TagHelpers_ValidationMessageTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_5);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_6);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_7);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n        </div>\n\n        <div class=\"auth-field auth-checkbox\">\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "67cc112c4744d6edaf729cc646d930d7dab0e6b3351b7f299162dd8a2749e0b114757", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (25,29)-(25,49) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
Input.RememberDevice

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_8.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_8);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n            ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("label", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "67cc112c4744d6edaf729cc646d930d7dab0e6b3351b7f299162dd8a2749e0b116543", async() => {
                    WriteLiteral("Remember this device for 30 days");
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.LabelTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (26,29)-(26,49) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
Input.RememberDevice

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_LabelTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n        </div>\n\n        ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("input", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "67cc112c4744d6edaf729cc646d930d7dab0e6b3351b7f299162dd8a2749e0b118205", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.InputTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.InputTypeName = (string)__tagHelperAttribute_9.Value;
                __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_9);
                __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For = ModelExpressionProvider.CreateModelExpression(ViewData, __model => __model.
#nullable restore
#line (29,39)-(29,48) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
ReturnUrl

#line default
#line hidden
#nullable disable
                );
                __tagHelperExecutionContext.AddTagHelperAttribute("asp-for", __Microsoft_AspNetCore_Mvc_TagHelpers_InputTagHelper.For, global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n        <button type=\"submit\" class=\"auth-button\">Verify</button>\n    ");
            }
            );
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper.Method = (string)__tagHelperAttribute_10.Value;
            __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_10);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.Account.TwoFactorModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.TwoFactorModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.Account.TwoFactorModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,46) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Account/TwoFactor.cshtml"
GeekOAuth.Pages.Account.TwoFactorModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json�I
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Consent_cshtml.g.cs�H#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "76b15dec77909644469bf492b3d86433a9288708b6a83a5e33ecff7a60148e2a"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Pages_Consent), @"mvc.1.0.razor-page", @"/Pages/Consent.cshtml")]
namespace GeekOAuth.Pages
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Consent.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Consent : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_0 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("method", "post", global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        #line hidden
        #pragma warning disable 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperExecutionContext __tagHelperExecutionContext;
        #pragma warning restore 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner __tagHelperRunner = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner();
        #pragma warning disable 0169
        private string __tagHelperStringValueBuffer;
        #pragma warning restore 0169
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __backed__tagHelperScopeManager = null;
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __tagHelperScopeManager
        {
            get
            {
                if (__backed__tagHelperScopeManager == null)
                {
                    __backed__tagHelperScopeManager = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager(StartTagHelperWritingScope, EndTagHelperWritingScope);
                }
                return __backed__tagHelperScopeManager;
            }
        }
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper;
        private global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper;
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"

    ViewData["Title"] = "Authorize application";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Authorize application</h1>\n    <p><strong>");
            Write(
#nullable restore
#line (9,17)-(9,38) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"
Model.ApplicationName

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</strong> is requesting access to your account.</p>\n\n");
#nullable restore
#line (11,6)-(13,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"
if (Model.Scopes.Any())
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <ul class=\"auth-scope-list\" aria-label=\"Requested permissions\">\n");
#nullable restore
#line (14,14)-(16,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"
foreach (var scope in Model.Scopes)
            {

#line default
#line hidden
#nullable disable

            WriteLiteral("                <li>");
            Write(
#nullable restore
#line (16,22)-(16,27) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"
scope

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</li>\n");
#nullable restore
#line (17,1)-(18,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"
            }

#line default
#line hidden
#nullable disable

            WriteLiteral("        </ul>\n");
#nullable restore
#line (19,1)-(20,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("\n    ");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("form", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "76b15dec77909644469bf492b3d86433a9288708b6a83a5e33ecff7a60148e2a5219", async() => {
                WriteLiteral("\n        <input type=\"hidden\" name=\"returnUrl\"");
                BeginWriteAttribute("value", " value=\"", 572, "\"", 596, 1);
                WriteAttributeValue("", 580, 
#nullable restore
#line (22,55)-(22,70) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"
Model.ReturnUrl

#line default
#line hidden
#nullable disable
                , 580, 16, false);
                EndWriteAttribute();
                WriteLiteral(@" />
        <div class=""auth-consent-buttons"">
            <button type=""submit"" name=""consent"" value=""grant"" class=""auth-button"">Allow</button>
            <button type=""submit"" name=""consent"" value=""deny"" class=""auth-button auth-button-secondary"">Deny</button>
        </div>
    ");
            }
            );
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.FormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.TagHelpers.RenderAtEndOfFormTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_TagHelpers_RenderAtEndOfFormTagHelper);
            __Microsoft_AspNetCore_Mvc_TagHelpers_FormTagHelper.Method = (string)__tagHelperAttribute_0.Value;
            __tagHelperExecutionContext.AddTagHelperAttribute(__tagHelperAttribute_0);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.ConsentModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.ConsentModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.ConsentModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,36) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Consent.cshtml"
GeekOAuth.Pages.ConsentModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json�,
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Error_cshtml.g.cs�*#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "470648d3816f518f0d0993b29557ab361bf253a47df65fc4b84102472ec75a20"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Pages_Error), @"mvc.1.0.razor-page", @"/Pages/Error.cshtml")]
namespace GeekOAuth.Pages
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Error.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Error : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (3,3)-(5,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"

    ViewData["Title"] = "Error";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <h1 class=\"auth-title\">Something went wrong</h1>\n");
#nullable restore
#line (9,6)-(11,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"
if (!string.IsNullOrEmpty(Model.ErrorDescription))
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <p class=\"auth-error-description\" role=\"alert\">");
            Write(
#nullable restore
#line (11,57)-(11,79) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"
Model.ErrorDescription

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</p>\n");
#nullable restore
#line (12,1)-(15,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"
    }
    else
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <p role=\"alert\">An error occurred. Please try again.</p>\n");
#nullable restore
#line (16,1)-(17,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"
    }

#line default
#line hidden
#nullable disable

#nullable restore
#line (17,6)-(19,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"
if (!string.IsNullOrEmpty(Model.Error))
    {

#line default
#line hidden
#nullable disable

            WriteLiteral("        <p class=\"auth-error-code\">Error: ");
            Write(
#nullable restore
#line (19,44)-(19,55) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"
Model.Error

#line default
#line hidden
#nullable disable
            );
            WriteLiteral("</p>\n");
#nullable restore
#line (20,1)-(21,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"
    }

#line default
#line hidden
#nullable disable

            WriteLiteral("</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<GeekOAuth.Pages.ErrorModel> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.ErrorModel> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<GeekOAuth.Pages.ErrorModel>)PageContext?.ViewData!;
#nullable disable
        public 
#nullable restore
#line (2,8)-(2,34) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Error.cshtml"
GeekOAuth.Pages.ErrorModel

#line default
#line hidden
#nullable disable
         Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json�
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Redirect_cshtml.g.cs�#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Redirect.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "8d927090beec171f084036d22ed27761a996a78e60efe8f53a632bad1f6fcd48"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Pages_Redirect), @"mvc.1.0.razor-page", @"/Pages/Redirect.cshtml")]
namespace GeekOAuth.Pages
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Redirect.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Redirect : global::Microsoft.AspNetCore.Mvc.RazorPages.Page
    #nullable disable
    {
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (2,3)-(4,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Redirect.cshtml"

    ViewData["Title"] = "Redirecting…";

#line default
#line hidden
#nullable disable

            WriteLiteral("\n<div class=\"auth-card\">\n    <p role=\"status\">Redirecting…</p>\n</div>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<Pages_Redirect> Html { get; private set; } = default!;
        #nullable disable
        #nullable restore
public global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<Pages_Redirect> ViewData => (global::Microsoft.AspNetCore.Mvc.ViewFeatures.ViewDataDictionary<Pages_Redirect>)PageContext?.ViewData!;
#nullable disable
        public Pages_Redirect Model => ViewData.Model;
    }
}
#pragma warning restore 1591
ParseOptions.0.json�j
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages_Shared__Layout_cshtml.g.cs�i#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Shared/_Layout.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "2d56fa7e8c1450a04cd363b975593db4b6d8a7a486537d206da64b19f23b205c"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Shared.Pages_Shared__Layout), @"mvc.1.0.view", @"/Pages/Shared/_Layout.cshtml")]
namespace GeekOAuth.Pages.Shared
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/Shared/_Layout.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages_Shared__Layout : global::Microsoft.AspNetCore.Mvc.Razor.RazorPage<dynamic>
    #nullable disable
    {
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_0 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("rel", new global::Microsoft.AspNetCore.Html.HtmlString("icon"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_1 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("href", new global::Microsoft.AspNetCore.Html.HtmlString("~/favicon.ico"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_2 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("sizes", new global::Microsoft.AspNetCore.Html.HtmlString("any"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_3 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("href", new global::Microsoft.AspNetCore.Html.HtmlString("~/favicon.svg"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_4 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("type", new global::Microsoft.AspNetCore.Html.HtmlString("image/svg+xml"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_5 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("rel", new global::Microsoft.AspNetCore.Html.HtmlString("stylesheet"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        private static readonly global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute __tagHelperAttribute_6 = new global::Microsoft.AspNetCore.Razor.TagHelpers.TagHelperAttribute("href", new global::Microsoft.AspNetCore.Html.HtmlString("~/css/auth.css"), global::Microsoft.AspNetCore.Razor.TagHelpers.HtmlAttributeValueStyle.DoubleQuotes);
        #line hidden
        #pragma warning disable 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperExecutionContext __tagHelperExecutionContext;
        #pragma warning restore 0649
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner __tagHelperRunner = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperRunner();
        #pragma warning disable 0169
        private string __tagHelperStringValueBuffer;
        #pragma warning restore 0169
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __backed__tagHelperScopeManager = null;
        private global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager __tagHelperScopeManager
        {
            get
            {
                if (__backed__tagHelperScopeManager == null)
                {
                    __backed__tagHelperScopeManager = new global::Microsoft.AspNetCore.Razor.Runtime.TagHelpers.TagHelperScopeManager(StartTagHelperWritingScope, EndTagHelperWritingScope);
                }
                return __backed__tagHelperScopeManager;
            }
        }
        private global::Microsoft.AspNetCore.Mvc.Razor.TagHelpers.HeadTagHelper __Microsoft_AspNetCore_Mvc_Razor_TagHelpers_HeadTagHelper;
        private global::Microsoft.AspNetCore.Mvc.Razor.TagHelpers.UrlResolutionTagHelper __Microsoft_AspNetCore_Mvc_Razor_TagHelpers_UrlResolutionTagHelper;
        private global::Microsoft.AspNetCore.Mvc.Razor.TagHelpers.BodyTagHelper __Microsoft_AspNetCore_Mvc_Razor_TagHelpers_BodyTagHelper;
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
            WriteLiteral("<!DOCTYPE html>\n<html lang=\"en\">\n");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("head", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "2d56fa7e8c1450a04cd363b975593db4b6d8a7a486537d206da64b19f23b205c5715", async() => {
                WriteLiteral("\n    <meta charset=\"utf-8\" />\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n    <meta name=\"robots\" content=\"noindex,nofollow\" />\n    <title>");
                Write(
#nullable restore
#line (7,13)-(7,30) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Shared/_Layout.cshtml"
ViewData["Title"]

#line default
#line hidden
#nullable disable
                );
                WriteLiteral(" — Geek Auth</title>\n    ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("link", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "2d56fa7e8c1450a04cd363b975593db4b6d8a7a486537d206da64b19f23b205c6472", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_Razor_TagHelpers_UrlResolutionTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.Razor.TagHelpers.UrlResolutionTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_Razor_TagHelpers_UrlResolutionTagHelper);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_0);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_1);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_2);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n    ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("link", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "2d56fa7e8c1450a04cd363b975593db4b6d8a7a486537d206da64b19f23b205c7743", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_Razor_TagHelpers_UrlResolutionTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.Razor.TagHelpers.UrlResolutionTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_Razor_TagHelpers_UrlResolutionTagHelper);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_0);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_3);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_4);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n    ");
                __tagHelperExecutionContext = __tagHelperScopeManager.Begin("link", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.SelfClosing, "2d56fa7e8c1450a04cd363b975593db4b6d8a7a486537d206da64b19f23b205c9014", async() => {
                }
                );
                __Microsoft_AspNetCore_Mvc_Razor_TagHelpers_UrlResolutionTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.Razor.TagHelpers.UrlResolutionTagHelper>();
                __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_Razor_TagHelpers_UrlResolutionTagHelper);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_5);
                __tagHelperExecutionContext.AddHtmlAttribute(__tagHelperAttribute_6);
                await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
                if (!__tagHelperExecutionContext.Output.IsContentModified)
                {
                    await __tagHelperExecutionContext.SetOutputContentAsync();
                }
                Write(__tagHelperExecutionContext.Output);
                __tagHelperExecutionContext = __tagHelperScopeManager.End();
                WriteLiteral("\n");
            }
            );
            __Microsoft_AspNetCore_Mvc_Razor_TagHelpers_HeadTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.Razor.TagHelpers.HeadTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_Razor_TagHelpers_HeadTagHelper);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n");
            __tagHelperExecutionContext = __tagHelperScopeManager.Begin("body", global::Microsoft.AspNetCore.Razor.TagHelpers.TagMode.StartTagAndEndTag, "2d56fa7e8c1450a04cd363b975593db4b6d8a7a486537d206da64b19f23b205c10889", async() => {
                WriteLiteral("\n    <main class=\"auth-container\">\n        ");
                Write(
#nullable restore
#line (14,10)-(14,22) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/Shared/_Layout.cshtml"
RenderBody()

#line default
#line hidden
#nullable disable
                );
                WriteLiteral("\n    </main>\n");
            }
            );
            __Microsoft_AspNetCore_Mvc_Razor_TagHelpers_BodyTagHelper = CreateTagHelper<global::Microsoft.AspNetCore.Mvc.Razor.TagHelpers.BodyTagHelper>();
            __tagHelperExecutionContext.Add(__Microsoft_AspNetCore_Mvc_Razor_TagHelpers_BodyTagHelper);
            await __tagHelperRunner.RunAsync(__tagHelperExecutionContext);
            if (!__tagHelperExecutionContext.Output.IsContentModified)
            {
                await __tagHelperExecutionContext.SetOutputContentAsync();
            }
            Write(__tagHelperExecutionContext.Output);
            __tagHelperExecutionContext = __tagHelperScopeManager.End();
            WriteLiteral("\n</html>\n");
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<dynamic> Html { get; private set; } = default!;
        #nullable disable
    }
}
#pragma warning restore 1591
ParseOptions.0.json�
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages__ViewImports_cshtml.g.cs�#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "20ffa334a1c43f5d199fcfb3cb34219a5f677705835e5921f08945a1dad84158"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Pages__ViewImports), @"mvc.1.0.view", @"/Pages/_ViewImports.cshtml")]
namespace GeekOAuth.Pages
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/_ViewImports.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages__ViewImports : global::Microsoft.AspNetCore.Mvc.Razor.RazorPage<dynamic>
    #nullable disable
    {
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<dynamic> Html { get; private set; } = default!;
        #nullable disable
    }
}
#pragma warning restore 1591
ParseOptions.0.json�
�/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/obj/Release/net10.0/Microsoft.CodeAnalysis.Razor.Compiler/Microsoft.NET.Sdk.Razor.SourceGenerators.RazorSourceGenerator/Pages__ViewStart_cshtml.g.cs�#pragma checksum "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewStart.cshtml" "{8829d00f-11b8-4213-878b-770e8597ac16}" "62afaee3500962d2262cf59943e45ad8be3d3e0d26698b4152a0c4b7705fc129"
// <auto-generated/>
#pragma warning disable 1591
[assembly: global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemAttribute(typeof(GeekOAuth.Pages.Pages__ViewStart), @"mvc.1.0.view", @"/Pages/_ViewStart.cshtml")]
namespace GeekOAuth.Pages
{
    #line default
    using global::System;
    using global::System.Collections.Generic;
    using global::System.Linq;
    using global::System.Threading.Tasks;
    using global::Microsoft.AspNetCore.Mvc;
    using global::Microsoft.AspNetCore.Mvc.Rendering;
    using global::Microsoft.AspNetCore.Mvc.ViewFeatures;
#nullable restore
#line (1,2)-(1,37) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewImports.cshtml"
using GeekOAuth.Abstractions.Models

#nullable disable
    ;
    #line default
    #line hidden
    [global::Microsoft.AspNetCore.Razor.Hosting.RazorCompiledItemMetadataAttribute("Identifier", "/Pages/_ViewStart.cshtml")]
    [global::System.Runtime.CompilerServices.CreateNewOnMetadataUpdateAttribute]
    #nullable restore
    internal sealed class Pages__ViewStart : global::Microsoft.AspNetCore.Mvc.Razor.RazorPage<dynamic>
    #nullable disable
    {
        #pragma warning disable 1998
        public async override global::System.Threading.Tasks.Task ExecuteAsync()
        {
#nullable restore
#line (1,3)-(3,1) "/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Server/Pages/_ViewStart.cshtml"

    Layout = "_Layout";

#line default
#line hidden
#nullable disable

        }
        #pragma warning restore 1998
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.ViewFeatures.IModelExpressionProvider ModelExpressionProvider { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IUrlHelper Url { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.IViewComponentHelper Component { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper Json { get; private set; } = default!;
        #nullable disable
        #nullable restore
        [global::Microsoft.AspNetCore.Mvc.Razor.Internal.RazorInjectAttribute]
        public global::Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper<dynamic> Html { get; private set; } = default!;
        #nullable disable
    }
}
#pragma warning restore 1591
ParseOptions.0.json