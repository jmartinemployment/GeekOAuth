using System.Globalization;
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
            await SeedGeekCaterClient(appManager, ct);
            await SeedGeekPosClient(appManager, ct);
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

    /// <summary>
    /// Geek-Cater's machine client (P2.1): client credentials with only the accounting.integration scope, so GeekAPI reaches the
    /// Geek-Accounting workspaces each business was granted. It holds no internal.api. Skipped when CLIENT_SECRET_GEEKCATER is unset.
    /// </summary>
    private async Task SeedGeekCaterClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        var secret = config["CLIENT_SECRET_GEEKCATER"];
        if (string.IsNullOrWhiteSpace(secret))
        {
            Log.Information("CLIENT_SECRET_GEEKCATER not set — skipping geek-cater M2M client seed");
            return;
        }

        // pos.charge (Track P3): Geek-Cater takes payments through Geek-POS for the businesses whose merchants approved it.
        await SeedM2mClient(appManager, "geek-cater", "Geek-Cater (M2M)", secret, ct, "accounting.integration", "pos.charge");
    }

    /// <summary>
    /// Geek-POS's machine client (Track P3.5): client credentials with only accounting.integration, so Geek-POS posts payment settlements to
    /// the Geek-Accounting workspaces each merchant's owner connected. Skipped when CLIENT_SECRET_GEEKPOS is unset.
    /// </summary>
    private async Task SeedGeekPosClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        var secret = config["CLIENT_SECRET_GEEKPOS"];
        if (string.IsNullOrWhiteSpace(secret))
        {
            Log.Information("CLIENT_SECRET_GEEKPOS not set — skipping geek-pos M2M client seed");
            return;
        }

        await SeedM2mClient(appManager, "geek-pos", "Geek-POS (M2M)", secret, ct, "accounting.integration");
    }

    private static async Task SeedM2mClient(
        IOpenIddictApplicationManager appManager,
        string clientId,
        string displayName,
        string secret,
        CancellationToken ct,
        params string[] scopes)
    {
        if (scopes.Length == 0) scopes = ["internal.api"];
        var existing = await appManager.FindByClientIdAsync(clientId, ct);
        if (existing is not null)
        {
            // An existing client keeps its secret and everything it has; a scope added here since it was created is granted.
            var current = new OpenIddictApplicationDescriptor();
            await appManager.PopulateAsync(current, existing, ct);
            var missing = scopes.Select(s => Permissions.Prefixes.Scope + s).Where(p => !current.Permissions.Contains(p)).ToList();
            if (missing.Count == 0) return;
            foreach (var permission in missing) current.Permissions.Add(permission);
            await appManager.UpdateAsync(existing, current, ct);
            Log.Information("OpenIddict client {ClientId} granted {Scopes}", clientId, string.Join(' ', missing));
            return;
        }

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
            },
            Settings =
            {
                [Settings.TokenLifetimes.AccessToken] = M2mAccessTokenLifetime,
            },
        }.WithScopes(scopes), ct);
    }
}

internal static class M2mDescriptorExtensions
{
    public static OpenIddictApplicationDescriptor WithScopes(this OpenIddictApplicationDescriptor descriptor, IEnumerable<string> scopes)
    {
        foreach (var scope in scopes) descriptor.Permissions.Add(Permissions.Prefixes.Scope + scope);
        return descriptor;
    }
}
