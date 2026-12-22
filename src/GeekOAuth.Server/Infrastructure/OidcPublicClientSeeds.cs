using OpenIddict.Abstractions;
using Serilog;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>
/// The applications that sign people in, seeded at startup before listening. All are public PKCE clients except the
/// confidential Next.js servers geek-social and orderstack-catering.
/// </summary>
internal static class OidcPublicClientSeeds
{
    /// <summary>
    /// GeekSocial's connected Pages, its reply inbox, posting and audit. Granted to geek-social and its app for the Mac only;
    /// GeekAPI requires it on every api/social route and on /hubs/social-realtime and answers 403 without it.
    /// </summary>
    private const string GeekSocialManageScope = "geeksocial.manage";

    /// <summary>
    /// Geek-Social-v2's tenants, runs, CTA library and drafts. Granted to geek-social-v2 only; GeekAPI requires it on every
    /// api/repurposing route and on /hubs/repurpose and answers 403 without it.
    /// </summary>
    private const string GeekSocialV2ManageScope = "geek-social-v2.manage";

    /// <summary>
    /// Geek-Video's projects, brand kits, storyboards, Shorts, and render jobs. GeekAPI requires it (or Geek-Social-v2 /
    /// Content Creator scope) on every api/geek-video route and answers 403 without it.
    /// </summary>
    private const string GeekVideoManageScope = "geek-video.manage";

    private static readonly OidcClient[] PublicClients =
    [
        new("geek-seo-electron", "Geek SEO Electron", "http://127.0.0.1")
        {
            CallbackPath = "",
            SignedOutPath = "",
            OwnScopes = ["devices.manage"],
            OnlyCreated = true,
        },
        new("geekseo", "Geek SEO (Web)", "https://seo.geekatyourspot.com", "http://localhost:3000") { OnlyCreated = true },
        new("geek-admin", "Geek Blog Admin", "https://admin.geekatyourspot.com", "http://localhost:3002") { OnlyCreated = true },
        new("geek-content-workflow", "Geek Content Workflow",
            "https://geekcontentworkflow.geekatyourspot.com",
            "https://geek-content-workflow.vercel.app",
            "http://localhost:3000"),
        new("content-writer-v3", "Content Writer V3",
            "https://content-writer.geekatyourspot.com",
            "https://content-writer-v3.vercel.app",
            "https://content-writer-v3-git-main-jeff-martins-projects-66716453.vercel.app",
            "http://localhost:3000"),
        new("geek-content-creator", "Geek Content Creator",
            "https://geek-content-creator.geekatyourspot.com",
            "https://geek-content-creator.vercel.app",
            "http://localhost:3003"),
        new("geek-content-creator-v2", "Geek Content Creator v2",
            "https://content-creator-v2-phi.vercel.app",
            "https://content-creator-v2.vercel.app",
            "https://content-creator-v2-jeff-martins-projects-66716453.vercel.app",
            "https://content-creator-v2-git-main-jeff-martins-projects-66716453.vercel.app",
            "http://localhost:3004")
        {
            // Content Creator's clients, projects and their billing data. Granted to this client only. GeekAPI requires it on every
            // project route and answers 403 without it, so this authority being shared across Geek apps does not make one app's
            // token good for another app's client records. Roles put the person's roles in the token: GeekAPI shows the clients
            // with no owner to an operator (GeekRoles.Operator).
            OwnScopes = ["content-creator.manage", Scopes.Roles],
        },
        new("geek-crawler", "Geek-Crawler",
            "https://geek-crawler.vercel.app",
            "http://localhost:3000",
            "http://localhost:3001",
            "http://localhost:3005",
            "http://127.0.0.1:3000",
            "http://127.0.0.1:3001"),
        new("geek-image-generator", "Geek Image Generator",
            "https://geek-image-generator.geekatyourspot.com",
            "https://image-generator.geekatyourspot.com",
            "http://localhost:3000"),
        new("geek-reports", "Geek Reports",
            "https://reports.geekatyourspot.com",
            "https://geek-reports.vercel.app",
            "http://localhost:3005"),
        new("geekcrm", "Geek-CRM", "https://geek-crm.geekatyourspot.com", "http://localhost:3007")
        {
            SignedOutPath = "/signed-out",
            // Geek-CRM's leads, deals, catalog and customers. Granted to geekcrm only; GeekAPI requires it on a signed-in caller of
            // api/crm and then reads the caller's tenant and role from tenant_users.
            OwnScopes = ["geekcrm.manage"],
        },
        new("geek-social-desktop", "GeekSocial for the Mac", "http://127.0.0.1")
        {
            CallbackPath = "/callback",
            SignedOutPath = null,
            Native = true,
            OwnScopes = [GeekSocialManageScope],
        },
        // Geek-Social-v2's website, at its own address and at its development port (3008; Geek-CRM has 3007). Its Electron app is a
        // window showing that website and signs in through it, so nothing signs in on a loopback port. The website's server keeps the
        // refresh token and revokes it at sign-out. A client created before 3 Dec 2026 keeps the native type it was created with,
        // since an update replaces only addresses and adds permissions; with no loopback address listed, that type returns nowhere.
        new("geek-social-v2", "Geek-Social-v2",
            "https://geek-social.geekatyourspot.com",
            "http://localhost:3008")
        {
            CallbackPath = "/api/auth/callback",
            SignedOutPath = "/signed-out",
            Revokes = true,
            // Roles put the person's roles in the token: GeekAPI shows Jeff's Content Creator projects and long pages to an
            // operator (GeekRoles.Operator), as given on /Admin/Users.
            OwnScopes = [GeekSocialV2ManageScope, Scopes.Roles],
        },
        // Geek-News-Aggregator, at its own address and at its development port (3012). Anyone this authority signs in may use it; the
        // app keeps no list of its own. It calls GeekAPI with its own key, never with the person's token, so it asks for no own scope
        // and keeps no refresh token to revoke.
        new("geek-news-aggregator", "Geek-News-Aggregator",
            "https://geek-news.geekatyourspot.com",
            "http://localhost:3012")
        {
            CallbackPath = "/api/auth/callback",
            SignedOutPath = "/signed-out",
        },
        // Standalone multi-tenant white-labeled Geek-Video studio, centralized callback on geek-video.geekatyourspot.com
        // (and localhost:3009 for development) with signed one-time handoff to custom tenant domains.
        new("geek-video", "Geek-Video",
            "https://geek-video.geekatyourspot.com",
            "http://localhost:3009")
        {
            CallbackPath = "/api/auth/callback",
            SignedOutPath = "/",
            Revokes = true,
            OwnScopes = [GeekVideoManageScope, Scopes.Roles],
        },
        // AI Employees HQ (geek-hq) native loopback client: uploads approved marketing PNGs and drafts into Geek-Social-v2.
        new("geek-hq", "Geek-HQ (AI Employees)", "http://127.0.0.1")
        {
            CallbackPath = "/callback",
            SignedOutPath = null,
            Native = true,
            Revokes = true,
            OwnScopes = [GeekSocialV2ManageScope, Scopes.Roles],
        },
    ];

    // GeekSocial's first web app is being retired; its address, geek-social.geekatyourspot.com, is Geek-Social-v2's (Jeff, 3 Dec 2026).
    private static readonly OidcClient GeekSocial =
        new("geek-social", "GeekSocial", "http://localhost:3006")
        {
            CallbackPath = "/api/auth/callback",
            SignedOutPath = "/signed-out",
            OwnScopes = [Scopes.Roles, GeekSocialManageScope],
        };

    /// <summary>
    /// Geek-Cater: one site for staff and clients. GeekAPI requires one of the catering.* role scopes on every api/catering route.
    /// The live host is geek-cater.geekatyourspot.com. staff.localhost is the development host so the
    /// restaurant host on localhost never receives this callback.
    /// </summary>
    private static readonly string[] CateringScopes = ["catering.admin", "catering.sales", "catering.kitchen", "catering.driver", "catering.client", "catering.demo", Scopes.Roles];

    private static readonly OidcClient OrderStackCatering =
        new("orderstack-catering", "Geek-Cater",
            "https://geek-cater.geekatyourspot.com",
            "http://staff.localhost:3000")
        {
            CallbackPath = "/api/auth/callback",
            SignedOutPath = "/signed-out",
            Revokes = true,
            OwnScopes = CateringScopes,
        };

    /// <summary>
    /// The Geek-POS console (Track P3): a confidential Next.js server. pos.admin addresses its tokens to Geek-POS; roles name the
    /// Geek-POS administrators (geek-pos.admin), who register calling applications.
    /// </summary>
    private static readonly OidcClient GeekPosWeb =
        new("geek-pos-web", "Geek-POS",
            "https://geek-pos.geekatyourspot.com",
            "http://localhost:3010")
        {
            CallbackPath = "/api/auth/callback",
            SignedOutPath = "/signed-out",
            Revokes = true,
            OwnScopes = ["pos.admin", Scopes.Roles],
        };

    /// <summary>
    /// Geek Accounting: confidential client using Authorization Code + PKCE via /api/auth/geek/callback.
    /// </summary>
    private static readonly OidcClient GeekAccountingWeb =
        new("geek-accounting-web", "Geek Accounting",
            "https://geek-accounting.geekatyourspot.com",
            "http://localhost:5173")
        {
            CallbackPath = "/api/auth/geek/callback",
            SignedOutPath = "/login",
        };

    public static async Task SeedPublicClientsAsync(IServiceProvider services, CancellationToken ct = default)
    {
        await using var scope = services.CreateAsyncScope();
        var appManager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        foreach (var client in PublicClients)
            await SeedPublicClient(appManager, client, ct);
        var config = scope.ServiceProvider.GetRequiredService<IConfiguration>();
        await SeedGeekSocialClient(appManager, config, ct);
        await SeedConfidentialClient(appManager, OrderStackCatering, config["ORDERSTACK_CATERING_CLIENT_SECRET"], ct);
        await SeedConfidentialClient(appManager, GeekPosWeb, config["GEEK_POS_CLIENT_SECRET"], ct, "GEEK_POS_CLIENT_SECRET");
        await SeedConfidentialClient(appManager, GeekAccountingWeb, config["GEEK_ACCOUNTING_CLIENT_SECRET"], ct, "GEEK_ACCOUNTING_CLIENT_SECRET");
        await RemoveGeekReceptionistClient(appManager, ct);
    }

    private static async Task SeedPublicClient(IOpenIddictApplicationManager appManager, OidcClient client, CancellationToken ct)
    {
        var descriptor = new OpenIddictApplicationDescriptor();
        var existing = await appManager.FindByClientIdAsync(client.ClientId, ct);
        if (existing is null)
        {
            client.Describe(descriptor);
            descriptor.ClientType = ClientTypes.Public;
            await appManager.CreateAsync(descriptor, ct);
            Log.Information("OpenIddict client {ClientId} created", client.ClientId);
            return;
        }

        if (client.OnlyCreated) return;

        await appManager.PopulateAsync(descriptor, existing, ct);
        client.Reconcile(descriptor);
        await appManager.UpdateAsync(existing, descriptor, ct);
        Log.Information("OpenIddict client {ClientId} redirect URIs and own scopes updated", client.ClientId);
    }

    /// <summary>
    /// geek-social is a confidential client: its Next.js server holds the secret, exchanges the code, refreshes the tokens and never
    /// hands them to the browser. Without GEEK_SOCIAL_CLIENT_SECRET the client is left exactly as it is, so a deploy that precedes
    /// the secret does not sign anyone out; the error log is the signal that the change has not been applied.
    /// </summary>
    private static Task SeedGeekSocialClient(IOpenIddictApplicationManager appManager, IConfiguration config, CancellationToken ct) =>
        SeedConfidentialClient(appManager, GeekSocial, config["GEEK_SOCIAL_CLIENT_SECRET"], ct, "GEEK_SOCIAL_CLIENT_SECRET");

    /// <summary>
    /// A confidential client: its Next.js server holds the secret, exchanges the code, refreshes the tokens and never hands them
    /// to the browser. Without the secret the client is left exactly as it is, so a deploy that precedes the secret does not sign
    /// anyone out; the error log is the signal that the change has not been applied.
    /// </summary>
    private static async Task SeedConfidentialClient(
        IOpenIddictApplicationManager appManager, OidcClient client, string? secret, CancellationToken ct,
        string secretName = "ORDERSTACK_CATERING_CLIENT_SECRET")
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            Log.Error(
                "{SecretName} is not set: OpenIddict client {ClientId} was left unchanged, so it is not confidential and its callback is not {Callback}",
                secretName,
                client.ClientId,
                client.CallbackPath);
            return;
        }

        var existing = await appManager.FindByClientIdAsync(client.ClientId, ct);
        var descriptor = new OpenIddictApplicationDescriptor();
        if (existing is not null)
            await appManager.PopulateAsync(descriptor, existing, ct);

        client.Describe(descriptor);
        descriptor.ClientType = ClientTypes.Confidential;
        descriptor.ClientSecret = secret;

        if (existing is null)
        {
            await appManager.CreateAsync(descriptor, ct);
            Log.Information("OpenIddict client {ClientId} created as a confidential client", client.ClientId);
            return;
        }

        await appManager.UpdateAsync(existing, descriptor, ct);
        Log.Information("OpenIddict client {ClientId} reconciled as a confidential client", client.ClientId);
    }

    /// <summary>
    /// Geek-Receptionist has its own login and is no part of this authority. A client named geek-receptionist was registered here for a
    /// day; this removes it from any environment that started while it existed, and does nothing where there is none.
    /// </summary>
    private static async Task RemoveGeekReceptionistClient(IOpenIddictApplicationManager appManager, CancellationToken ct)
    {
        var existing = await appManager.FindByClientIdAsync("geek-receptionist", ct);
        if (existing is null) return;
        await appManager.DeleteAsync(existing, ct);
        Log.Information("OpenIddict client geek-receptionist removed");
    }
}
