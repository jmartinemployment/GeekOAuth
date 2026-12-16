using OpenIddict.Abstractions;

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
            new OpenIddictScopeDescriptor { Name = "phone",           DisplayName = "Phone number" },
            new OpenIddictScopeDescriptor { Name = "offline_access",  DisplayName = "Offline access (refresh tokens)" },
            new OpenIddictScopeDescriptor { Name = "roles",           DisplayName = "Roles" },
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
            // GeekSocial's connected Pages, reply inbox, posting and audit. GeekAPI returns 403 without it.
            new OpenIddictScopeDescriptor
            {
                Name = "geeksocial.manage",
                DisplayName = "Manage GeekSocial pages, replies and posts",
            },
            // Geek-Social-v2's tenants, runs, CTA library and drafts. GeekAPI returns 403 without it.
            new OpenIddictScopeDescriptor
            {
                Name = "geek-social-v2.manage",
                DisplayName = "Manage Geek-Social-v2 runs and drafts",
            },
            // Geek-Video's projects, brand kits, storyboards, Shorts, and render jobs. GeekAPI returns 403 without it.
            new OpenIddictScopeDescriptor
            {
                Name = "geek-video.manage",
                DisplayName = "Manage Geek-Video projects, brand kits, storyboards, and render jobs",
            },
            // Geek-CRM's leads, deals, catalog and customers. GeekAPI returns 403 without it.
            new OpenIddictScopeDescriptor
            {
                Name = "geekcrm.manage",
                DisplayName = "Manage Geek-CRM leads, deals and customers",
            },
            // Geek-Cater's four roles. Each business grants them per person; GeekAPI returns 403 without the one a route needs.
            new OpenIddictScopeDescriptor { Name = "catering.admin", DisplayName = "Administer a Geek-Cater business, including settings and people" },
            new OpenIddictScopeDescriptor { Name = "catering.sales", DisplayName = "Work Geek-Cater quotes, jobs, and accounts" },
            new OpenIddictScopeDescriptor { Name = "catering.kitchen", DisplayName = "Use the Geek-Cater kitchen screens" },
            new OpenIddictScopeDescriptor { Name = "catering.driver", DisplayName = "Use the Geek-Cater drive screen and record delivery proof" },
            new OpenIddictScopeDescriptor { Name = "catering.client", DisplayName = "Order from a Geek-Cater business and see your own account" },
            new OpenIddictScopeDescriptor { Name = "catering.demo", DisplayName = "Explore the sandboxed Geek-Cater demonstration portal" },
            // Geek-Cater reaching Geek-Accounting as a machine (P2.1). Its tokens are addressed to Geek-Accounting (aud
            // "geek-accounting"), and Geek-Accounting still answers 403 unless a workspace admin granted the business that workspace.
            new OpenIddictScopeDescriptor
            {
                Name = "accounting.integration",
                DisplayName = "Reach the Geek-Accounting workspaces a business was granted",
                Resources = { "geek-accounting" },
            },
            // Geek-POS (Track P3), the payments service. Tokens for either scope are addressed to Geek-POS (aud "geek-pos").
            // pos.charge: a Geek application taking payments by client credentials; Geek-POS still answers 403 for a merchant
            // that did not approve that application. pos.admin: a person using the Geek-POS console.
            new OpenIddictScopeDescriptor
            {
                Name = "pos.charge",
                DisplayName = "Take payments for the merchants that approved this application",
                Resources = { "geek-pos" },
            },
            new OpenIddictScopeDescriptor
            {
                Name = "pos.admin",
                DisplayName = "Use the Geek-POS console",
                Resources = { "geek-pos" },
            },
        };

        foreach (var descriptor in scopes)
        {
            if (await scopeManager.FindByNameAsync(descriptor.Name!, ct) is null)
                await scopeManager.CreateAsync(descriptor, ct);
        }
    }
}
