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
            // Geek-CRM's leads, deals, catalog and customers. GeekAPI returns 403 without it.
            new OpenIddictScopeDescriptor
            {
                Name = "geekcrm.manage",
                DisplayName = "Manage Geek-CRM leads, deals and customers",
            },
            // OrderStack Catering's menu, jobs and proposals. GeekAPI returns 403 without it.
            new OpenIddictScopeDescriptor
            {
                Name = "catering.manage",
                DisplayName = "Manage OrderStack Catering menus and jobs",
            },
        };

        foreach (var descriptor in scopes)
        {
            if (await scopeManager.FindByNameAsync(descriptor.Name!, ct) is null)
                await scopeManager.CreateAsync(descriptor, ct);
        }
    }
}
