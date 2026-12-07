using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Server.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace GeekOAuth.IntegrationTests;

/// <summary>The same list, read back from PostgreSQL through OpenIddict's own manager.</summary>
[Collection(AuthServerCollection.Name)]
public sealed class PublicClientDatabaseTests(GeekOAuthWebApplicationFactory factory)
{
    /// <summary>Seeded from configuration the test host does not have (geek-social) or by the machine-to-machine seeder.</summary>
    // Confidential clients are created only when their secret is configured, and this factory configures none.
    private static readonly string[] SeededOnlyWithASecret = ["geek-social", "orderstack-catering"];

    private static readonly string[] NotFromThisList = ["geek-social", "geekapi", "geekatyourspot-website", "geekgtm"];

    [DockerFact]
    public async Task PostgreSQL_holds_exactly_the_expected_clients_after_two_starts()
    {
        await ServerReadiness.WaitUntilReadyAsync(factory.CreateClient());
        await OidcPublicClientSeeds.SeedPublicClientsAsync(factory.Services);

        Assert.Equal(ExpectedClients.Except(SeededOnlyWithASecret), ClientSummary.Of(await StoredAsync()));
    }

    [DockerFact]
    public async Task An_address_changed_in_the_database_is_put_back_at_the_next_start()
    {
        await ServerReadiness.WaitUntilReadyAsync(factory.CreateClient());
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var stored = (await manager.FindByClientIdAsync("geek-reports"))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await manager.PopulateAsync(descriptor, stored);
            descriptor.RedirectUris.Add(new Uri("https://old.example/auth/callback"));
            await manager.UpdateAsync(stored, descriptor);
        }

        await OidcPublicClientSeeds.SeedPublicClientsAsync(factory.Services);

        Assert.Equal(ExpectedClients.Except(SeededOnlyWithASecret), ClientSummary.Of(await StoredAsync()));
    }

    private async Task<List<OpenIddictApplicationDescriptor>> StoredAsync()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var clients = new List<OpenIddictApplicationDescriptor>();
        await foreach (var stored in manager.ListAsync())
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await manager.PopulateAsync(descriptor, stored);
            if (!NotFromThisList.Contains(descriptor.ClientId))
                clients.Add(descriptor);
        }

        return clients;
    }
}
