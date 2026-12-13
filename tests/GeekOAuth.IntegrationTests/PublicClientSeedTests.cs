using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Server.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace GeekOAuth.IntegrationTests;

public sealed class PublicClientSeedTests
{
    private const string Secret = "a-secret-for-tests-only";
    private static readonly Uri OldAddress = new("https://old.example/auth/callback");
    private static readonly Uri OldSignOut = new("https://old.example/");

    /// <summary>Clients that are only ever created: one that exists is left exactly as it is.</summary>
    private static readonly string[] LeftAsTheyAre = ["geek-admin", "geek-seo-electron", "geekseo"];

    [Fact]
    public async Task An_empty_database_gets_exactly_the_expected_clients()
    {
        var (manager, clients) = InMemoryClients.Create();

        await SeedAsync(manager, Secret);

        Assert.Equal(ExpectedClients.Summary, ClientSummary.Of(clients.Values));
    }

    [Fact]
    public async Task Starting_again_changes_nothing()
    {
        var (manager, clients) = InMemoryClients.Create();

        await SeedAsync(manager, Secret);
        await SeedAsync(manager, Secret);

        Assert.Equal(ExpectedClients.Summary, ClientSummary.Of(clients.Values));
    }

    [Fact]
    public async Task A_client_that_exists_gets_todays_addresses_and_its_own_scope_and_nothing_else_about_it_changes()
    {
        var expected = await ExpectedAsync();
        var (manager, clients) = InMemoryClients.Create();
        foreach (var id in expected.Keys.Where(id => id is not "geek-social" and not "orderstack-catering"))
            clients.Add(id, OldClient(id));

        await SeedAsync(manager, Secret);

        foreach (var (id, client) in clients.Where(c => c.Key is not "geek-social" and not "orderstack-catering"))
        {
            var left = LeftAsTheyAre.Contains(id);
            Assert.Equal(left ? [OldAddress] : expected[id].RedirectUris, client.RedirectUris);
            Assert.Equal(left ? [OldSignOut] : expected[id].PostLogoutRedirectUris, client.PostLogoutRedirectUris);
            Assert.Equal("The name it had", client.DisplayName);
            Assert.Equal(ConsentTypes.Explicit, client.ConsentType);

            string[] ownScope = id switch
            {
                "geek-content-creator-v2" => [Permissions.Prefixes.Scope + "content-creator.manage", Permissions.Scopes.Roles],
                "geekcrm" => [Permissions.Prefixes.Scope + "geekcrm.manage"],
                "geek-social-desktop" => [Permissions.Prefixes.Scope + "geeksocial.manage"],
                // Its server revokes the refresh token at sign-out, so an existing client gains revocation too.
                "geek-social-v2" => [Permissions.Prefixes.Scope + "geek-social-v2.manage", Permissions.Scopes.Roles, Permissions.Endpoints.Revocation],
                "geek-video" => [Permissions.Prefixes.Scope + "geek-video.manage", Permissions.Scopes.Roles, Permissions.Endpoints.Revocation],
                _ => [],
            };
            Assert.Equal([Permissions.Endpoints.Token, .. ownScope], client.Permissions);
        }
    }

    [Fact]
    public async Task Geek_social_is_made_confidential_whatever_it_was()
    {
        var expected = await ExpectedAsync();
        var (manager, clients) = InMemoryClients.Create();
        clients.Add("geek-social", OldClient("geek-social"));

        await SeedAsync(manager, Secret);

        Assert.Equal(ClientSummary.Of([expected["geek-social"]]), ClientSummary.Of([clients["geek-social"]]));
        Assert.Equal(Secret, clients["geek-social"].ClientSecret);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("  ")]
    public async Task Without_its_secret_geek_social_is_left_exactly_as_it_is(string? secret)
    {
        var (manager, clients) = InMemoryClients.Create();
        clients.Add("geek-social", OldClient("geek-social"));
        var before = ClientSummary.Of([clients["geek-social"]]);

        await SeedAsync(manager, secret);

        Assert.Equal(before, ClientSummary.Of([clients["geek-social"]]));
        Assert.Equal(ExpectedClients.Except("geek-social"),
            ClientSummary.Of(clients.Values.Where(c => c.ClientId != "geek-social")));
    }

    [Fact]
    public async Task Without_its_secret_geek_social_is_not_created()
    {
        var (manager, clients) = InMemoryClients.Create();

        await SeedAsync(manager, null);

        Assert.DoesNotContain("geek-social", clients.Keys);
        Assert.Equal(ExpectedClients.Except("geek-social"), ClientSummary.Of(clients.Values));
    }

    [Fact]
    public async Task Orderstack_catering_is_made_confidential_whatever_it_was()
    {
        var expected = await ExpectedAsync();
        var (manager, clients) = InMemoryClients.Create();
        clients.Add("orderstack-catering", OldClient("orderstack-catering"));

        await SeedAsync(manager, Secret);

        Assert.Equal(ClientSummary.Of([expected["orderstack-catering"]]), ClientSummary.Of([clients["orderstack-catering"]]));
        Assert.Equal(Secret, clients["orderstack-catering"].ClientSecret);
    }

    [Fact]
    public async Task Without_its_secret_orderstack_catering_is_not_created()
    {
        var (manager, clients) = InMemoryClients.Create();

        await SeedAsync(manager, Secret, cateringSecret: null);

        Assert.DoesNotContain("orderstack-catering", clients.Keys);
        Assert.Equal(ExpectedClients.Except("orderstack-catering"), ClientSummary.Of(clients.Values));
    }

    [Fact]
    public async Task The_receptionist_client_is_removed()
    {
        var (manager, clients) = InMemoryClients.Create();
        clients.Add("geek-receptionist", OldClient("geek-receptionist"));

        await SeedAsync(manager, Secret);

        Assert.DoesNotContain("geek-receptionist", clients.Keys);
    }

    private static Task SeedAsync(IOpenIddictApplicationManager manager, string? secret, string? cateringSecret = Secret)
    {
        var services = new ServiceCollection()
            .AddSingleton(manager)
            .AddSingleton<IConfiguration>(new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["GEEK_SOCIAL_CLIENT_SECRET"] = secret,
                    ["ORDERSTACK_CATERING_CLIENT_SECRET"] = cateringSecret,
                })
                .Build())
            .BuildServiceProvider();
        return OidcPublicClientSeeds.SeedPublicClientsAsync(services);
    }

    private static async Task<Dictionary<string, OpenIddictApplicationDescriptor>> ExpectedAsync()
    {
        var (manager, clients) = InMemoryClients.Create();
        await SeedAsync(manager, Secret);
        return clients;
    }

    private static OpenIddictApplicationDescriptor OldClient(string clientId) => new()
    {
        ClientId = clientId,
        ClientType = ClientTypes.Public,
        DisplayName = "The name it had",
        ConsentType = ConsentTypes.Explicit,
        RedirectUris = { OldAddress },
        PostLogoutRedirectUris = { OldSignOut },
        Permissions = { Permissions.Endpoints.Token },
    };
}
