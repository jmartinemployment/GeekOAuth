using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Pages.Business;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace GeekOAuth.IntegrationTests;

/// <summary>Geek-Cater memberships (P1.2) against PostgreSQL: the store, invitations, and the internal grant endpoint.</summary>
[Collection(AuthServerCollection.Name)]
public sealed class CateringMembershipTests(GeekOAuthWebApplicationFactory factory)
{
    private async Task<IServiceScope> ReadyAsync()
    {
        await ServerReadiness.WaitUntilReadyAsync(factory.CreateClient());
        return factory.Services.CreateScope();
    }

    private static async Task<ApplicationUser> AccountAsync(IServiceScope scope, string email)
    {
        await TestAuthHelper.SeedConfirmedUserAsync(scope.ServiceProvider, email);
        return (await scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByEmailAsync(email))!;
    }

    private static string NewEmail() => $"cater-{Guid.NewGuid():N}@example.test";

    [DockerFact]
    public async Task A_membership_is_upserted_once_and_only_active_ones_are_listed_for_the_person()
    {
        using var scope = await ReadyAsync();
        var store = scope.ServiceProvider.GetRequiredService<IBusinessMembershipRepository>();
        var user = await AccountAsync(scope, NewEmail());
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();

        await store.UpsertAsync(user.Id, a, [CateringScopes.Sales], null);
        await store.UpsertAsync(user.Id, a, [CateringScopes.Sales, CateringScopes.Kitchen], null);
        await store.UpsertAsync(user.Id, b, [CateringScopes.Driver], null);
        await store.SetStatusAsync(user.Id, b, BusinessMemberStatus.Suspended);

        var mine = await store.ListForUserAsync(user.Id);
        Assert.Equal(2, mine.Count);
        var inA = Assert.Single(mine, m => m.BusinessId == a);
        Assert.Equal([CateringScopes.Sales, CateringScopes.Kitchen], inA.Scopes);
        Assert.Equal(BusinessMemberStatus.Suspended, Assert.Single(mine, m => m.BusinessId == b).Status);
        await Assert.ThrowsAsync<ArgumentException>(() => store.UpsertAsync(user.Id, a, ["catering.manage"], null));
    }

    [DockerFact]
    public async Task An_invitation_is_accepted_once_and_an_expired_one_never()
    {
        using var scope = await ReadyAsync();
        var store = scope.ServiceProvider.GetRequiredService<IBusinessMembershipRepository>();
        var admin = await AccountAsync(scope, NewEmail());
        var invited = await AccountAsync(scope, NewEmail());
        var business = Guid.NewGuid();
        var now = DateTime.UtcNow;

        var hash = MembersModel.Hash("token-" + Guid.NewGuid());
        await store.CreateInvitationAsync(business, invited.NormalizedEmail!, [CateringScopes.Kitchen], hash, now.AddDays(7), admin.Id);
        Assert.True(await store.AcceptInvitationAsync(hash, invited.Id, now));
        Assert.False(await store.AcceptInvitationAsync(hash, invited.Id, now));
        Assert.Equal([CateringScopes.Kitchen], (await store.FindAsync(invited.Id, business))!.Scopes);

        var expired = MembersModel.Hash("token-" + Guid.NewGuid());
        await store.CreateInvitationAsync(business, invited.NormalizedEmail!, [CateringScopes.Sales], expired, now.AddMinutes(-1), admin.Id);
        Assert.False(await store.AcceptInvitationAsync(expired, invited.Id, now));
    }

    [DockerFact]
    public async Task The_internal_grant_endpoint_requires_a_token_and_records_the_membership_for_geekapi()
    {
        using var scope = await ReadyAsync();
        var user = await AccountAsync(scope, NewEmail());
        var business = Guid.NewGuid();
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var path = $"/api/internal/catering/businesses/{business:D}/members/{Uri.EscapeDataString(user.Id)}";

        var anonymous = await client.PutAsJsonAsync(path, new { scopes = new[] { CateringScopes.Admin } });
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

        var tokenResponse = await client.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = "geekapi",
            ["client_secret"] = "integration-test-geekapi-secret-32chars!",
            ["scope"] = "internal.api",
        }));
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        using var request = new HttpRequestMessage(HttpMethod.Put, path) { Content = JsonContent.Create(new { scopes = new[] { CateringScopes.Admin } }) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokenJson.RootElement.GetProperty("access_token").GetString());
        var granted = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, granted.StatusCode);

        var store = scope.ServiceProvider.GetRequiredService<IBusinessMembershipRepository>();
        Assert.Equal([CateringScopes.Admin], (await store.FindAsync(user.Id, business))!.Scopes);
    }

    [DockerFact]
    public async Task The_client_role_is_added_and_taken_away_without_touching_staff_roles()
    {
        using var scope = await ReadyAsync();
        var user = await AccountAsync(scope, NewEmail());
        var business = Guid.NewGuid();
        var store = scope.ServiceProvider.GetRequiredService<IBusinessMembershipRepository>();
        await store.UpsertAsync(user.Id, business, [CateringScopes.Kitchen], null);
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var path = $"/api/internal/catering/businesses/{business:D}/members/{Uri.EscapeDataString(user.Id)}/client";

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PutAsync(path, null)).StatusCode);

        var tokenResponse = await client.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = "geekapi",
            ["client_secret"] = "integration-test-geekapi-secret-32chars!",
            ["scope"] = "internal.api",
        }));
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var bearer = new AuthenticationHeaderValue("Bearer", tokenJson.RootElement.GetProperty("access_token").GetString());

        async Task<HttpStatusCode> Send(HttpMethod method)
        {
            using var request = new HttpRequestMessage(method, path);
            request.Headers.Authorization = bearer;
            return (await client.SendAsync(request)).StatusCode;
        }

        Assert.Equal(HttpStatusCode.OK, await Send(HttpMethod.Put));
        Assert.Equal(HttpStatusCode.OK, await Send(HttpMethod.Put));
        Assert.Equal([CateringScopes.Kitchen, CateringScopes.Client], (await store.FindAsync(user.Id, business))!.Scopes);

        Assert.Equal(HttpStatusCode.NoContent, await Send(HttpMethod.Delete));
        Assert.Equal([CateringScopes.Kitchen], (await store.FindAsync(user.Id, business))!.Scopes);

        await store.UpsertAsync(user.Id, business, [CateringScopes.Client], null);
        Assert.Equal(HttpStatusCode.NoContent, await Send(HttpMethod.Delete));
        Assert.Null(await store.FindAsync(user.Id, business));
    }
}
