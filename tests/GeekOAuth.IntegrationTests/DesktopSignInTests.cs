using System.Net;
using System.Text.Json;
using GeekOAuth.IntegrationTests.Helpers;
using Microsoft.AspNetCore.Mvc.Testing;

namespace GeekOAuth.IntegrationTests;

/// <summary>The app for the Mac signing in, renewing and signing out, against PostgreSQL.</summary>
[Collection(AuthServerCollection.Name)]
public sealed class DesktopSignInTests(GeekOAuthWebApplicationFactory factory)
{
    private const string ClientId = "geek-social-desktop";
    private const string FreePort = "http://127.0.0.1:52134/callback";

    [DockerFact]
    public async Task It_signs_in_on_a_free_port_renews_and_ends_its_sign_in()
    {
        var client = await SignedInBrowserAsync();
        var (verifier, challenge) = PkceHelper.Generate();
        var code = await HtmlFormHelper.FollowForAuthorizationCodeAsync(client, Authorize(FreePort, challenge));
        Assert.False(string.IsNullOrEmpty(code), "Authorization code was not returned.");

        var first = await TokensAsync(client, new()
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = ClientId,
            ["code"] = code,
            ["redirect_uri"] = FreePort,
            ["code_verifier"] = verifier,
        });
        Assert.Contains("geeksocial.manage", first.GetProperty("scope").GetString()!.Split(' '));
        Assert.False(string.IsNullOrEmpty(first.GetProperty("id_token").GetString()));

        var second = await TokensAsync(client, Renewal(first));
        Assert.NotEqual(first.GetProperty("refresh_token").GetString(), second.GetProperty("refresh_token").GetString());

        using var revoked = await PostAsync(client, "/connect/revoke", new()
        {
            ["client_id"] = ClientId,
            ["token"] = second.GetProperty("refresh_token").GetString(),
            ["token_type_hint"] = "refresh_token",
        });
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);

        using var refused = await PostAsync(client, "/connect/token", Renewal(second));
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("invalid_grant", await refused.Content.ReadAsStringAsync());
    }

    [DockerFact]
    public async Task Without_the_verifier_the_code_is_worth_nothing()
    {
        var client = await SignedInBrowserAsync();
        var (_, challenge) = PkceHelper.Generate();
        var code = await HtmlFormHelper.FollowForAuthorizationCodeAsync(client, Authorize(FreePort, challenge));

        using var refused = await PostAsync(client, "/connect/token", new()
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = ClientId,
            ["code"] = code,
            ["redirect_uri"] = FreePort,
            ["code_verifier"] = PkceHelper.Generate().Verifier,
        });
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
    }

    [DockerFact]
    public async Task Without_PKCE_or_to_another_address_no_code_is_given()
    {
        var client = await SignedInBrowserAsync();
        var (_, challenge) = PkceHelper.Generate();

        Assert.Null(await HtmlFormHelper.FollowForAuthorizationCodeAsync(client, Authorize(FreePort, challenge: null)));
        foreach (var address in (string[])["http://127.0.0.1:52134/other", "http://localhost:52134/callback", "https://evil.example/callback"])
            Assert.Null(await HtmlFormHelper.FollowForAuthorizationCodeAsync(client, Authorize(address, challenge)));
    }

    private async Task<HttpClient> SignedInBrowserAsync()
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        await ServerReadiness.WaitUntilReadyAsync(client);
        var email = await TestAuthHelper.SeedConfirmedUserAsync(factory.Services);
        await TestAuthHelper.LoginViaFormAsync(client, email, TestAuthHelper.DefaultPassword);
        return client;
    }

    private static string Authorize(string address, string? challenge)
    {
        var proof = challenge is null ? "" : $"&code_challenge={challenge}&code_challenge_method=S256";
        return $"/connect/authorize?client_id={ClientId}&response_type=code&state=s&nonce=n" +
            "&scope=openid%20profile%20offline_access%20geeksocial.manage" +
            $"&redirect_uri={Uri.EscapeDataString(address)}{proof}";
    }

    private static Dictionary<string, string?> Renewal(JsonElement tokens) => new()
    {
        ["grant_type"] = "refresh_token",
        ["client_id"] = ClientId,
        ["refresh_token"] = tokens.GetProperty("refresh_token").GetString(),
    };

    private static async Task<JsonElement> TokensAsync(HttpClient client, Dictionary<string, string?> form)
    {
        using var response = await PostAsync(client, "/connect/token", form);
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, body);
        using var document = JsonDocument.Parse(body);
        return document.RootElement.Clone();
    }

    private static Task<HttpResponseMessage> PostAsync(HttpClient client, string path, Dictionary<string, string?> form) =>
        client.PostAsync(path, new FormUrlEncodedContent(form));
}
