using GeekOAuth.Server.Middleware;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace GeekOAuth.IntegrationTests;

/// <summary>
/// Where Geek-Social-v2 may be sent back to, as OpenIddict itself decides it from what the seeds store: its website at
/// geek-social.geekatyourspot.com and at localhost:3008, and nowhere else. Its Electron app shows that website and signs in through it,
/// so no loopback port is a return address.
/// </summary>
public sealed class GeekSocialV2AddressTests
{
    private const string Client = "geek-social-v2";

    [Theory]
    [InlineData("https://geek-social.geekatyourspot.com/api/auth/callback")]
    [InlineData("http://localhost:3008/api/auth/callback")]
    public async Task The_website_is_sent_back_to_its_own_addresses(string address) =>
        Assert.True(await DesktopAddressTests.IsTakenAsync(Client, address));

    [Theory]
    [InlineData("http://localhost:3009/api/auth/callback")]
    [InlineData("http://localhost:52134/api/auth/callback")]
    [InlineData("http://127.0.0.1:52134/api/auth/callback")]
    [InlineData("http://127.0.0.1:1025/api/auth/callback")]
    [InlineData("http://127.0.0.1:3008/api/auth/callback")]
    [InlineData("http://127.0.0.1:52134/callback")]
    [InlineData("http://127.0.0.1:52134/api/auth/callback/more")]
    [InlineData("http://[::1]:52134/api/auth/callback")]
    [InlineData("https://127.0.0.1:52134/api/auth/callback")]
    [InlineData("http://127.0.0.1.evil.example:52134/api/auth/callback")]
    [InlineData("https://geek-social.geekatyourspot.com/callback")]
    [InlineData("https://geek-social-v2.geekatyourspot.com/api/auth/callback")]
    [InlineData("https://geekatyourspot.com/api/auth/callback")]
    [InlineData("https://evil.example/api/auth/callback")]
    public async Task It_is_sent_back_nowhere_else(string address) =>
        Assert.False(await DesktopAddressTests.IsTakenAsync(Client, address));

    [Fact]
    public async Task GeekSocials_first_app_is_no_longer_sent_back_to_the_address_geek_social_v2_now_has() =>
        Assert.False(await DesktopAddressTests.IsTakenAsync("geek-social", "https://geek-social.geekatyourspot.com/api/auth/callback"));

    [Fact]
    public async Task GeekSocials_first_app_keeps_its_development_address_and_geek_social_v2_is_not_sent_there()
    {
        Assert.True(await DesktopAddressTests.IsTakenAsync("geek-social", "http://localhost:3006/api/auth/callback"));
        Assert.False(await DesktopAddressTests.IsTakenAsync(Client, "http://localhost:3006/api/auth/callback"));
    }

    [Fact]
    public async Task The_login_page_sends_its_form_to_no_stranger()
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = QueryString.Create(
            "ReturnUrl", $"/connect/authorize?client_id={Client}&redirect_uri={Uri.EscapeDataString("https://evil.example/api/auth/callback")}");
        var middleware = new SecurityHeadersMiddleware(_ => Task.CompletedTask, new Production(), new ConfigurationBuilder().Build());

        await middleware.InvokeAsync(context);

        Assert.EndsWith("; form-action 'self'", context.Response.Headers.ContentSecurityPolicy.ToString());
    }

    private sealed class Production : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "GeekOAuth";
        public string ContentRootPath { get; set; } = "/";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
