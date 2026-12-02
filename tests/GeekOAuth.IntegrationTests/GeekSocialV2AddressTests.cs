using GeekOAuth.Server.Middleware;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;

namespace GeekOAuth.IntegrationTests;

/// <summary>
/// Where Geek-Social-v2 may be sent back to, as OpenIddict itself decides it from what the seeds store: its web app at its own address
/// and at localhost:3008, and its uploader at any free port of 127.0.0.1. OpenIddict counts only 127.0.0.1 as loopback, so another
/// port of localhost is refused.
/// </summary>
public sealed class GeekSocialV2AddressTests
{
    private const string Client = "geek-social-v2";

    [Theory]
    [InlineData("https://geek-social-v2.geekatyourspot.com/api/auth/callback")]
    [InlineData("http://localhost:3008/api/auth/callback")]
    [InlineData("http://127.0.0.1:52134/api/auth/callback")]
    [InlineData("http://127.0.0.1:1025/api/auth/callback")]
    public async Task The_web_app_and_the_uploader_are_sent_back_to_their_own_addresses(string address) =>
        Assert.True(await DesktopAddressTests.IsTakenAsync(Client, address));

    [Theory]
    [InlineData("http://localhost:3009/api/auth/callback")]
    [InlineData("http://localhost:52134/api/auth/callback")]
    [InlineData("http://127.0.0.1:52134/callback")]
    [InlineData("http://127.0.0.1:52134/api/auth/callback/more")]
    [InlineData("http://[::1]:52134/api/auth/callback")]
    [InlineData("https://127.0.0.1:52134/api/auth/callback")]
    [InlineData("http://127.0.0.1.evil.example:52134/api/auth/callback")]
    [InlineData("https://geek-social-v2.geekatyourspot.com/callback")]
    [InlineData("https://geek-social.geekatyourspot.com/api/auth/callback")]
    [InlineData("https://geekatyourspot.com/api/auth/callback")]
    [InlineData("https://evil.example/api/auth/callback")]
    public async Task It_is_sent_back_nowhere_else(string address) =>
        Assert.False(await DesktopAddressTests.IsTakenAsync(Client, address));

    [Fact]
    public async Task GeekSocials_first_app_is_not_sent_back_to_geek_social_v2() =>
        Assert.False(await DesktopAddressTests.IsTakenAsync("geek-social", "https://geek-social-v2.geekatyourspot.com/api/auth/callback"));

    [Theory]
    [InlineData("http://127.0.0.1:52134/api/auth/callback", "http://127.0.0.1:52134")]
    [InlineData("https://evil.example/api/auth/callback", null)]
    public async Task The_login_page_may_send_its_form_on_to_the_uploaders_port_and_to_no_stranger(string address, string? listed)
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = QueryString.Create("ReturnUrl", $"/connect/authorize?client_id={Client}&redirect_uri={Uri.EscapeDataString(address)}");
        var middleware = new SecurityHeadersMiddleware(_ => Task.CompletedTask, new Production(), new ConfigurationBuilder().Build());

        await middleware.InvokeAsync(context);

        var policy = context.Response.Headers.ContentSecurityPolicy.ToString();
        Assert.EndsWith(listed is null ? "; form-action 'self'" : $"; form-action 'self' {listed}", policy);
    }

    private sealed class Production : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "GeekOAuth";
        public string ContentRootPath { get; set; } = "/";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
