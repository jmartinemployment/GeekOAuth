using System.Collections.Immutable;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Server.Infrastructure;
using GeekOAuth.Server.Middleware;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Core;
using OpenIddict.EntityFrameworkCore.Models;

namespace GeekOAuth.IntegrationTests;

/// <summary>Where the app for the Mac may be sent back to, as OpenIddict itself decides it from what the seeds store.</summary>
public sealed class DesktopAddressTests
{
    [Theory]
    [InlineData("http://127.0.0.1:52134/callback")]
    [InlineData("http://127.0.0.1:1025/callback")]
    [InlineData("http://127.0.0.1/callback")]
    public async Task It_is_sent_back_to_any_free_port_of_its_own_computer(string address) =>
        Assert.True(await IsTakenAsync("geek-social-desktop", address));

    [Theory]
    [InlineData("http://127.0.0.1:52134/")]
    [InlineData("http://127.0.0.1:52134/callback/more")]
    [InlineData("http://127.0.0.1:52134/Callback")]
    [InlineData("http://127.0.0.1:52134/callback?next=x")]
    [InlineData("http://localhost:52134/callback")]
    [InlineData("http://[::1]:52134/callback")]
    [InlineData("http://127.0.0.2:52134/callback")]
    [InlineData("https://127.0.0.1:52134/callback")]
    [InlineData("http://127.0.0.1.evil.example:52134/callback")]
    [InlineData("http://127.0.0.1@evil.example:52134/callback")]
    [InlineData("http://192.168.1.5:52134/callback")]
    [InlineData("https://geek-social.geekatyourspot.com/callback")]
    public async Task It_is_sent_back_nowhere_else(string address) =>
        Assert.False(await IsTakenAsync("geek-social-desktop", address));

    [Theory]
    [InlineData("geek-seo-electron", "http://127.0.0.1:52134")]
    [InlineData("geek-crawler", "http://127.0.0.1:52134/auth/callback")]
    [InlineData("geek-social", "http://localhost:52134/api/auth/callback")]
    public async Task No_other_application_is_sent_back_to_another_port(string clientId, string address) =>
        Assert.False(await IsTakenAsync(clientId, address));

    [Theory]
    [InlineData("http://127.0.0.1:52134/callback", "http://127.0.0.1:52134")]
    [InlineData("https://evil.example/callback", null)]
    public async Task The_login_page_may_send_its_form_on_to_that_port_and_to_no_stranger(string address, string? listed)
    {
        var context = new DefaultHttpContext();
        context.Request.QueryString = QueryString.Create("ReturnUrl", $"/connect/authorize?client_id=geek-social-desktop&redirect_uri={Uri.EscapeDataString(address)}");
        var middleware = new SecurityHeadersMiddleware(_ => Task.CompletedTask, new Production(), new ConfigurationBuilder().Build());

        await middleware.InvokeAsync(context);

        var policy = context.Response.Headers.ContentSecurityPolicy.ToString();
        Assert.EndsWith(listed is null ? "; form-action 'self'" : $"; form-action 'self' {listed}", policy);
    }

    internal static async Task<bool> IsTakenAsync(string clientId, string address)
    {
        var (seeds, clients) = InMemoryClients.Create();
        var services = new ServiceCollection()
            .AddSingleton(seeds)
            .AddSingleton<IConfiguration>(new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["GEEK_SOCIAL_CLIENT_SECRET"] = "a-secret-for-tests-only" })
                .Build())
            .BuildServiceProvider();
        await OidcPublicClientSeeds.SeedPublicClientsAsync(services);
        var client = clients[clientId];

        var (store, answers) = CallRecorder.For<IOpenIddictApplicationStore<OpenIddictEntityFrameworkCoreApplication>>();
        answers
            .Answering("GetClientIdAsync", new ValueTask<string?>(clientId))
            .Answering("GetApplicationTypeAsync", new ValueTask<string?>(client.ApplicationType))
            .Answering("GetRedirectUrisAsync", new ValueTask<ImmutableArray<string>>([.. client.RedirectUris.Select(uri => uri.OriginalString)]));
        var (cache, _) = CallRecorder.For<IOpenIddictApplicationCache<OpenIddictEntityFrameworkCoreApplication>>();
        var (options, optionAnswers) = CallRecorder.For<IOptionsMonitor<OpenIddictCoreOptions>>();
        optionAnswers.Answering("get_CurrentValue", new OpenIddictCoreOptions());
        var manager = new ContentWriterAwareApplicationManager(
            cache, NullLogger<OpenIddictApplicationManager<OpenIddictEntityFrameworkCoreApplication>>.Instance, options, store);

        return await manager.ValidateRedirectUriAsync(new OpenIddictEntityFrameworkCoreApplication(), address);
    }

    private sealed class Production : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "GeekOAuth";
        public string ContentRootPath { get; set; } = "/";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
