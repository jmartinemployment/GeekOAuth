¯
`/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/AuthServerCollection.csµnamespace GeekOAuth.IntegrationTests;

/// <summary>Single shared PostgreSQL container and web host for all integration tests.</summary>
[CollectionDefinition(Name)]
public sealed class AuthServerCollection : ICollectionFixture<GeekOAuthWebApplicationFactory>
{
    public const string Name = "AuthServer";
}
ParseOptions.0.json‡
f/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/AuthServerIntegrationTests.cs‡using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;

namespace GeekOAuth.IntegrationTests;

[Collection(AuthServerCollection.Name)]
public sealed class AuthServerIntegrationTests(GeekOAuthWebApplicationFactory factory)
{
    private HttpClient Client => field ??= factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        AllowAutoRedirect = false,
    });

    [DockerFact]
    public async Task Health_ReturnsHealthy()
    {
        var response = await Client.GetAsync("/health");
        response.EnsureSuccessStatusCode();

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);
        Assert.Equal("Healthy", doc.RootElement.GetProperty("status").GetString());
    }

    [DockerFact]
    public async Task OpenIdConfiguration_IncludesAuthorizeEndpoint()
    {
        var response = await Client.GetAsync("/.well-known/openid-configuration");
        response.EnsureSuccessStatusCode();

        var json = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(json);
        var authorize = doc.RootElement.GetProperty("authorization_endpoint").GetString();
        Assert.Contains("/connect/authorize", authorize, StringComparison.Ordinal);
    }

    [DockerFact]
    public async Task RegisterPage_ReturnsOk()
    {
        var response = await Client.GetAsync("/Account/Register");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [DockerFact]
    public async Task LoginPage_ReturnsOk()
    {
        var response = await Client.GetAsync("/Account/Login");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [DockerFact]
    public async Task TokenEndpoint_WithoutCredentials_ReturnsBadRequest()
    {
        var response = await Client.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
        }));

        Assert.True(
            response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized,
            $"Expected 400/401, got {(int)response.StatusCode}");
    }
}
ParseOptions.0.jsonû
c/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/DatabaseConnectionTests.csþusing GeekOAuth.Server.Infrastructure;

namespace GeekOAuth.IntegrationTests;

public class DatabaseConnectionTests
{
    [Fact]
    public void NormalizeConnectionString_ConvertsPostgresqlUri()
    {
        const string uri = "postgresql://postgres:secret@postgres.railway.internal:5432/railway";

        var normalized = DatabaseConnection.NormalizeConnectionString(uri);

        Assert.Contains("Host=postgres.railway.internal", normalized);
        Assert.Contains("Username=postgres", normalized);
        Assert.Contains("Password=secret", normalized);
        Assert.Contains("Database=railway", normalized);
    }

    [Fact]
    public void NormalizeConnectionString_PassesThroughKeywordFormat()
    {
        const string keyword = "Host=localhost;Database=test;Username=u;Password=p";

        Assert.Equal(keyword, DatabaseConnection.NormalizeConnectionString(keyword));
    }
}
ParseOptions.0.json¿
_/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/DockerFactAttribute.csÆusing Docker.DotNet;

namespace GeekOAuth.IntegrationTests;

/// <summary>Skips the test when Docker is not running (required for Testcontainers).</summary>
public sealed class DockerFactAttribute : FactAttribute
{
    public DockerFactAttribute()
    {
        if (!IsDockerAvailable())
            Skip = "Docker is not available â€” start Docker Desktop to run integration tests.";
    }

    private static bool IsDockerAvailable()
    {
        try
        {
            using var client = new DockerClientConfiguration().CreateClient();
            client.System.PingAsync().GetAwaiter().GetResult();
            return true;
        }
        catch
        {
            return false;
        }
    }
}
ParseOptions.0.jsonÃ
j/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/GeekOAuthWebApplicationFactory.cs¿using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Npgsql;
using Testcontainers.PostgreSql;

namespace GeekOAuth.IntegrationTests;

public sealed class GeekOAuthWebApplicationFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string TestBaseUrl = "http://127.0.0.1:8765";

    private readonly PostgreSqlContainer _postgres = new PostgreSqlBuilder()
        .WithImage("postgres:16-alpine")
        .Build();

    public async Task InitializeAsync()
    {
        await _postgres.StartAsync();
        await ApplyIdentitySchemaAsync();
    }

    private async Task ApplyIdentitySchemaAsync()
    {
        var sqlPath = ResolveIdentityTablesSqlPath();
        var sql = await File.ReadAllTextAsync(sqlPath);
        await using var connection = new NpgsqlConnection(_postgres.GetConnectionString());
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }

    public new async Task DisposeAsync()
    {
        await _postgres.DisposeAsync();
        await base.DisposeAsync();
    }

    private static string ResolveIdentityTablesSqlPath()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Data", "identity_tables.sql"),
            Path.GetFullPath(Path.Combine(
                AppContext.BaseDirectory,
                "..", "..", "..", "..", "..",
                "src", "GeekOAuth.Server", "Data", "identity_tables.sql")),
        };

        foreach (var path in candidates)
        {
            if (File.Exists(path))
                return path;
        }

        throw new FileNotFoundException(
            "identity_tables.sql not found. Expected at: " + string.Join(" or ", candidates));
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.UseUrls(TestBaseUrl);

        builder.UseSetting("DATABASE_URL", _postgres.GetConnectionString());
        builder.UseSetting("ISSUER_URL", TestBaseUrl.TrimEnd('/'));
        builder.UseSetting("CORS_ORIGINS", "https://app.test.local");
        builder.UseSetting("CLIENT_SECRET_GEEKAPI", "integration-test-geekapi-secret-32chars!");
        builder.UseSetting("CLIENT_SECRET_GEEKWEBSITE", "integration-test-website-secret-32chars!");
        builder.UseSetting("DATA_PROTECTION_PURPOSE", "GeekOAuth-IntegrationTests");
    }

    protected override void ConfigureClient(HttpClient client)
    {
        client.BaseAddress = new Uri($"{TestBaseUrl}/");
    }
}
ParseOptions.0.jsonƒ"
b/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/Helpers/HtmlFormHelper.cs‡!using System.Net;
using System.Text.RegularExpressions;

namespace GeekOAuth.IntegrationTests.Helpers;

internal static partial class HtmlFormHelper
{
    public static string ExtractAntiforgeryToken(string html)
    {
        var match = AntiforgeryRegex().Match(html);
        if (!match.Success)
            throw new InvalidOperationException("Antiforgery token not found in HTML response.");

        return match.Groups[1].Value;
    }

    public static async Task<string?> FollowForAuthorizationCodeAsync(
        HttpClient client,
        string initialPath,
        int maxHops = 16)
    {
        var current = initialPath;

        for (var i = 0; i < maxHops; i++)
        {
            using var response = await client.GetAsync(current);

            if (TryExtractCodeFromRedirect(response, client, out var codeFromRedirect))
                return codeFromRedirect;

            if (response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther)
            {
                current = ResolveRedirectPath(response, client);
                continue;
            }

            if (response.IsSuccessStatusCode)
            {
                var html = await response.Content.ReadAsStringAsync();
                if (html.Contains("Authorize application", StringComparison.Ordinal))
                {
                    current = await PostConsentGrantAsync(client, html);
                    continue;
                }
            }

            break;
        }

        return null;
    }

    private static bool TryExtractCodeFromRedirect(HttpResponseMessage response, HttpClient client, out string? code)
    {
        code = null;
        if (response.StatusCode is not (HttpStatusCode.Redirect or HttpStatusCode.Found or HttpStatusCode.SeeOther))
            return false;

        var location = response.Headers.Location;
        if (location is null)
            return false;

        var target = location.IsAbsoluteUri ? location : new Uri(client.BaseAddress!, location);
        if (!target.Query.Contains("code=", StringComparison.Ordinal))
            return false;

        code = ExtractQueryParameter(target.Query, "code");
        return !string.IsNullOrEmpty(code);
    }

    private static string ResolveRedirectPath(HttpResponseMessage response, HttpClient client)
    {
        var location = response.Headers.Location
            ?? throw new InvalidOperationException("Redirect without Location header.");

        var target = location.IsAbsoluteUri ? location : new Uri(client.BaseAddress!, location);
        return target.PathAndQuery;
    }

    private static async Task<string> PostConsentGrantAsync(HttpClient client, string consentHtml)
    {
        var token = ExtractAntiforgeryToken(consentHtml);
        var returnUrl = ExtractHiddenInput(consentHtml, "returnUrl")
            ?? throw new InvalidOperationException("Consent returnUrl missing.");

        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["consent"] = "grant",
            ["returnUrl"] = returnUrl,
            ["__RequestVerificationToken"] = token,
        });

        using var post = await client.PostAsync("/Consent", form);
        if (TryExtractCodeFromRedirect(post, client, out _))
            return returnUrl;

        return ResolveRedirectPath(post, client);
    }

    private static string? ExtractHiddenInput(string html, string name)
    {
        var pattern = $"name=\"{name}\"[^>]*value=\"([^\"]+)\"";
        var match = Regex.Match(html, pattern, RegexOptions.IgnoreCase);
        return match.Success ? WebUtility.HtmlDecode(match.Groups[1].Value) : null;
    }

    private static string? ExtractQueryParameter(string query, string key)
    {
        foreach (var part in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = part.Split('=', 2);
            if (kv.Length == 2 && kv[0] == key)
                return Uri.UnescapeDataString(kv[1]);
        }

        return null;
    }

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"", RegexOptions.IgnoreCase)]
    private static partial Regex AntiforgeryRegex();
}
ParseOptions.0.json¹
^/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/Helpers/PkceHelper.csÁusing System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;

namespace GeekOAuth.IntegrationTests.Helpers;

internal static class PkceHelper
{
    public static (string Verifier, string Challenge) Generate()
    {
        var verifierBytes = RandomNumberGenerator.GetBytes(32);
        var verifier = WebEncoders.Base64UrlEncode(verifierBytes);
        var challengeBytes = SHA256.HashData(Encoding.ASCII.GetBytes(verifier));
        var challenge = WebEncoders.Base64UrlEncode(challengeBytes);
        return (verifier, challenge);
    }
}
ParseOptions.0.json”
c/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/Helpers/ServerReadiness.cs—namespace GeekOAuth.IntegrationTests.Helpers;

internal static class ServerReadiness
{
    public static async Task WaitUntilReadyAsync(HttpClient client, TimeSpan? timeout = null)
    {
        timeout ??= TimeSpan.FromSeconds(60);
        var deadline = DateTimeOffset.UtcNow.Add(timeout.Value);

        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                var health = await client.GetAsync("/health");
                var discovery = await client.GetAsync("/.well-known/openid-configuration");
                if (health.IsSuccessStatusCode && discovery.IsSuccessStatusCode)
                    return;
            }
            catch (HttpRequestException)
            {
                // Host still starting.
            }

            await Task.Delay(500);
        }

        throw new TimeoutException("GeekOAuth test host did not become ready in time.");
    }
}
ParseOptions.0.json½
b/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/Helpers/TestAuthHelper.csÁusing GeekOAuth.Abstractions.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace GeekOAuth.IntegrationTests.Helpers;

internal static class TestAuthHelper
{
    public const string DefaultPassword = "IntegrationTest!1AaBb";

    public static async Task<string> SeedConfirmedUserAsync(IServiceProvider services, string? email = null)
    {
        email ??= $"user-{Guid.NewGuid():N}@integration.test";

        using var scope = services.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();

        var user = new ApplicationUser
        {
            UserName = email,
            Email = email,
            EmailConfirmed = true,
            SecurityStamp = Guid.NewGuid().ToString(),
        };

        var result = await userManager.CreateAsync(user, DefaultPassword);
        if (!result.Succeeded)
            throw new InvalidOperationException(string.Join("; ", result.Errors.Select(e => e.Description)));

        return email;
    }

    public static async Task LoginViaFormAsync(HttpClient client, string email, string password)
    {
        var loginPage = await client.GetAsync("/Account/Login");
        loginPage.EnsureSuccessStatusCode();
        var html = await loginPage.Content.ReadAsStringAsync();
        var token = HtmlFormHelper.ExtractAntiforgeryToken(html);

        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Input.Email"] = email,
            ["Input.Password"] = password,
            ["Input.RememberMe"] = "false",
            ["__RequestVerificationToken"] = token,
        });

        using var response = await client.PostAsync("/Account/Login", form);
        if (response.Headers.Location is null)
            throw new InvalidOperationException(
                $"Login did not redirect (status {(int)response.StatusCode}). Check EmailConfirmed mapping and password.");
    }
}
ParseOptions.0.jsonñ
Y/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/PkceFlowTests.csþusing System.Net;
using System.Text.Json;
using GeekOAuth.IntegrationTests.Helpers;
using Microsoft.AspNetCore.Mvc.Testing;

namespace GeekOAuth.IntegrationTests;

[Collection(AuthServerCollection.Name)]
public sealed class PkceFlowTests(GeekOAuthWebApplicationFactory factory)
{
    [DockerFact]
    public async Task AuthorizationCode_WithPkce_ReturnsJwtAccessToken()
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

        await ServerReadiness.WaitUntilReadyAsync(client);

        var email = await TestAuthHelper.SeedConfirmedUserAsync(factory.Services);

        await TestAuthHelper.LoginViaFormAsync(client, email, TestAuthHelper.DefaultPassword);

        var (verifier, challenge) = PkceHelper.Generate();
        var state = Guid.NewGuid().ToString("N");
        const string clientId = "geek-seo-electron";
        const string redirectUri = "http://127.0.0.1";

        var authorizePath =
            "/connect/authorize" +
            $"?client_id={clientId}" +
            "&response_type=code" +
            "&scope=openid%20profile%20email" +
            $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
            $"&code_challenge={challenge}" +
            "&code_challenge_method=S256" +
            $"&state={state}";

        var code = await HtmlFormHelper.FollowForAuthorizationCodeAsync(client, authorizePath);
        Assert.False(string.IsNullOrEmpty(code), "Authorization code was not returned.");

        var tokenForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = clientId,
            ["code"] = code!,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = verifier,
        });

        using var tokenResponse = await client.PostAsync("/connect/token", tokenForm);
        var tokenBody = await tokenResponse.Content.ReadAsStringAsync();
        Assert.True(tokenResponse.IsSuccessStatusCode, tokenBody);

        using var doc = JsonDocument.Parse(tokenBody);
        Assert.True(doc.RootElement.TryGetProperty("access_token", out var accessToken));
        Assert.False(string.IsNullOrEmpty(accessToken.GetString()));
        Assert.Equal("Bearer", doc.RootElement.GetProperty("token_type").GetString());
    }

    [DockerFact]
    public async Task ClientCredentials_GeekApi_ReturnsAccessToken()
    {
        using var client = factory.CreateClient();

        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = "geekapi",
            ["client_secret"] = "integration-test-geekapi-secret-32chars!",
            ["scope"] = "internal.api",
        });

        using var response = await client.PostAsync("/connect/token", form);
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.IsSuccessStatusCode, body);

        using var doc = JsonDocument.Parse(body);
        Assert.True(doc.RootElement.TryGetProperty("access_token", out _));
    }
}
ParseOptions.0.json¨
^/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/SolutionBuildTests.cs°namespace GeekOAuth.IntegrationTests;

public sealed class SolutionBuildTests
{
    [Fact]
    public void Solution_ProjectsExist()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        Assert.True(File.Exists(Path.Combine(root, "GeekOAuth.slnx")));
        Assert.True(Directory.Exists(Path.Combine(root, "src", "GeekOAuth.Server")));
        Assert.True(Directory.Exists(Path.Combine(root, "src", "GeekOAuth.Abstractions")));
        Assert.True(Directory.Exists(Path.Combine(root, "src", "GeekOAuth.Application")));
        Assert.True(Directory.Exists(Path.Combine(root, "src", "GeekOAuth.Infrastructure")));
    }
}
ParseOptions.0.jsonà
o/Users/jeffmartin/.nuget/packages/microsoft.net.test.sdk/17.14.0/build/net8.0/Microsoft.NET.Test.Sdk.Program.cs×// <auto-generated> This file has been auto generated. </auto-generated>
using System;
[Microsoft.VisualStudio.TestPlatform.TestSDKAutoGeneratedCode]
class AutoGeneratedProgram {static void Main(string[] args){}}ParseOptions.0.jsonŸ
‰/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/obj/Release/net10.0/GeekOAuth.IntegrationTests.GlobalUsings.g.csû// <auto-generated/>
global using System;
global using System.Collections.Generic;
global using System.IO;
global using System.Linq;
global using System.Net.Http;
global using System.Threading;
global using System.Threading.Tasks;
global using Xunit;
ParseOptions.0.jsonë
Œ/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/obj/Release/net10.0/.NETCoreApp,Version=v10.0.AssemblyAttributes.csÄ// <autogenerated />
using System;
using System.Reflection;
[assembly: global::System.Runtime.Versioning.TargetFrameworkAttribute(".NETCoreApp,Version=v10.0", FrameworkDisplayName = ".NET 10.0")]
ParseOptions.0.jsonª	
‡/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/obj/Release/net10.0/GeekOAuth.IntegrationTests.AssemblyInfo.csˆ//------------------------------------------------------------------------------
// <auto-generated>
//     This code was generated by a tool.
//
//     Changes to this file may cause incorrect behavior and will be lost if
//     the code is regenerated.
// </auto-generated>
//------------------------------------------------------------------------------

using System;
using System.Reflection;

[assembly: System.Reflection.AssemblyCompanyAttribute("GeekOAuth.IntegrationTests")]
[assembly: System.Reflection.AssemblyConfigurationAttribute("Release")]
[assembly: System.Reflection.AssemblyFileVersionAttribute("1.0.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersionAttribute("1.0.0+f253d4ae929255bb196dcbc325b73935fe0c69ec")]
[assembly: System.Reflection.AssemblyProductAttribute("GeekOAuth.IntegrationTests")]
[assembly: System.Reflection.AssemblyTitleAttribute("GeekOAuth.IntegrationTests")]
[assembly: System.Reflection.AssemblyVersionAttribute("1.0.0.0")]

// Generated by the MSBuild WriteCodeFragment class.

ParseOptions.0.json©p
Ñ/Users/jeffmartin/development/GeekOAuth/tests/GeekOAuth.IntegrationTests/obj/Release/net10.0/System.Text.RegularExpressions.Generator/System.Text.RegularExpressions.Generator.RegexGenerator/RegexGenerator.g.cs½n// <auto-generated/>
#nullable enable
#pragma warning disable

namespace GeekOAuth.IntegrationTests.Helpers
{
    partial class HtmlFormHelper
    {
        /// <remarks>
        /// Pattern:<br/>
        /// <code>name="__RequestVerificationToken"[^&gt;]*value="([^"]+)"</code><br/>
        /// Options:<br/>
        /// <code>RegexOptions.IgnoreCase</code><br/>
        /// Explanation:<br/>
        /// <code>
        /// â—‹ Match a character in the set [Nn].<br/>
        /// â—‹ Match a character in the set [Aa].<br/>
        /// â—‹ Match a character in the set [Mm].<br/>
        /// â—‹ Match a character in the set [Ee].<br/>
        /// â—‹ Match the string "=\"__".<br/>
        /// â—‹ Match a character in the set [Rr].<br/>
        /// â—‹ Match a character in the set [Ee].<br/>
        /// â—‹ Match a character in the set [Qq].<br/>
        /// â—‹ Match a character in the set [Uu].<br/>
        /// â—‹ Match a character in the set [Ee].<br/>
        /// â—‹ Match a character in the set [Ss].<br/>
        /// â—‹ Match a character in the set [Tt].<br/>
        /// â—‹ Match a character in the set [Vv].<br/>
        /// â—‹ Match a character in the set [Ee].<br/>
        /// â—‹ Match a character in the set [Rr].<br/>
        /// â—‹ Match a character in the set [Ii].<br/>
        /// â—‹ Match a character in the set [Ff].<br/>
        /// â—‹ Match a character in the set [Ii].<br/>
        /// â—‹ Match a character in the set [Cc].<br/>
        /// â—‹ Match a character in the set [Aa].<br/>
        /// â—‹ Match a character in the set [Tt].<br/>
        /// â—‹ Match a character in the set [Ii].<br/>
        /// â—‹ Match a character in the set [Oo].<br/>
        /// â—‹ Match a character in the set [Nn].<br/>
        /// â—‹ Match a character in the set [Tt].<br/>
        /// â—‹ Match a character in the set [Oo].<br/>
        /// â—‹ Match a character in the set [Kk\u212A].<br/>
        /// â—‹ Match a character in the set [Ee].<br/>
        /// â—‹ Match a character in the set [Nn].<br/>
        /// â—‹ Match '"'.<br/>
        /// â—‹ Match a character other than '&gt;' greedily any number of times.<br/>
        /// â—‹ Match a character in the set [Vv].<br/>
        /// â—‹ Match a character in the set [Aa].<br/>
        /// â—‹ Match a character in the set [Ll].<br/>
        /// â—‹ Match a character in the set [Uu].<br/>
        /// â—‹ Match a character in the set [Ee].<br/>
        /// â—‹ Match the string "=\"".<br/>
        /// â—‹ 1st capture group.<br/>
        ///     â—‹ Match a character other than '"' atomically at least once.<br/>
        /// â—‹ Match '"'.<br/>
        /// </code>
        /// </remarks>
        [global::System.CodeDom.Compiler.GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
        private static partial global::System.Text.RegularExpressions.Regex AntiforgeryRegex() => global::System.Text.RegularExpressions.Generated.AntiforgeryRegex_0.Instance;
    }
}

namespace System.Text.RegularExpressions.Generated
{
    using System;
    using System.Buffers;
    using System.CodeDom.Compiler;
    using System.Collections;
    using System.ComponentModel;
    using System.Globalization;
    using System.Runtime.CompilerServices;
    using System.Text.RegularExpressions;
    using System.Threading;

    /// <summary>Custom <see cref="Regex"/>-derived type for the AntiforgeryRegex method.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file sealed class AntiforgeryRegex_0 : Regex
    {
        /// <summary>Cached, thread-safe singleton instance.</summary>
        internal static readonly AntiforgeryRegex_0 Instance = new();
    
        /// <summary>Initializes the instance.</summary>
        private AntiforgeryRegex_0()
        {
            base.pattern = "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"";
            base.roptions = RegexOptions.IgnoreCase;
            ValidateMatchTimeout(Utilities.s_defaultTimeout);
            base.internalMatchTimeout = Utilities.s_defaultTimeout;
            base.factory = new RunnerFactory();
            base.capsize = 2;
        }
            
        /// <summary>Provides a factory for creating <see cref="RegexRunner"/> instances to be used by methods on <see cref="Regex"/>.</summary>
        private sealed class RunnerFactory : RegexRunnerFactory
        {
            /// <summary>Creates an instance of a <see cref="RegexRunner"/> used by methods on <see cref="Regex"/>.</summary>
            protected override RegexRunner CreateInstance() => new Runner();
        
            /// <summary>Provides the runner that contains the custom logic implementing the specified regular expression.</summary>
            private sealed class Runner : RegexRunner
            {
                /// <summary>Scan the <paramref name="inputSpan"/> starting from base.runtextstart for the next match.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                protected override void Scan(ReadOnlySpan<char> inputSpan)
                {
                    // Search until we can't find a valid starting position, we find a match, or we reach the end of the input.
                    while (TryFindNextPossibleStartingPosition(inputSpan) &&
                           !TryMatchAtCurrentPosition(inputSpan) &&
                           base.runtextpos != inputSpan.Length)
                    {
                        base.runtextpos++;
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                    }
                }
        
                /// <summary>Search <paramref name="inputSpan"/> starting from base.runtextpos for the next location a match could possibly start.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if a possible match was found; false if no more matches are possible.</returns>
                private bool TryFindNextPossibleStartingPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    
                    // Any possible match is at least 42 characters.
                    if (pos <= inputSpan.Length - 42)
                    {
                        // The pattern has the literal "name" ordinal case-insensitive at the beginning of the pattern. Find the next occurrence.
                        // If it can't be found, there's no match.
                        int i = inputSpan.Slice(pos).IndexOfAny(Utilities.s_indexOfString_name_OrdinalIgnoreCase);
                        if (i >= 0)
                        {
                            base.runtextpos = pos + i;
                            return true;
                        }
                    }
                    
                    // No match found.
                    base.runtextpos = inputSpan.Length;
                    return false;
                }
        
                /// <summary>Determine whether <paramref name="inputSpan"/> at base.runtextpos is a match for the regular expression.</summary>
                /// <param name="inputSpan">The text being scanned by the regular expression.</param>
                /// <returns>true if the regular expression matches at the current position; otherwise, false.</returns>
                private bool TryMatchAtCurrentPosition(ReadOnlySpan<char> inputSpan)
                {
                    int pos = base.runtextpos;
                    int matchStart = pos;
                    char ch;
                    int capture_starting_pos = 0;
                    int charloop_capture_pos = 0;
                    int charloop_starting_pos = 0, charloop_ending_pos = 0;
                    ReadOnlySpan<char> slice = inputSpan.Slice(pos);
                    
                    if ((uint)slice.Length < 33 ||
                        !slice.StartsWith("name", StringComparison.OrdinalIgnoreCase) || // Match the string "name" (ordinal case-insensitive)
                        !slice.Slice(4).StartsWith("=\"__") || // Match the string "=\"__".
                        !slice.Slice(8).StartsWith("requestverificationto", StringComparison.OrdinalIgnoreCase) || // Match the string "requestverificationto" (ordinal case-insensitive)
                        ((((ch = slice[29]) | 0x20) != 'k') & (ch != 'â„ª')) || // Match a character in the set [Kk\u212A].
                        !slice.Slice(30).StartsWith("en\"", StringComparison.OrdinalIgnoreCase)) // Match the string "en\"" (ordinal case-insensitive)
                    {
                        UncaptureUntil(0);
                        return false; // The input didn't match.
                    }
                    
                    // Match a character other than '>' greedily any number of times.
                    //{
                        pos += 33;
                        slice = inputSpan.Slice(pos);
                        charloop_starting_pos = pos;
                        
                        int iteration = slice.IndexOf('>');
                        if (iteration < 0)
                        {
                            iteration = slice.Length;
                        }
                        
                        slice = slice.Slice(iteration);
                        pos += iteration;
                        
                        charloop_ending_pos = pos;
                        goto CharLoopEnd;
                        
                        CharLoopBacktrack:
                        UncaptureUntil(charloop_capture_pos);
                        
                        if (Utilities.s_hasTimeout)
                        {
                            base.CheckTimeout();
                        }
                        
                        if (charloop_starting_pos >= charloop_ending_pos ||
                            (charloop_ending_pos = inputSpan.Slice(charloop_starting_pos, charloop_ending_pos - charloop_starting_pos).LastIndexOfAny('V', 'v')) < 0)
                        {
                            UncaptureUntil(0);
                            return false; // The input didn't match.
                        }
                        charloop_ending_pos += charloop_starting_pos;
                        pos = charloop_ending_pos;
                        slice = inputSpan.Slice(pos);
                        
                        CharLoopEnd:
                        charloop_capture_pos = base.Crawlpos();
                    //}
                    
                    if ((uint)slice.Length < 7 ||
                        !slice.StartsWith("value", StringComparison.OrdinalIgnoreCase) || // Match the string "value" (ordinal case-insensitive)
                        !slice.Slice(5).StartsWith("=\"")) // Match the string "=\"".
                    {
                        goto CharLoopBacktrack;
                    }
                    
                    // 1st capture group.
                    {
                        pos += 7;
                        slice = inputSpan.Slice(pos);
                        capture_starting_pos = pos;
                        
                        // Match a character other than '"' atomically at least once.
                        {
                            int iteration1 = slice.IndexOf('"');
                            if (iteration1 < 0)
                            {
                                iteration1 = slice.Length;
                            }
                            
                            if (iteration1 == 0)
                            {
                                goto CharLoopBacktrack;
                            }
                            
                            slice = slice.Slice(iteration1);
                            pos += iteration1;
                        }
                        
                        base.Capture(1, capture_starting_pos, pos);
                    }
                    
                    // Match '"'.
                    if (slice.IsEmpty || slice[0] != '"')
                    {
                        goto CharLoopBacktrack;
                    }
                    
                    // The input matched.
                    pos++;
                    base.runtextpos = pos;
                    base.Capture(0, matchStart, pos);
                    return true;
                    
                    // <summary>Undo captures until it reaches the specified capture position.</summary>
                    [MethodImpl(MethodImplOptions.AggressiveInlining)]
                    void UncaptureUntil(int capturePosition)
                    {
                        while (base.Crawlpos() > capturePosition)
                        {
                            base.Uncapture();
                        }
                    }
                }
            }
        }

    }
    
    /// <summary>Helper methods used by generated <see cref="Regex"/>-derived implementations.</summary>
    [GeneratedCodeAttribute("System.Text.RegularExpressions.Generator", "10.0.14.21808")]
    file static class Utilities
    {
        /// <summary>Default timeout value set in <see cref="AppContext"/>, or <see cref="Regex.InfiniteMatchTimeout"/> if none was set.</summary>
        internal static readonly TimeSpan s_defaultTimeout = AppContext.GetData("REGEX_DEFAULT_MATCH_TIMEOUT") is TimeSpan timeout ? timeout : Regex.InfiniteMatchTimeout;
        
        /// <summary>Whether <see cref="s_defaultTimeout"/> is non-infinite.</summary>
        internal static readonly bool s_hasTimeout = s_defaultTimeout != Regex.InfiniteMatchTimeout;
        
        /// <summary>Supports searching for the string "name".</summary>
        internal static readonly SearchValues<string> s_indexOfString_name_OrdinalIgnoreCase = SearchValues.Create(["name"], StringComparison.OrdinalIgnoreCase);
    }
}
ParseOptions.0.json