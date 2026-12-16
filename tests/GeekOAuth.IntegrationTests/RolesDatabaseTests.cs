using System.Net;
using GeekOAuth.Abstractions.Models;
using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Server.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace GeekOAuth.IntegrationTests;

/// <summary>The role rows, the repository's role reads and the grant-role command, against PostgreSQL.</summary>
[Collection(AuthServerCollection.Name)]
public sealed class RolesDatabaseTests(GeekOAuthWebApplicationFactory factory)
{
    private async Task<IServiceScope> ReadyAsync()
    {
        await ServerReadiness.WaitUntilReadyAsync(factory.CreateClient());
        return factory.Services.CreateScope();
    }

    private async Task<List<(string Name, string Normalized)>> RoleRowsAsync()
    {
        var dataSource = factory.Services.GetRequiredService<NpgsqlDataSource>();
        await using var command = dataSource.CreateCommand(
            "SELECT name, normalized_name FROM asp_net_roles WHERE normalized_name IN ('ADMIN', 'OPERATOR') ORDER BY name");
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<(string, string)>();
        while (await reader.ReadAsync())
            rows.Add((reader.GetString(0), reader.GetString(1)));
        return rows;
    }

    private static async Task<ApplicationUser> AccountAsync(IServiceScope scope, string email)
    {
        await TestAuthHelper.SeedConfirmedUserAsync(scope.ServiceProvider, email);
        return (await scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByEmailAsync(email))!;
    }

    [DockerFact]
    public async Task Starting_makes_one_row_per_role_and_making_them_again_adds_none()
    {
        using var scope = await ReadyAsync();
        Assert.Equal([("admin", "ADMIN"), ("operator", "OPERATOR")], await RoleRowsAsync());

        await scope.ServiceProvider.GetRequiredService<IUserRepository>().EnsureRolesAsync(GeekRoles.Names);

        Assert.Equal([("admin", "ADMIN"), ("operator", "OPERATOR")], await RoleRowsAsync());
    }

    [DockerFact]
    public async Task Accounts_are_listed_by_email_and_every_role_is_read_in_one_query()
    {
        using var scope = await ReadyAsync();
        var repository = scope.ServiceProvider.GetRequiredService<IUserRepository>();
        var token = Guid.NewGuid().ToString("N");
        var later = await AccountAsync(scope, $"zz-{token}@integration.test");
        var earlier = await AccountAsync(scope, $"aa-{token}@integration.test");
        await repository.AddToRoleAsync(later.Id, "OPERATOR");

        var listed = (await repository.ListUsersAsync()).Where(u => u.Email!.Contains(token, StringComparison.Ordinal)).ToList();
        var roles = await repository.GetAllUserRolesAsync();

        Assert.Equal([earlier.Id, later.Id], listed.Select(u => u.Id));
        Assert.True(listed[0].EmailConfirmed);
        Assert.Contains(new UserRoleRow(later.Id, "operator"), roles);
        Assert.DoesNotContain(roles, row => row.UserId == earlier.Id);
        Assert.True(await repository.RoleExistsAsync("OPERATOR"));
        Assert.True(await repository.RoleExistsAsync("SUPERUSER"));
        Assert.False(await repository.RoleExistsAsync("NONEXISTENT_ROLE"));
    }

    [DockerFact]
    public async Task Giving_a_role_that_has_no_row_throws_instead_of_doing_nothing()
    {
        using var scope = await ReadyAsync();
        var account = await AccountAsync(scope, $"user-{Guid.NewGuid():N}@integration.test");
        var repository = scope.ServiceProvider.GetRequiredService<IUserRepository>();

        await Assert.ThrowsAsync<InvalidOperationException>(() => repository.AddToRoleAsync(account.Id, "NONEXISTENT_ROLE"));
        Assert.Empty(await repository.GetRolesAsync(account.Id));
    }

    [DockerFact]
    public async Task The_command_grants_once_then_says_it_already_had_it_and_refuses_what_is_not_there()
    {
        using var scope = await ReadyAsync();
        var email = $"jeff-{Guid.NewGuid():N}@integration.test";
        var account = await AccountAsync(scope, email);
        var configuration = factory.Services.GetRequiredService<IConfiguration>();
        var output = new StringWriter();

        Assert.Equal(0, await GrantRoleCommand.RunAsync(["grant-role", email.ToUpperInvariant(), "operator"], configuration, output));
        Assert.Equal(0, await GrantRoleCommand.RunAsync(["grant-role", email, "operator"], configuration, output));
        Assert.Equal(1, await GrantRoleCommand.RunAsync(["grant-role", "nobody@integration.test", "operator"], configuration, output));
        Assert.Equal(1, await GrantRoleCommand.RunAsync(["grant-role", email, "nonexistent-role"], configuration, output));

        Assert.Equal(
        [
            $"Granted: {email.ToUpperInvariant()} now has operator.",
            $"Already had it: {email} has operator.",
            "No account with that email: nobody@integration.test. Nothing was changed.",
            "No such role: nonexistent-role. The roles are admin, superuser, operator, geek-pos.admin. Nothing was changed.",
        ], output.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal([GeekRoles.Operator], await scope.ServiceProvider.GetRequiredService<IUserRepository>().GetRolesAsync(account.Id));
    }

    [DockerFact]
    public async Task The_accounts_page_sends_someone_not_signed_in_to_sign_in()
    {
        await ServerReadiness.WaitUntilReadyAsync(factory.CreateClient());
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var response = await client.GetAsync("/Admin/Users");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("/Account/Login?ReturnUrl=%2FAdmin%2FUsers", response.Headers.Location!.ToString(), StringComparison.Ordinal);
    }
}
