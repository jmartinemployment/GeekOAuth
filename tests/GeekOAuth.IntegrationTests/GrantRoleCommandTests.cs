using GeekOAuth.Abstractions.Security;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Server.Infrastructure;
using Microsoft.Extensions.Configuration;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: `grant-role <email> <role>` over users and roles held in memory. RolesDatabaseTests runs it against PostgreSQL.
public sealed class GrantRoleCommandTests
{
    private static async Task<(int Code, string Line)> RunAsync(TestAccounts accounts, params string[] args)
    {
        var output = new StringWriter();
        var code = await GrantRoleCommand.RunAsync(args, accounts.Repository, output);
        return (code, output.ToString().TrimEnd());
    }

    [Fact]
    public async Task It_grants_the_role_to_the_account_with_that_email_whatever_its_case()
    {
        var accounts = new TestAccounts();
        var jeff = await accounts.AddUserAsync("jeff@test.local");

        var (code, line) = await RunAsync(accounts, "grant-role", "Jeff@Test.Local", "admin");

        Assert.Equal(0, code);
        Assert.Equal("Granted: Jeff@Test.Local now has admin.", line);
        Assert.True(await accounts.Users.IsInRoleAsync(jeff, GeekRoles.Admin));
    }

    [Fact]
    public async Task Run_again_it_says_the_account_already_had_it_and_succeeds()
    {
        var accounts = new TestAccounts();
        var jeff = await accounts.AddUserAsync("jeff@test.local");
        await RunAsync(accounts, "grant-role", "jeff@test.local", "operator");

        var (code, line) = await RunAsync(accounts, "grant-role", "jeff@test.local", "operator");

        Assert.Equal(0, code);
        Assert.Equal("Already had it: jeff@test.local has operator.", line);
        Assert.Equal([GeekRoles.Operator], await accounts.Users.GetRolesAsync(jeff));
    }

    [Fact]
    public async Task An_email_with_no_account_is_refused()
    {
        var accounts = new TestAccounts();
        await accounts.AddUserAsync("jeff@test.local");

        var (code, line) = await RunAsync(accounts, "grant-role", "nobody@test.local", "admin");

        Assert.Equal(1, code);
        Assert.Equal("No account with that email: nobody@test.local. Nothing was changed.", line);
        Assert.Empty(await accounts.Users.GetUsersInRoleAsync(GeekRoles.Admin));
    }

    [Fact]
    public async Task A_role_that_does_not_exist_is_refused()
    {
        var accounts = new TestAccounts();
        var jeff = await accounts.AddUserAsync("jeff@test.local");

        var (code, line) = await RunAsync(accounts, "grant-role", "jeff@test.local", "nonexistent-role");

        Assert.Equal(1, code);
        Assert.Equal("No such role: nonexistent-role. The roles are admin, superuser, operator, geek-pos.admin. Nothing was changed.", line);
        Assert.Empty(await accounts.Users.GetRolesAsync(jeff));
    }

    [Fact]
    public async Task It_makes_the_role_rows_first_so_it_works_on_a_database_that_has_none()
    {
        var accounts = new TestAccounts();
        await accounts.AddUserAsync("jeff@test.local");
        Assert.False(await accounts.Repository.RoleExistsAsync("ADMIN"));

        await RunAsync(accounts, "grant-role", "nobody@test.local", "admin");

        Assert.True(await accounts.Repository.RoleExistsAsync("ADMIN"));
        Assert.True(await accounts.Repository.RoleExistsAsync("OPERATOR"));
    }

    [Theory]
    [InlineData]
    [InlineData("grant-role")]
    [InlineData("grant-role", "jeff@test.local")]
    [InlineData("grant-role", "jeff@test.local", " ")]
    [InlineData("grant-role", "jeff@test.local", "admin", "extra")]
    public async Task Wrong_arguments_print_the_usage_and_touch_nothing(params string[] args)
    {
        var accounts = new TestAccounts();

        var (code, line) = await RunAsync(accounts, args);

        Assert.Equal(1, code);
        Assert.Equal("Usage: grant-role <email> <role>   (roles: admin, superuser, operator, geek-pos.admin)", line);
        Assert.False(await accounts.Repository.RoleExistsAsync("ADMIN"));
    }

    [Fact]
    public async Task Without_DATABASE_URL_it_says_so_and_fails()
    {
        var output = new StringWriter();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>()).Build();

        var code = await GrantRoleCommand.RunAsync(["grant-role", "jeff@test.local", "admin"], configuration, output);

        Assert.Equal(1, code);
        Assert.Equal("DATABASE_URL is not set, so there is no database to change.", output.ToString().TrimEnd());
    }

    [Fact]
    public void Program_runs_the_command_and_returns_its_exit_code_without_building_the_web_host()
    {
        // Wrong arguments, so this never reads DATABASE_URL from the machine running the tests. Building the host would need
        // DATABASE_URL and ISSUER_URL and throw; the usage line and exit code 1 show it was never built.
        Assert.True(GrantRoleCommand.IsRequested(["grant-role"]));
        Assert.False(GrantRoleCommand.IsRequested([]));
        Assert.False(GrantRoleCommand.IsRequested(["--urls", "http://localhost:5000"]));

        // The assembly's entry point is the compiler's synchronous Main, which waits for the async top-level statements.
        var main = typeof(Program).Assembly.EntryPoint!;
        var exitCode = (int)main.Invoke(null, [new[] { "grant-role" }])!;

        Assert.Equal(1, exitCode);
    }
}
