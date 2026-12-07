using GeekOAuth.Abstractions.Repositories;
using GeekOAuth.Abstractions.Security;
using GeekOAuth.Infrastructure.DependencyInjection;
using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Server.Infrastructure;

/// <summary>
/// <c>dotnet GeekOAuth.Server.dll grant-role &lt;email&gt; &lt;role&gt;</c>: gives a role to an account and exits, without starting
/// the web host. It is how the first admin is made, since until there is one nobody can open /Admin/Users. It reads the same
/// DATABASE_URL as the app, makes the role rows if they are missing, prints one line and exits 0 (granted, or already had it) or 1.
/// </summary>
public static class GrantRoleCommand
{
    public const string Name = "grant-role";

    public enum Outcome { Granted, AlreadyHad, NoAccount, NoSuchRole }

    private static readonly UpperInvariantLookupNormalizer Normalizer = new();

    public static bool IsRequested(string[] args) => args.Length > 0 && args[0] == Name;

    /// <summary>The command as Program runs it: DATABASE_URL from <paramref name="configuration"/>.</summary>
    public static async Task<int> RunAsync(string[] args, IConfiguration configuration, TextWriter output)
    {
        if (!TryReadArguments(args, output, out _, out _)) return 1;

        var databaseUrl = configuration["DATABASE_URL"];
        if (string.IsNullOrWhiteSpace(databaseUrl))
        {
            output.WriteLine("DATABASE_URL is not set, so there is no database to change.");
            return 1;
        }

        try
        {
            await using var dataSource = DatabaseConnection.CreateDataSource(databaseUrl);
            await using var services = new ServiceCollection()
                .AddSingleton(configuration)
                .AddGeekOAuthInfrastructure(dataSource)
                .BuildServiceProvider();
            await using var scope = services.CreateAsyncScope();
            return await RunAsync(args, scope.ServiceProvider.GetRequiredService<IUserRepository>(), output);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // The message names what failed (a host that did not answer, a missing table); it never carries the password.
            output.WriteLine($"Nothing was changed: {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }

    /// <summary>The command against <paramref name="users"/>: one line on <paramref name="output"/>, and the exit code.</summary>
    public static async Task<int> RunAsync(string[] args, IUserRepository users, TextWriter output)
    {
        if (!TryReadArguments(args, output, out var email, out var role)) return 1;

        var outcome = await GrantAsync(users, email, role);
        output.WriteLine(outcome switch
        {
            Outcome.Granted => $"Granted: {email} now has {role}.",
            Outcome.AlreadyHad => $"Already had it: {email} has {role}.",
            Outcome.NoAccount => $"No account with that email: {email}. Nothing was changed.",
            _ => $"No such role: {role}. The roles are {string.Join(", ", GeekRoles.Names)}. Nothing was changed.",
        });
        return outcome is Outcome.Granted or Outcome.AlreadyHad ? 0 : 1;
    }

    public static async Task<Outcome> GrantAsync(IUserRepository users, string email, string role)
    {
        await users.EnsureRolesAsync(GeekRoles.Names);

        var normalizedRole = Normalizer.NormalizeName(role.Trim());
        if (!await users.RoleExistsAsync(normalizedRole)) return Outcome.NoSuchRole;

        var user = await users.FindByEmailAsync(Normalizer.NormalizeEmail(email.Trim()));
        if (user is null) return Outcome.NoAccount;

        if (await users.IsInRoleAsync(user.Id, normalizedRole)) return Outcome.AlreadyHad;

        await users.AddToRoleAsync(user.Id, normalizedRole);
        return Outcome.Granted;
    }

    private static bool TryReadArguments(string[] args, TextWriter output, out string email, out string role)
    {
        email = role = string.Empty;
        if (args.Length != 3 || string.IsNullOrWhiteSpace(args[1]) || string.IsNullOrWhiteSpace(args[2]))
        {
            output.WriteLine($"Usage: {Name} <email> <role>   (roles: {string.Join(", ", GeekRoles.Names)})");
            return false;
        }

        email = args[1].Trim();
        role = args[2].Trim();
        return true;
    }
}
