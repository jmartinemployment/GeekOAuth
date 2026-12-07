namespace GeekOAuth.Abstractions.Security;

/// <summary>
/// The roles this authority hands out. Each is a capability the code checks by name, never a list of people: who holds one is
/// decided on the admin screen (/Admin/Users), and an app reads it from the token's <c>role</c> claim when it asks for the
/// <c>roles</c> scope. The rows in asp_net_roles are made at every start, so a name here always exists there.
/// </summary>
public static class GeekRoles
{
    /// <summary>Opens /Admin/Users and gives or takes away roles.</summary>
    public const string Admin = "admin";

    /// <summary>
    /// Sees Jeff's Content Creator projects and long pages in Geek-Social-v2, and the clients with no owner in Content Creator.
    /// GeekAPI checks this name in the token, so renaming it breaks GeekAPI.
    /// </summary>
    public const string Operator = "operator";

    public static IReadOnlyList<GeekRole> All { get; } =
    [
        new(Admin, "Opens this page and gives or takes away roles."),
        new(Operator, "Sees Jeff's Content Creator projects and long pages in Geek-Social-v2, and the clients with no owner in Content Creator."),
    ];

    public static IReadOnlyList<string> Names { get; } = [.. All.Select(role => role.Name)];
}

/// <summary>One role: the name the code checks and a line saying what it lets its holder do.</summary>
public sealed record GeekRole(string Name, string Description);
