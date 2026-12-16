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

    /// <summary>Host-level platform superuser across Geek portals (including Geek-Cater /admin/portals and /Admin/Users).</summary>
    public const string SuperUser = "superuser";

    /// <summary>
    /// Sees Jeff's Content Creator projects and long pages in Geek-Social-v2, and the clients with no owner in Content Creator.
    /// GeekAPI checks this name in the token, so renaming it breaks GeekAPI.
    /// </summary>
    public const string Operator = "operator";

    /// <summary>Administers calling applications and platform settings in the Geek-POS console.</summary>
    public const string GeekPosAdmin = "geek-pos.admin";

    public static IReadOnlyList<GeekRole> All { get; } =
    [
        new(Admin, "Opens this page and gives or takes away roles."),
        new(SuperUser, "Host-level platform superuser across all Geek portals and user administration."),
        new(Operator, "Sees Jeff's Content Creator projects and long pages in Geek-Social-v2, and the clients with no owner in Content Creator."),
        new(GeekPosAdmin, "Administers calling applications and platform settings in the Geek-POS console."),
    ];

    public static IReadOnlyList<string> Names { get; } = [.. All.Select(role => role.Name)];
}

/// <summary>One role: the name the code checks and a line saying what it lets its holder do.</summary>
public sealed record GeekRole(string Name, string Description);
