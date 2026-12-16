namespace GeekOAuth.Abstractions.Security;

/// <summary>
/// Geek-Cater's roles: four staff roles and Client. A business grants each per person (<see cref="Models.BusinessMember"/>); GeekAPI checks the one a route needs
/// against that person's membership of the business named in X-Catering-Business. <see cref="Admin"/> may do everything the others may.
/// </summary>
public static class CateringScopes
{
    public const string Admin = "catering.admin";
    public const string Sales = "catering.sales";
    public const string Kitchen = "catering.kitchen";
    public const string Driver = "catering.driver";

    /// <summary>
    /// A client of the business: someone who orders from it and signs in to see their own account. Geek-Cater grants and removes it (GeekAPI
    /// links the person to the account); the staff Members page leaves it alone.
    /// </summary>
    public const string Client = "catering.client";

    /// <summary>Predefined sandboxed Demonstration role scoped strictly to the Demo caterer portal.</summary>
    public const string Demo = "catering.demo";

    public static IReadOnlyList<string> Staff { get; } = [Admin, Sales, Kitchen, Driver];

    public static IReadOnlyList<string> All { get; } = [Admin, Sales, Kitchen, Driver, Client, Demo];

    public static bool IsStaff(string scope) => Staff.Contains(scope, StringComparer.Ordinal);

    public static bool IsKnown(string scope) => All.Contains(scope, StringComparer.Ordinal);

    public static string Label(string scope) => scope switch
    {
        Admin => "Portal Admin",
        Sales => "Sales",
        Kitchen => "Kitchen",
        Driver => "Driver",
        Client => "Client User",
        Demo => "Demonstration",
        _ => scope,
    };

    public static string Describe(string scope) => scope switch
    {
        Admin => "Full control over this caterer portal, branding, staff, settings, suppliers, and billing.",
        Sales => "Manage quotes, jobs, customer accounts, and client sign-ins.",
        Kitchen => "Use kitchen production boards, recipes, HACCP logs, and read-only jobs.",
        Driver => "View delivery stops and record delivery proof and temperatures.",
        Client => "Order online and review company orders and proposals.",
        Demo => "Explore the sandboxed demonstration portal.",
        _ => scope,
    };
}
