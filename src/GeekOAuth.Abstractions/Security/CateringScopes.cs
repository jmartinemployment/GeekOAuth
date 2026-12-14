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

    public static IReadOnlyList<string> Staff { get; } = [Admin, Sales, Kitchen, Driver];

    public static IReadOnlyList<string> All { get; } = [Admin, Sales, Kitchen, Driver, Client];

    public static bool IsStaff(string scope) => Staff.Contains(scope, StringComparer.Ordinal);

    public static bool IsKnown(string scope) => All.Contains(scope, StringComparer.Ordinal);
}
