namespace GeekOAuth.Abstractions.Security;

/// <summary>
/// Geek-Cater's four roles. A business grants each per person (<see cref="Models.BusinessMember"/>); GeekAPI checks the one a route needs
/// against that person's membership of the business named in X-Catering-Business. <see cref="Admin"/> may do everything the others may.
/// </summary>
public static class CateringScopes
{
    public const string Admin = "catering.admin";
    public const string Sales = "catering.sales";
    public const string Kitchen = "catering.kitchen";
    public const string Driver = "catering.driver";

    public static IReadOnlyList<string> All { get; } = [Admin, Sales, Kitchen, Driver];

    public static bool IsKnown(string scope) => All.Contains(scope, StringComparer.Ordinal);
}
