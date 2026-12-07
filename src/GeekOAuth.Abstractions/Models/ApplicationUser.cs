using Microsoft.AspNetCore.Identity;

namespace GeekOAuth.Abstractions.Models;

public class ApplicationUser : IdentityUser
{
    public string? DisplayName { get; set; }
    public string? Tenant { get; set; }

    /// <summary>Asked at registration. The phone is IdentityUser.PhoneNumber, unconfirmed until a texted code confirms it.</summary>
    public string? FirstName { get; set; }
    public string? LastName { get; set; }
    public string? Company { get; set; }
}
