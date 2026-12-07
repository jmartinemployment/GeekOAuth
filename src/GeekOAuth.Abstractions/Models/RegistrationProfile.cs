namespace GeekOAuth.Abstractions.Models;

/// <summary>Who is registering, as the sign-up form asks: first name, last name and phone required, company optional.</summary>
public sealed record RegistrationProfile(string FirstName, string LastName, string PhoneE164, string? Company);
