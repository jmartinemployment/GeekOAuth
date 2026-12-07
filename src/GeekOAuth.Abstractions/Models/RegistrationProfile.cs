namespace GeekOAuth.Abstractions.Models;

/// <summary>Who is registering, as the sign-up form asks: first and last name, both required.</summary>
public sealed record RegistrationProfile(string FirstName, string LastName);
