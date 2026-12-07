namespace GeekOAuth.Abstractions.Models;

/// <summary>One stored two-factor secret: an account's AuthenticatorKey, or its RecoveryCodes joined with ';'.</summary>
public sealed record TwoFactorSecretRow(string UserId, string Name, string Value);
