namespace GeekOAuth.Abstractions.Security;

/// <summary>
/// Protects the two-factor material stored in <c>asp_net_user_tokens</c>: the authenticator key is
/// encrypted, and recovery codes are stored only as keyed hashes.
/// </summary>
public interface ITwoFactorSecretProtector
{
    /// <summary>True when <paramref name="stored"/> carries the encryption prefix; anything else is a legacy plaintext key.</summary>
    bool IsProtectedKey(string stored);

    /// <summary>True when <paramref name="stored"/> was encrypted with the configured key; anything else is re-encrypted when read.</summary>
    bool IsUnderCurrentKey(string stored);

    /// <summary>Encrypts <paramref name="key"/>, binding the ciphertext to <paramref name="userId"/> so it cannot be moved to another account.</summary>
    string ProtectKey(string userId, string key);

    /// <summary>Decrypts a value from <see cref="ProtectKey"/>. Throws when it was tampered with, belongs to another user, or the key changed.</summary>
    string UnprotectKey(string userId, string stored);

    /// <summary>True when <paramref name="stored"/> carries the hash prefix; anything else is a legacy plaintext code.</summary>
    bool IsHashedRecoveryCode(string stored);

    string HashRecoveryCode(string code);

    /// <summary>Constant-time comparison of a stored entry (hashed, or legacy plaintext) against a submitted code.</summary>
    bool MatchesRecoveryCode(string stored, string code);
}
