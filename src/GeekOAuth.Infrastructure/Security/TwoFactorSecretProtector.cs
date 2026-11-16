using System.Security.Cryptography;
using System.Text;
using GeekOAuth.Abstractions.Security;
using Microsoft.Extensions.Configuration;

namespace GeekOAuth.Infrastructure.Security;

/// <summary>
/// AES-256-GCM for the authenticator key and HMAC-SHA-256 for recovery codes, both keyed from
/// <c>TWO_FACTOR_ENCRYPTION_KEY</c> (32 random bytes, base64) through separate HKDF subkeys.
/// Recovery codes are short, so they are HMACed rather than plainly hashed: a leaked database alone
/// cannot be brute-forced offline.
/// </summary>
public sealed class TwoFactorSecretProtector : ITwoFactorSecretProtector
{
    public const string ConfigurationKey = "TWO_FACTOR_ENCRYPTION_KEY";

    private const string KeyPrefix = "enc:v1:";
    private const string HashPrefix = "h1:";
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly byte[] _encryptionKey;
    private readonly byte[] _recoveryCodeKey;

    public TwoFactorSecretProtector(IConfiguration configuration)
    {
        var raw = configuration[ConfigurationKey];
        if (string.IsNullOrWhiteSpace(raw))
            throw new InvalidOperationException(
                $"{ConfigurationKey} is required: 32 random bytes, base64 (generate with `openssl rand -base64 32`).");

        byte[] master;
        try
        {
            master = Convert.FromBase64String(raw.Trim());
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException($"{ConfigurationKey} is not valid base64.", ex);
        }

        if (master.Length != 32)
            throw new InvalidOperationException(
                $"{ConfigurationKey} must decode to exactly 32 bytes but decodes to {master.Length}.");

        _encryptionKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, info: Encoding.UTF8.GetBytes("geekoauth/2fa/authenticator-key"));
        _recoveryCodeKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, info: Encoding.UTF8.GetBytes("geekoauth/2fa/recovery-code"));
    }

    public bool IsProtectedKey(string stored) => stored.StartsWith(KeyPrefix, StringComparison.Ordinal);

    public string ProtectKey(string userId, string key)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var plaintext = Encoding.UTF8.GetBytes(key);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using var aes = new AesGcm(_encryptionKey, TagSize);
        aes.Encrypt(nonce, plaintext, cipher, tag, Encoding.UTF8.GetBytes(userId));

        var blob = new byte[NonceSize + TagSize + cipher.Length];
        nonce.CopyTo(blob, 0);
        tag.CopyTo(blob, NonceSize);
        cipher.CopyTo(blob, NonceSize + TagSize);
        return KeyPrefix + Convert.ToBase64String(blob);
    }

    public string UnprotectKey(string userId, string stored)
    {
        if (!IsProtectedKey(stored))
            throw new CryptographicException("The stored authenticator key does not carry the encryption prefix.");

        var blob = Convert.FromBase64String(stored[KeyPrefix.Length..]);
        if (blob.Length < NonceSize + TagSize)
            throw new CryptographicException("The stored authenticator key is truncated.");

        var nonce = blob.AsSpan(0, NonceSize);
        var tag = blob.AsSpan(NonceSize, TagSize);
        var cipher = blob.AsSpan(NonceSize + TagSize);
        var plaintext = new byte[cipher.Length];

        using var aes = new AesGcm(_encryptionKey, TagSize);
        aes.Decrypt(nonce, cipher, tag, plaintext, Encoding.UTF8.GetBytes(userId));
        return Encoding.UTF8.GetString(plaintext);
    }

    public bool IsHashedRecoveryCode(string stored) => stored.StartsWith(HashPrefix, StringComparison.Ordinal);

    public string HashRecoveryCode(string code) =>
        HashPrefix + Convert.ToHexStringLower(HMACSHA256.HashData(_recoveryCodeKey, Encoding.UTF8.GetBytes(code)));

    public bool MatchesRecoveryCode(string stored, string code)
    {
        var expected = IsHashedRecoveryCode(stored) ? HashRecoveryCode(code) : code;
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(stored), Encoding.UTF8.GetBytes(expected));
    }
}
