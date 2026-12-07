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
/// <para>
/// Every value written names the key that wrote it (<c>enc:v2:&lt;key id&gt;:</c>, <c>h2:&lt;key id&gt;:</c>); the key id is a
/// fingerprint of a derived subkey, never key material. To rotate, set the new key as <c>TWO_FACTOR_ENCRYPTION_KEY</c>
/// and the old one as <c>TWO_FACTOR_ENCRYPTION_KEY_PREVIOUS</c>: values under either key are read, authenticator keys
/// are re-encrypted under the new one as they are read, and the previous key can go once no recovery code hashed under
/// it remains. Values written before key ids existed (<c>enc:v1:</c>, <c>h1:</c>) are tried under both keys.
/// </para>
/// </summary>
public sealed class TwoFactorSecretProtector : ITwoFactorSecretProtector
{
    public const string ConfigurationKey = "TWO_FACTOR_ENCRYPTION_KEY";
    public const string PreviousConfigurationKey = "TWO_FACTOR_ENCRYPTION_KEY_PREVIOUS";

    private const string LegacyKeyPrefix = "enc:v1:";
    private const string KeyPrefix = "enc:v2:";
    private const string LegacyHashPrefix = "h1:";
    private const string HashPrefix = "h2:";
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly KeySet _current;
    private readonly KeySet? _previous;

    public TwoFactorSecretProtector(IConfiguration configuration)
    {
        _current = KeySet.From(configuration[ConfigurationKey], ConfigurationKey, required: true)!;
        _previous = KeySet.From(configuration[PreviousConfigurationKey], PreviousConfigurationKey, required: false);
        if (_previous is not null && _previous.Id == _current.Id)
            throw new InvalidOperationException($"{PreviousConfigurationKey} is the same key as {ConfigurationKey}: remove it, or set it to the old key.");
    }

    /// <summary>The fingerprint of the configured key, as written into each value it protects.</summary>
    public string CurrentKeyId => _current.Id;

    public bool IsProtectedKey(string stored) =>
        stored.StartsWith(KeyPrefix, StringComparison.Ordinal) || stored.StartsWith(LegacyKeyPrefix, StringComparison.Ordinal);

    public bool IsUnderCurrentKey(string stored) => stored.StartsWith($"{KeyPrefix}{_current.Id}:", StringComparison.Ordinal);

    public string ProtectKey(string userId, string key)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var plaintext = Encoding.UTF8.GetBytes(key);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using var aes = new AesGcm(_current.EncryptionKey, TagSize);
        aes.Encrypt(nonce, plaintext, cipher, tag, Encoding.UTF8.GetBytes(userId));

        var blob = new byte[NonceSize + TagSize + cipher.Length];
        nonce.CopyTo(blob, 0);
        tag.CopyTo(blob, NonceSize);
        cipher.CopyTo(blob, NonceSize + TagSize);
        return $"{KeyPrefix}{_current.Id}:{Convert.ToBase64String(blob)}";
    }

    public string UnprotectKey(string userId, string stored)
    {
        if (stored.StartsWith(KeyPrefix, StringComparison.Ordinal))
        {
            var rest = stored[KeyPrefix.Length..];
            var colon = rest.IndexOf(':');
            if (colon <= 0) throw new CryptographicException("The stored authenticator key has no key id.");
            var keyId = rest[..colon];
            var keys = KeyById(keyId)
                ?? throw new CryptographicException(
                    $"The stored authenticator key was written with key {keyId}, which is neither {ConfigurationKey} nor {PreviousConfigurationKey}.");
            return Decrypt(keys, userId, rest[(colon + 1)..]);
        }

        if (stored.StartsWith(LegacyKeyPrefix, StringComparison.Ordinal))
        {
            var body = stored[LegacyKeyPrefix.Length..];
            try
            {
                return Decrypt(_current, userId, body);
            }
            catch (CryptographicException) when (_previous is not null)
            {
                return Decrypt(_previous, userId, body);
            }
        }

        throw new CryptographicException("The stored authenticator key does not carry the encryption prefix.");
    }

    public bool IsHashedRecoveryCode(string stored) =>
        stored.StartsWith(HashPrefix, StringComparison.Ordinal) || stored.StartsWith(LegacyHashPrefix, StringComparison.Ordinal);

    public string HashRecoveryCode(string code) => $"{HashPrefix}{_current.Id}:{Hmac(_current, code)}";

    public bool MatchesRecoveryCode(string stored, string code)
    {
        if (stored.StartsWith(HashPrefix, StringComparison.Ordinal))
        {
            var rest = stored[HashPrefix.Length..];
            var colon = rest.IndexOf(':');
            var keys = colon > 0 ? KeyById(rest[..colon]) : null;
            return keys is not null && SameText(rest[(colon + 1)..], Hmac(keys, code));
        }

        if (stored.StartsWith(LegacyHashPrefix, StringComparison.Ordinal))
        {
            var hash = stored[LegacyHashPrefix.Length..];
            var matchesCurrent = SameText(hash, Hmac(_current, code));
            var matchesPrevious = _previous is not null && SameText(hash, Hmac(_previous, code));
            return matchesCurrent | matchesPrevious;
        }

        return SameText(stored, code);
    }

    private KeySet? KeyById(string id) =>
        id == _current.Id ? _current : _previous is not null && id == _previous.Id ? _previous : null;

    private static string Decrypt(KeySet keys, string userId, string base64)
    {
        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(base64);
        }
        catch (FormatException ex)
        {
            throw new CryptographicException("The stored authenticator key is not base64.", ex);
        }

        if (blob.Length < NonceSize + TagSize)
            throw new CryptographicException("The stored authenticator key is truncated.");

        var nonce = blob.AsSpan(0, NonceSize);
        var tag = blob.AsSpan(NonceSize, TagSize);
        var cipher = blob.AsSpan(NonceSize + TagSize);
        var plaintext = new byte[cipher.Length];

        using var aes = new AesGcm(keys.EncryptionKey, TagSize);
        aes.Decrypt(nonce, cipher, tag, plaintext, Encoding.UTF8.GetBytes(userId));
        return Encoding.UTF8.GetString(plaintext);
    }

    private static string Hmac(KeySet keys, string code) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(keys.RecoveryCodeKey, Encoding.UTF8.GetBytes(code)));

    private static bool SameText(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    private sealed record KeySet(string Id, byte[] EncryptionKey, byte[] RecoveryCodeKey)
    {
        public static KeySet? From(string? raw, string variable, bool required)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                if (!required) return null;
                throw new InvalidOperationException(
                    $"{variable} is required: 32 random bytes, base64 (generate with `openssl rand -base64 32`).");
            }

            byte[] master;
            try
            {
                master = Convert.FromBase64String(raw.Trim());
            }
            catch (FormatException ex)
            {
                throw new InvalidOperationException($"{variable} is not valid base64.", ex);
            }

            if (master.Length != 32)
                throw new InvalidOperationException($"{variable} must decode to exactly 32 bytes but decodes to {master.Length}.");

            var fingerprint = HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, info: Encoding.UTF8.GetBytes("geekoauth/2fa/key-id"));
            return new KeySet(
                Convert.ToHexStringLower(SHA256.HashData(fingerprint))[..8],
                HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, info: Encoding.UTF8.GetBytes("geekoauth/2fa/authenticator-key")),
                HKDF.DeriveKey(HashAlgorithmName.SHA256, master, 32, info: Encoding.UTF8.GetBytes("geekoauth/2fa/recovery-code")));
        }
    }
}
