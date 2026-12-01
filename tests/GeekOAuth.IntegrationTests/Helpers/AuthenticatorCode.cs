using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace GeekOAuth.IntegrationTests.Helpers;

/// <summary>What an authenticator app would show now for a key, as RFC 6238 defines it.</summary>
internal static class AuthenticatorCode
{
    public static string Now(string sharedKey)
    {
        Span<byte> step = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(step, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        // RFC 6238 defines the code over HMAC-SHA1, and so does every authenticator app.
        var hash = HMACSHA1.HashData(FromBase32(sharedKey), step);
        var value = BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(hash[^1] & 0x0F)) & int.MaxValue;
        return (value % 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
    }

    private static byte[] FromBase32(string text)
    {
        var bytes = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var c in text.Where(c => c != ' ').Select(char.ToUpperInvariant))
        {
            buffer = (buffer << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(c, StringComparison.Ordinal);
            bits += 5;
            if (bits < 8) continue;
            bits -= 8;
            bytes.Add((byte)(buffer >> bits));
            buffer &= (1 << bits) - 1;
        }

        return [.. bytes];
    }
}
