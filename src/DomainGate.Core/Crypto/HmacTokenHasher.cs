using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;

namespace DomainGate.Core.Crypto;

/// <summary>
/// Fast, constant-time HMAC-SHA256 keyed hasher for high-entropy random tokens
/// (machine API keys and mobile device bearer tokens). Avoids exposing 32 MiB Argon2id
/// hashing to unauthenticated request bursts while binding stored hashes to the server master key.
/// </summary>
public sealed class HmacTokenHasher : ITokenHasher
{
    public const string Prefix = "hmac-sha256-v1$";
    private readonly byte[] _key;

    public HmacTokenHasher(ReadOnlySpan<byte> key)
    {
        if (key.Length < 32)
            throw new ArgumentException("Token hash key must be at least 32 bytes.", nameof(key));
        _key = key.ToArray();
    }

    public bool IsSupportedFormat(string? encodedHash) =>
        !string.IsNullOrEmpty(encodedHash) &&
        encodedHash.StartsWith(Prefix, StringComparison.Ordinal);

    public string Hash(string token)
    {
        if (string.IsNullOrEmpty(token))
            throw new ArgumentException("Token cannot be empty.", nameof(token));

        byte[] mac = HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(token));
        return Prefix + Convert.ToBase64String(mac);
    }

    public bool Verify(string token, string encodedHash)
    {
        if (string.IsNullOrEmpty(token) || !IsSupportedFormat(encodedHash))
            return false;

        byte[] stored;
        try
        {
            stored = Convert.FromBase64String(encodedHash[Prefix.Length..]);
        }
        catch (FormatException)
        {
            return false;
        }

        byte[] computed = HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(token));
        return stored.Length == computed.Length && CryptographicOperations.FixedTimeEquals(stored, computed);
    }
}
