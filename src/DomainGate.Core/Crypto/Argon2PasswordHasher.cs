using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;
using Konscious.Security.Cryptography;

namespace DomainGate.Core.Crypto;

/// <summary>
/// Argon2id password/secret hasher (m=32 MiB, t=2, p=1) stored in PHC string format.
/// </summary>
public sealed class Argon2PasswordHasher : IPasswordHasher
{
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    private const int MemoryKiB = 32768; // 32 MiB (CodeGuard recommended: 19-46 MiB)
    private const int Iterations = 2;
    private const int Parallelism = 1;

    public string Hash(string secret)
    {
        ArgumentNullException.ThrowIfNull(secret);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] input = Encoding.UTF8.GetBytes(secret);
        try
        {
            byte[] digest = ComputeArgon2id(input, salt, MemoryKiB, Iterations, Parallelism, HashBytes);
            try
            {
                return $"$argon2id$v=19$m={MemoryKiB},t={Iterations},p={Parallelism}${Convert.ToBase64String(salt)}${Convert.ToBase64String(digest)}";
            }
            finally
            {
                CryptographicOperations.ZeroMemory(digest);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    public bool Verify(string secret, string encodedHash)
    {
        if (string.IsNullOrEmpty(secret) || string.IsNullOrWhiteSpace(encodedHash))
            return false;

        var parts = encodedHash.Split('$', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 5 || !parts[0].Equals("argon2id", StringComparison.Ordinal))
            return false;

        if (!TryParseParams(parts[2], out int memKiB, out int iterations, out int parallelism))
            return false;

        if (memKiB is < 8192 or > 262144 || iterations is < 1 or > 10 || parallelism is < 1 or > 8)
            return false;

        byte[] salt;
        byte[] expectedHash;
        try
        {
            salt = Convert.FromBase64String(parts[3]);
            expectedHash = Convert.FromBase64String(parts[4]);
        }
        catch (FormatException)
        {
            return false;
        }

        byte[] input = Encoding.UTF8.GetBytes(secret);
        try
        {
            byte[] computed = ComputeArgon2id(input, salt, memKiB, iterations, parallelism, expectedHash.Length);
            try
            {
                return CryptographicOperations.FixedTimeEquals(computed, expectedHash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(computed);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private static byte[] ComputeArgon2id(byte[] input, byte[] salt, int memKiB, int iterations, int parallelism, int length)
    {
        using var argon2 = new Argon2id(input)
        {
            Salt = salt,
            MemorySize = memKiB,
            Iterations = iterations,
            DegreeOfParallelism = parallelism
        };
        return argon2.GetBytes(length);
    }

    private static bool TryParseParams(string segment, out int m, out int t, out int p)
    {
        m = t = p = 0;
        foreach (var kv in segment.Split(','))
        {
            var pair = kv.Split('=');
            if (pair.Length != 2 || !int.TryParse(pair[1], out int val))
                return false;

            switch (pair[0])
            {
                case "m": m = val; break;
                case "t": t = val; break;
                case "p": p = val; break;
                default: return false;
            }
        }
        return m > 0 && t > 0 && p > 0;
    }
}
