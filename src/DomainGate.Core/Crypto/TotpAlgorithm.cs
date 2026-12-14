using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;

namespace DomainGate.Core.Crypto;

/// <summary>
/// RFC 6238 TOTP verifier with constant-time comparison and strict monotonic anti-replay tracking.
/// </summary>
public sealed class TotpAlgorithm : ITotpAlgorithm
{
    public byte[] GenerateSecret(int byteLength = 20)
    {
        if (byteLength < 20 || byteLength > 64)
            throw new ArgumentOutOfRangeException(nameof(byteLength), "TOTP secret length must be between 20 and 64 bytes.");

        return RandomNumberGenerator.GetBytes(byteLength);
    }

    public string EncodeBase32(ReadOnlySpan<byte> bytes) => Base32Encoder.Encode(bytes);

    public byte[] DecodeBase32(string base32) => Base32Encoder.Decode(base32);

    public string ComputeCode(ReadOnlySpan<byte> secret, long timeStep, int digits = 6, string algorithm = "SHA1")
    {
        if (digits is < 6 or > 8)
            throw new ArgumentOutOfRangeException(nameof(digits));

        Span<byte> counterBytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counterBytes, timeStep);

        Span<byte> hash = stackalloc byte[64];
        int hashLength = algorithm.ToUpperInvariant() switch
        {
            "SHA1" => HMACSHA1.HashData(secret, counterBytes, hash),
            "SHA256" => HMACSHA256.HashData(secret, counterBytes, hash),
            "SHA512" => HMACSHA512.HashData(secret, counterBytes, hash),
            _ => throw new NotSupportedException($"Unsupported TOTP hash algorithm: {algorithm}")
        };

        try
        {
            int offset = hash[hashLength - 1] & 0x0F;
            int binaryCode =
                ((hash[offset] & 0x7F) << 24) |
                ((hash[offset + 1] & 0xFF) << 16) |
                ((hash[offset + 2] & 0xFF) << 8) |
                (hash[offset + 3] & 0xFF);

            int modulo = digits switch
            {
                6 => 1_000_000,
                7 => 10_000_000,
                8 => 100_000_000,
                _ => 1_000_000
            };

            return (binaryCode % modulo).ToString().PadLeft(digits, '0');
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(counterBytes);
        }
    }

    public bool TryVerify(
        ReadOnlySpan<byte> secret,
        string code,
        DateTimeOffset utcNow,
        long lastUsedTimeStep,
        out long matchedTimeStep,
        int digits = 6,
        int periodSeconds = 30,
        int allowedDriftSteps = 1,
        string algorithm = "SHA1")
    {
        matchedTimeStep = -1;
        if (string.IsNullOrWhiteSpace(code))
            return false;

        var normalized = code.Trim().Replace(" ", "").Replace("-", "");
        if (normalized.Length != digits)
            return false;

        foreach (char c in normalized)
        {
            if (c is < '0' or > '9')
                return false;
        }

        byte[] candidateBytes = Encoding.ASCII.GetBytes(normalized);
        long currentStep = utcNow.ToUnixTimeSeconds() / periodSeconds;
        bool matched = false;
        long foundStep = -1;

        // Evaluate the full drift window uniformly without early-exit timing leaks.
        for (int offset = -allowedDriftSteps; offset <= allowedDriftSteps; offset++)
        {
            long step = currentStep + offset;
            string expected = ComputeCode(secret, step, digits, algorithm);
            byte[] expectedBytes = Encoding.ASCII.GetBytes(expected);

            bool eq = CryptographicOperations.FixedTimeEquals(candidateBytes, expectedBytes);
            CryptographicOperations.ZeroMemory(expectedBytes);

            if (eq && step > lastUsedTimeStep)
            {
                matched = true;
                foundStep = step;
            }
        }

        CryptographicOperations.ZeroMemory(candidateBytes);
        matchedTimeStep = foundStep;
        return matched;
    }
}
