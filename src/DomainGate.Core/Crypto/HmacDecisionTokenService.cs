using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;

namespace DomainGate.Core.Crypto;

/// <summary>
/// Issues short-lived (90s) HMAC-SHA256 bound decision tokens returned to the Credential Provider on MFA approval.
/// </summary>
public sealed class HmacDecisionTokenService : IDecisionTokenService
{
    private readonly byte[] _signingKey;
    private readonly TimeSpan _lifetime;

    public HmacDecisionTokenService(byte[] signingKey, TimeSpan? lifetime = null)
    {
        if (signingKey is null || signingKey.Length < 32)
            throw new ArgumentException("Decision token signing key must be at least 32 bytes.", nameof(signingKey));

        _signingKey = (byte[])signingKey.Clone();
        _lifetime = lifetime ?? TimeSpan.FromSeconds(90);
    }

    public (string Token, DateTimeOffset ExpiresUtc) IssueDecisionToken(
        string domain,
        string username,
        string machineName,
        LogonScenario scenario,
        MfaFactorType factor)
    {
        var expires = DateTimeOffset.UtcNow.Add(_lifetime);
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        var claims = $"{domain.Trim().ToUpperInvariant()}|{username.Trim().ToLowerInvariant()}|{machineName.Trim().ToUpperInvariant()}|{(int)scenario}|{(int)factor}|{expires.ToUnixTimeSeconds()}|{nonce}";
        var claimsB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(claims));
        var mac = HMACSHA256.HashData(_signingKey, Encoding.ASCII.GetBytes(claimsB64));
        var token = $"dg1.{claimsB64}.{Base64UrlEncode(mac)}";
        return (token, expires);
    }

    public bool ValidateDecisionToken(string token, string domain, string username, string machineName)
    {
        if (string.IsNullOrWhiteSpace(token))
            return false;

        var parts = token.Split('.');
        if (parts.Length != 3 || parts[0] != "dg1")
            return false;

        byte[] providedMac;
        try
        {
            providedMac = Base64UrlDecode(parts[2]);
        }
        catch (FormatException)
        {
            return false;
        }

        byte[] expectedMac = HMACSHA256.HashData(_signingKey, Encoding.ASCII.GetBytes(parts[1]));
        if (!CryptographicOperations.FixedTimeEquals(providedMac, expectedMac))
            return false;

        string claims;
        try
        {
            claims = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));
        }
        catch (FormatException)
        {
            return false;
        }

        var fields = claims.Split('|');
        if (fields.Length != 7 || !long.TryParse(fields[5], out long expUnix))
            return false;

        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() > expUnix)
            return false;

        return fields[0].Equals(domain.Trim(), StringComparison.OrdinalIgnoreCase)
            && fields[1].Equals(username.Trim(), StringComparison.OrdinalIgnoreCase)
            && fields[2].Equals(machineName.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
