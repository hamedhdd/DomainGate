using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;

namespace DomainGate.Core.Crypto;

/// <summary>
/// In-memory consumed nonce store for standalone Core unit tests (production uses EfConsumedTokenStore).
/// </summary>
public sealed class InMemoryConsumedTokenStore(TimeProvider? timeProvider = null) : IConsumedTokenStore
{
    private readonly ConcurrentDictionary<string, long> _consumed = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;

    public Task<bool> TryConsumeAsync(string nonce, DateTimeOffset expiresAtUtc, CancellationToken ct = default)
    {
        if (_consumed.Count >= 256)
        {
            long now = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
            foreach (var kv in _consumed)
            {
                if (kv.Value < now)
                    _consumed.TryRemove(kv.Key, out _);
            }
        }

        return Task.FromResult(_consumed.TryAdd(nonce, expiresAtUtc.ToUnixTimeSeconds()));
    }
}

/// <summary>
/// Issues short-lived (90s) HMAC-SHA256 decision tokens bound to (domain, username, machine, scenario)
/// and delegates single-use replay tracking to an injectable IConsumedTokenStore (DB-backed in Server for restart & HA safety).
/// </summary>
public sealed class HmacDecisionTokenService : IDecisionTokenService
{
    private readonly byte[] _signingKey;
    private readonly IConsumedTokenStore _consumedStore;
    private readonly TimeSpan _lifetime;
    private readonly TimeProvider _timeProvider;

    public HmacDecisionTokenService(
        byte[] signingKey,
        IConsumedTokenStore? consumedStore = null,
        TimeSpan? lifetime = null,
        TimeProvider? timeProvider = null)
    {
        if (signingKey is null || signingKey.Length < 32)
            throw new ArgumentException("Decision token signing key must be at least 32 bytes.", nameof(signingKey));

        _signingKey = (byte[])signingKey.Clone();
        _consumedStore = consumedStore ?? new InMemoryConsumedTokenStore(timeProvider);
        _lifetime = lifetime ?? TimeSpan.FromSeconds(90);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public (string Token, DateTimeOffset ExpiresUtc) IssueDecisionToken(
        string domain,
        string username,
        string machineName,
        LogonScenario scenario,
        MfaFactorType factor)
    {
        var expires = _timeProvider.GetUtcNow().Add(_lifetime);
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var claims = $"{domain.Trim().ToUpperInvariant()}|{username.Trim().ToLowerInvariant()}|{machineName.Trim().ToUpperInvariant()}|{(int)scenario}|{(int)factor}|{expires.ToUnixTimeSeconds()}|{nonce}";
        var claimsB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(claims));
        var mac = HMACSHA256.HashData(_signingKey, Encoding.ASCII.GetBytes(claimsB64));
        var token = $"dg1.{claimsB64}.{Base64UrlEncode(mac)}";
        return (token, expires);
    }

    public bool ValidateDecisionToken(string token, string domain, string username, string machineName, LogonScenario scenario) =>
        TryParseAndVerify(token, domain, username, machineName, scenario, out _, out _);

    public Task<bool> ConsumeDecisionTokenAsync(
        string token,
        string domain,
        string username,
        string machineName,
        LogonScenario scenario,
        CancellationToken ct = default)
    {
        if (!TryParseAndVerify(token, domain, username, machineName, scenario, out string nonce, out long expUnix))
            return Task.FromResult(false);

        return _consumedStore.TryConsumeAsync(nonce, DateTimeOffset.FromUnixTimeSeconds(expUnix), ct);
    }

    private bool TryParseAndVerify(
        string token,
        string domain,
        string username,
        string machineName,
        LogonScenario scenario,
        out string nonce,
        out long expUnix)
    {
        nonce = string.Empty;
        expUnix = 0;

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
        if (fields.Length != 7 ||
            !int.TryParse(fields[3], out int tokenScenario) ||
            !long.TryParse(fields[5], out expUnix))
        {
            return false;
        }

        if (_timeProvider.GetUtcNow().ToUnixTimeSeconds() > expUnix)
            return false;

        if (!fields[0].Equals(domain.Trim(), StringComparison.OrdinalIgnoreCase) ||
            !fields[1].Equals(username.Trim(), StringComparison.OrdinalIgnoreCase) ||
            !fields[2].Equals(machineName.Trim(), StringComparison.OrdinalIgnoreCase) ||
            tokenScenario != (int)scenario)
        {
            return false;
        }

        nonce = fields[6];
        return !string.IsNullOrWhiteSpace(nonce);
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
