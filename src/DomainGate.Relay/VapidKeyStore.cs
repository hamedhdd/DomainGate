using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Relay.Protocol;

namespace DomainGate.Relay;

/// <summary>
/// Manages DomainGate.Relay's persistent NIST P-256 VAPID keypair (RFC 8292) for zero-dependency
/// W3C Web Push notifications across iOS 16.4+ Safari PWAs and Android browsers.
/// Stores zero user or domain data — only the Relay's own anonymous VAPID signing key.
/// </summary>
public sealed class VapidKeyStore : IDisposable
{
    private sealed record PersistedVapidKey(string Subject, string PrivateKeyPkcs8Pem);

    private readonly ECDsa _ecdsa;
    private readonly object _signLock = new();

    public string Subject { get; }
    public byte[] UncompressedPublicKeyBytes { get; }
    public string PublicKeyBase64Url { get; }

    public VapidKeyStore(RelayOptions options, ILogger<VapidKeyStore>? logger = null)
    {
        Subject = NormalizeSubject(options.VapidSubject);

        string? keyPath = ResolveKeyPath(options);
        ECDsa? loaded = null;

        if (!string.IsNullOrWhiteSpace(options.VapidPrivateKeyPem))
        {
            loaded = ImportP256PrivateKey(options.VapidPrivateKeyPem.Trim());
        }
        else if (keyPath is not null && File.Exists(keyPath))
        {
            try
            {
                var doc = JsonSerializer.Deserialize<PersistedVapidKey>(File.ReadAllText(keyPath));
                if (doc is not null && !string.IsNullOrWhiteSpace(doc.PrivateKeyPkcs8Pem))
                {
                    loaded = ImportP256PrivateKey(doc.PrivateKeyPkcs8Pem);
                }
            }
            catch (Exception ex)
            {
                logger?.LogWarning(ex, "Could not load persisted VAPID key at {Path}; regenerating a new VAPID keypair.", keyPath);
            }
        }

        if (loaded is null)
        {
            loaded = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            if (keyPath is not null)
            {
                TryPersistKey(keyPath, Subject, loaded, logger);
            }
        }

        _ecdsa = loaded;
        UncompressedPublicKeyBytes = ExportUncompressedPoint(_ecdsa);
        PublicKeyBase64Url = RelayCrypto.Base64UrlEncode(UncompressedPublicKeyBytes);
    }

    /// <summary>
    /// Creates an RFC 8292 VAPID ES256 JWT authorizing a Web Push POST to <paramref name="audience"/>
    /// (the scheme + host origin of the browser push service, e.g. https://web.push.apple.com).
    /// </summary>
    public string CreateVapidJwt(string audience, TimeSpan? lifetime = null)
    {
        var ttl = lifetime ?? TimeSpan.FromHours(12);
        if (ttl > TimeSpan.FromHours(24)) ttl = TimeSpan.FromHours(24);
        long exp = DateTimeOffset.UtcNow.Add(ttl).ToUnixTimeSeconds();

        string headerB64 = RelayCrypto.Base64UrlEncode(Encoding.UTF8.GetBytes("{\"typ\":\"JWT\",\"alg\":\"ES256\"}"));
        string payloadJson = JsonSerializer.Serialize(new { aud = audience, exp, sub = Subject });
        string payloadB64 = RelayCrypto.Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        string signingInput = $"{headerB64}.{payloadB64}";

        byte[] sig;
        lock (_signLock)
        {
            // JWS ES256 strictly requires raw 64-byte IEEE P1363 (r || s) signature format.
            sig = _ecdsa.SignData(
                Encoding.UTF8.GetBytes(signingInput),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        return $"{signingInput}.{RelayCrypto.Base64UrlEncode(sig)}";
    }

    public string BuildAuthorizationHeaderValue(string audience) =>
        $"vapid t={CreateVapidJwt(audience)}, k={PublicKeyBase64Url}";

    private static string NormalizeSubject(string? raw)
    {
        string s = (raw ?? string.Empty).Trim();
        if (s.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ||
            s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return s;
        return "mailto:admin@domaingate.local";
    }

    private static string? ResolveKeyPath(RelayOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.VapidKeyPath))
            return options.VapidKeyPath.Trim();

        if (!string.IsNullOrWhiteSpace(options.TokenStorePath))
        {
            string? dir = Path.GetDirectoryName(options.TokenStorePath.Trim());
            if (!string.IsNullOrEmpty(dir))
                return Path.Combine(dir, "vapid.key.json");
        }

        return Path.Combine(AppContext.BaseDirectory, "data", "vapid.key.json");
    }

    private static ECDsa ImportP256PrivateKey(string pem)
    {
        var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(pem);
        if (ecdsa.KeySize != 256)
        {
            ecdsa.Dispose();
            throw new CryptographicException("VAPID key must be NIST P-256.");
        }
        return ecdsa;
    }

    private static byte[] ExportUncompressedPoint(ECDsa ecdsa)
    {
        var p = ecdsa.ExportParameters(includePrivateParameters: false);
        if (p.Q.X is null || p.Q.Y is null || p.Q.X.Length != 32 || p.Q.Y.Length != 32)
            throw new CryptographicException("Unexpected NIST P-256 public key coordinates.");
        byte[] uncompressed = new byte[65];
        uncompressed[0] = 0x04;
        Buffer.BlockCopy(p.Q.X, 0, uncompressed, 1, 32);
        Buffer.BlockCopy(p.Q.Y, 0, uncompressed, 33, 32);
        return uncompressed;
    }

    private static void TryPersistKey(string path, string subject, ECDsa key, ILogger? logger)
    {
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string json = JsonSerializer.Serialize(new PersistedVapidKey(subject, key.ExportPkcs8PrivateKeyPem()));
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, json);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            File.Move(tmp, path, overwrite: true);
            logger?.LogInformation("Generated and persisted new VAPID P-256 keypair at {Path}.", path);
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Could not persist VAPID key at {Path}; using ephemeral VAPID key for this process.", path);
        }
    }

    public void Dispose() => _ecdsa.Dispose();
}
