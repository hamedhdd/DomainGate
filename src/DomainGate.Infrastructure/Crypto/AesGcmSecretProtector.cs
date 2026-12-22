using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;

namespace DomainGate.Infrastructure.Crypto;

/// <summary>
/// AES-256-GCM authenticated secret protector for TOTP seeds and per-machine HMAC keys at rest.
/// Uses a unique 96-bit CSPRNG nonce per encryption operation and zeroizes temporary buffers.
/// </summary>
public sealed class AesGcmSecretProtector : ISecretProtector, IDisposable
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly byte[] _key;
    private readonly int _keyVersion;

    public AesGcmSecretProtector(byte[] key, int keyVersion = 1)
    {
        if (key is null || key.Length != 32)
            throw new ArgumentException("AES-256-GCM master key must be exactly 32 bytes.", nameof(key));

        _key = (byte[])key.Clone();
        _keyVersion = keyVersion;
    }

    public EncryptedPayload Encrypt(ReadOnlySpan<byte> plaintext)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagSize];

        using var aes = new AesGcm(_key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);

        return new EncryptedPayload(
            Convert.ToBase64String(ciphertext),
            Convert.ToBase64String(nonce),
            Convert.ToBase64String(tag),
            _keyVersion);
    }

    public byte[] Decrypt(EncryptedPayload payload)
    {
        byte[] ciphertext = Convert.FromBase64String(payload.CiphertextBase64);
        byte[] nonce = Convert.FromBase64String(payload.NonceBase64);
        byte[] tag = Convert.FromBase64String(payload.TagBase64);
        byte[] plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(_key, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);
        return plaintext;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_key);
    }
}

/// <summary>
/// Loads or provisions the 32-byte server KEK and 32-byte decision-signing key.
/// Supports explicit HA cluster keys via environment variables or Windows DPAPI LocalMachine key wrapping.
/// </summary>
public static class MasterKeyProvider
{
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("DomainGate.MasterKey.v1");

    public static (byte[] VaultKey, byte[] TokenSigningKey) LoadOrProvisionKeys(string dataDirectory, string? envMasterKeyB64 = null)
    {
        var (vaultKey, signingKey, tokenHashKey) = LoadOrProvisionAllKeys(dataDirectory, envMasterKeyB64);
        CryptographicOperations.ZeroMemory(tokenHashKey);
        return (vaultKey, signingKey);
    }

    public static (byte[] VaultKey, byte[] TokenSigningKey, byte[] TokenHashKey) LoadOrProvisionAllKeys(string dataDirectory, string? envMasterKeyB64 = null)
    {
        byte[] rootMaster;

        if (!string.IsNullOrWhiteSpace(envMasterKeyB64))
        {
            rootMaster = Convert.FromBase64String(envMasterKeyB64.Trim());
            if (rootMaster.Length != 32)
                throw new InvalidOperationException("DOMAINGATE_MASTER_KEY_B64 must decode to exactly 32 bytes.");
        }
        else
        {
            Directory.CreateDirectory(dataDirectory);
            string keyFile = Path.Combine(dataDirectory, OperatingSystem.IsWindows() ? "master.key.dpapi" : "master.key");

            if (File.Exists(keyFile))
            {
                byte[] stored = File.ReadAllBytes(keyFile);
                rootMaster = OperatingSystem.IsWindows()
                    ? UnprotectWindows(stored)
                    : stored;
            }
            else
            {
                rootMaster = RandomNumberGenerator.GetBytes(32);
                byte[] toWrite = OperatingSystem.IsWindows()
                    ? ProtectWindows(rootMaster)
                    : rootMaster;
                File.WriteAllBytes(keyFile, toWrite);
            }
        }

        // Purpose-separated subkeys derived via HKDF-SHA256 (CodeGuard: separate keys by purpose)
        byte[] vaultKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, rootMaster, 32, info: Encoding.UTF8.GetBytes("DomainGate:VaultDEK:v1"));
        byte[] signingKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, rootMaster, 32, info: Encoding.UTF8.GetBytes("DomainGate:DecisionToken:v1"));
        byte[] tokenHashKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, rootMaster, 32, info: Encoding.UTF8.GetBytes("DomainGate:TokenHash:v1"));
        CryptographicOperations.ZeroMemory(rootMaster);
        return (vaultKey, signingKey, tokenHashKey);
    }

    [SupportedOSPlatform("windows")]
    private static byte[] ProtectWindows(byte[] plaintext) =>
        ProtectedData.Protect(plaintext, DpapiEntropy, DataProtectionScope.LocalMachine);

    [SupportedOSPlatform("windows")]
    private static byte[] UnprotectWindows(byte[] ciphertext) =>
        ProtectedData.Unprotect(ciphertext, DpapiEntropy, DataProtectionScope.LocalMachine);
}

/// <summary>
/// Resolves Database:ConnectionString when sealed by the Setup Wizard into data\db.connstr.dpapi
/// (using purpose-separated DPAPI LocalMachine entropy) so plaintext SQL credentials are never stored in JSON.
/// </summary>
public static class DbConnectionStringProtector
{
    public const string SealedPlaceholder = "__SEALED_DPAPI__";
    public const string SealedFileName = "db.connstr.dpapi";
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("DomainGate.DbConnectionString.v1");

    public static string? ResolveConnectionString(string? configuredConnectionString, string dataDirectory, Action<string>? onWarning = null)
    {
        bool isPlaceholder = string.Equals(configuredConnectionString?.Trim(), SealedPlaceholder, StringComparison.Ordinal);
        string sealedPath = Path.Combine(dataDirectory, SealedFileName);

        if (isPlaceholder)
        {
            if (!OperatingSystem.IsWindows())
                throw new PlatformNotSupportedException("DPAPI-sealed database connection string (db.connstr.dpapi) requires Windows.");
            if (!File.Exists(sealedPath))
                throw new FileNotFoundException($"Database:ConnectionString is set to '{SealedPlaceholder}' but '{sealedPath}' was not found.", sealedPath);

            byte[] cipherBytes = File.ReadAllBytes(sealedPath);
            byte[] plainBytes = UnprotectWindows(cipherBytes);
            try
            {
                return Encoding.UTF8.GetString(plainBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBytes);
            }
        }

        if (string.IsNullOrWhiteSpace(configuredConnectionString) && File.Exists(sealedPath))
        {
            onWarning?.Invoke($"Ignoring orphaned '{sealedPath}' because Database:ConnectionString is empty (expected '{SealedPlaceholder}' to use the DPAPI-sealed file).");
        }

        return configuredConnectionString;
    }

    [SupportedOSPlatform("windows")]
    private static byte[] UnprotectWindows(byte[] ciphertext) =>
        ProtectedData.Unprotect(ciphertext, DpapiEntropy, DataProtectionScope.LocalMachine);
}
