using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;
using DomainGate.Core.Models;
using DomainGate.Infrastructure.Persistence;
using DomainGate.Relay.Protocol;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace DomainGate.Infrastructure.Security;

/// <summary>
/// Manages DomainGate.Server's three cluster-shared NIST P-256 identity keypairs:
/// 1. relay-client        - authenticates outbound WSS:443 connections to DomainGate.Relay and signs
///                          per-device push-token registration proofs.
/// 2. server-signing      - signs every server-&gt;phone RPC response; its public key fingerprint is
///                          pinned by mobile apps during QR pairing so an untrusted Relay cannot forge replies.
/// 3. server-pairing-ecdh - ECDH P-256 public key embedded in pairing QR codes so mobile apps ECIES-encrypt
///                          the entire pairing request (code + device keys) end-to-end to the DC, preventing
///                          a compromised Relay from reading pairing codes or swapping device public keys.
///
/// HA Storage: All private keys are stored in the shared database (<see cref="RelayIdentityKey"/>)
/// encrypted at rest with <see cref="ISecretProtector"/> (the cluster's HaMasterKeyBase64 / master.key.dpapi),
/// so every HA Auth Server node presents identical Relay auth, server signing, and pairing encryption keys.
/// </summary>
public sealed class RelayKeyStore : IDisposable
{
    public const string RelayClientKeyName = "relay-client";
    public const string ServerSigningKeyName = "server-signing";
    public const string ServerPairingEcdhKeyName = "server-pairing-ecdh";

    private static readonly byte[] LegacyRelayClientEntropy = Encoding.UTF8.GetBytes("DomainGate.RelayClientKey.v2");
    private static readonly byte[] LegacyServerSigningEntropy = Encoding.UTF8.GetBytes("DomainGate.ServerSigningKey.v2");

    private readonly string? _legacyDataDirectory;
    private readonly bool _allowEphemeralFallbackForTests;
    private readonly object _sync = new();
    private ECDsa? _relayClientKey;
    private ECDsa? _serverSigningKey;
    private ECDiffieHellman? _serverPairingEcdhKey;
    private byte[] _choiceFallbackSecret = [];

    private string _relayClientPublicKeyPem = string.Empty;
    private string _serverSigningPublicKeyPem = string.Empty;
    private byte[] _serverSigningPublicKeySpkiDer = [];
    private string _serverSigningPublicKeyB64 = string.Empty;
    private string _serverSigningKeyFingerprint = string.Empty;
    private byte[] _serverPairingEncryptionPublicKeySpkiDer = [];
    private string _serverPairingEncryptionPublicKeyB64 = string.Empty;

    public bool IsInitialized { get; private set; }

    public string RelayClientPublicKeyPem { get { EnsureLoaded(); return _relayClientPublicKeyPem; } }
    public string ServerSigningPublicKeyPem { get { EnsureLoaded(); return _serverSigningPublicKeyPem; } }
    public byte[] ServerSigningPublicKeySpkiDer { get { EnsureLoaded(); return _serverSigningPublicKeySpkiDer; } }
    public string ServerSigningPublicKeyB64 { get { EnsureLoaded(); return _serverSigningPublicKeyB64; } }
    public string ServerSigningKeyFingerprint { get { EnsureLoaded(); return _serverSigningKeyFingerprint; } }
    public byte[] ServerPairingEncryptionPublicKeySpkiDer { get { EnsureLoaded(); return _serverPairingEncryptionPublicKeySpkiDer; } }
    public string ServerPairingEncryptionPublicKeyB64 { get { EnsureLoaded(); return _serverPairingEncryptionPublicKeyB64; } }

    public RelayKeyStore(string? legacyDataDirectory = null, bool allowEphemeralFallbackForTests = false)
    {
        _legacyDataDirectory = string.IsNullOrWhiteSpace(legacyDataDirectory) ? null : legacyDataDirectory;
        _allowEphemeralFallbackForTests = allowEphemeralFallbackForTests;
    }

    /// <summary>
    /// Loads (or provisions / migrates from legacy DPAPI files) both P-256 identity keys from
    /// the shared database encrypted with <paramref name="secretProtector"/>.
    /// Safe for concurrent HA node startup: if two nodes race to insert, the second reloads the winner's row.
    /// </summary>
    public async Task InitializeFromDatabaseAsync(
        DomainGateDbContext db,
        ISecretProtector secretProtector,
        ILogger? logger = null,
        CancellationToken ct = default)
    {
        var relayKey = await LoadOrCreateDbKeyAsync(
            db, secretProtector, RelayClientKeyName,
            legacyFileName: "relay-client.key.dpapi", LegacyRelayClientEntropy, logger, ct);

        var signingKey = await LoadOrCreateDbKeyAsync(
            db, secretProtector, ServerSigningKeyName,
            legacyFileName: "server-signing.key.dpapi", LegacyServerSigningEntropy, logger, ct);

        var pairingEcdhKey = await LoadOrCreateDbEcdhKeyAsync(
            db, secretProtector, ServerPairingEcdhKeyName, logger, ct);

        lock (_sync)
        {
            _relayClientKey?.Dispose();
            _serverSigningKey?.Dispose();
            _serverPairingEcdhKey?.Dispose();
            SetKeysLocked(relayKey, signingKey, pairingEcdhKey);
        }
    }

    public byte[] DecryptPairingEnvelope(EncryptedChallengeEnvelope envelope, ReadOnlySpan<byte> aad)
    {
        EnsureLoaded();
        lock (_sync)
            return RelayCrypto.EciesDecrypt(_serverPairingEcdhKey!, envelope, aad);
    }

    public string SignConnectHandshake(string tenantId, long unixSeconds, string nonce)
    {
        EnsureLoaded();
        lock (_sync)
            return RelayCrypto.SignUtf8DerBase64(_relayClientKey!, RelayCrypto.BuildConnectAuthCanonical(tenantId, unixSeconds, nonce));
    }

    public string SignPushTokenRegistrationProof(string tenantId, string deviceRoutingId)
    {
        EnsureLoaded();
        lock (_sync)
            return RelayCrypto.SignUtf8DerBase64(_relayClientKey!, $"DGv2|PUSHREG|{tenantId.Trim()}|{deviceRoutingId.Trim()}");
    }

    public string SignServerResponse(
        string tenantId,
        string clientNonce,
        string action,
        string? deviceId,
        int statusCode,
        string bodyJson)
    {
        EnsureLoaded();
        lock (_sync)
            return RelayCrypto.SignUtf8DerBase64(
                _serverSigningKey!,
                RelayCrypto.BuildServerResponseCanonical(tenantId, clientNonce, action, deviceId, statusCode, bodyJson));
    }

    /// <summary>
    /// Server-secret-keyed fallback for legacy in-flight PushChallenges created before persisted
    /// MatchNumberChoicesCsv existed. Uses a 32-byte HKDF secret derived strictly from the cluster-shared
    /// private server-signing key so neither the Relay nor a phone can derive which numbers are decoys.
    /// </summary>
    public IReadOnlyList<string> DeriveFallbackMatchNumberChoices(Guid challengeId, string matchNumber)
    {
        EnsureLoaded();
        lock (_sync)
            return RelayCrypto.BuildMatchNumberChoicesFromServerSecret(_choiceFallbackSecret, challengeId, matchNumber);
    }

    private async Task<ECDsa> LoadOrCreateDbKeyAsync(
        DomainGateDbContext db,
        ISecretProtector secretProtector,
        string keyName,
        string legacyFileName,
        byte[] legacyEntropy,
        ILogger? logger,
        CancellationToken ct)
    {
        var existingRow = await db.RelayIdentityKeys.AsNoTracking()
            .FirstOrDefaultAsync(k => k.KeyName == keyName, ct);

        if (existingRow is not null)
            return DecryptRowToEcdsa(existingRow, secretProtector);

        // Migrate legacy v2.4.0 local DPAPI key file into the shared DB if present (preserves existing pairings & Relay config)
        ECDsa? candidate = TryLoadLegacyDpapiKey(legacyFileName, legacyEntropy, logger);
        bool migrated = candidate is not null;
        candidate ??= ECDsa.Create(ECCurve.NamedCurves.nistP256);

        byte[] pkcs8 = candidate.ExportPkcs8PrivateKey();
        try
        {
            var enc = secretProtector.Encrypt(pkcs8);
            var newRow = new RelayIdentityKey
            {
                KeyName = keyName,
                EncryptedPkcs8Base64 = enc.CiphertextBase64,
                NonceBase64 = enc.NonceBase64,
                TagBase64 = enc.TagBase64,
                KeyVersion = enc.KeyVersion,
                PublicKeySpkiPem = candidate.ExportSubjectPublicKeyInfoPem(),
                CreatedAtUtc = DateTimeOffset.UtcNow
            };

            db.RelayIdentityKeys.Add(newRow);
            try
            {
                await db.SaveChangesAsync(ct);
                logger?.LogInformation(
                    migrated
                        ? "Migrated legacy local DPAPI relay key '{KeyName}' into shared database (encrypted with cluster master key)."
                        : "Provisioned new cluster-shared relay P-256 key '{KeyName}' in database.",
                    keyName);
                return candidate;
            }
            catch (DbUpdateException)
            {
                // Another HA node created the key concurrently — detach our candidate and load the committed cluster key.
                db.Entry(newRow).State = EntityState.Detached;
                candidate.Dispose();

                var winner = await db.RelayIdentityKeys.AsNoTracking()
                    .FirstOrDefaultAsync(k => k.KeyName == keyName, ct)
                    ?? throw new InvalidOperationException($"Failed to load concurrently created relay key '{keyName}'.");

                logger?.LogInformation("Loaded cluster-shared relay key '{KeyName}' created concurrently by peer HA node.", keyName);
                return DecryptRowToEcdsa(winner, secretProtector);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    private static ECDiffieHellman DecryptRowToEcdh(RelayIdentityKey row, ISecretProtector secretProtector)
    {
        var payload = new EncryptedPayload(row.EncryptedPkcs8Base64, row.NonceBase64, row.TagBase64, row.KeyVersion);
        byte[] pkcs8 = secretProtector.Decrypt(payload);
        try
        {
            var ecdh = ECDiffieHellman.Create();
            ecdh.ImportPkcs8PrivateKey(pkcs8, out _);
            if (ecdh.KeySize != 256)
            {
                ecdh.Dispose();
                throw new CryptographicException($"Database relay ECDH key '{row.KeyName}' must be NIST P-256.");
            }
            return ecdh;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    private async Task<ECDiffieHellman> LoadOrCreateDbEcdhKeyAsync(
        DomainGateDbContext db,
        ISecretProtector secretProtector,
        string keyName,
        ILogger? logger,
        CancellationToken ct)
    {
        var existingRow = await db.RelayIdentityKeys.AsNoTracking()
            .FirstOrDefaultAsync(k => k.KeyName == keyName, ct);

        if (existingRow is not null)
            return DecryptRowToEcdh(existingRow, secretProtector);

        var candidate = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] pkcs8 = candidate.ExportPkcs8PrivateKey();
        try
        {
            var enc = secretProtector.Encrypt(pkcs8);
            var newRow = new RelayIdentityKey
            {
                KeyName = keyName,
                EncryptedPkcs8Base64 = enc.CiphertextBase64,
                NonceBase64 = enc.NonceBase64,
                TagBase64 = enc.TagBase64,
                KeyVersion = enc.KeyVersion,
                PublicKeySpkiPem = candidate.ExportSubjectPublicKeyInfoPem(),
                CreatedAtUtc = DateTimeOffset.UtcNow
            };

            db.RelayIdentityKeys.Add(newRow);
            try
            {
                await db.SaveChangesAsync(ct);
                logger?.LogInformation("Provisioned new cluster-shared relay pairing ECDH P-256 key '{KeyName}' in database.", keyName);
                return candidate;
            }
            catch (DbUpdateException)
            {
                db.Entry(newRow).State = EntityState.Detached;
                candidate.Dispose();

                var winner = await db.RelayIdentityKeys.AsNoTracking()
                    .FirstOrDefaultAsync(k => k.KeyName == keyName, ct)
                    ?? throw new InvalidOperationException($"Failed to load concurrently created relay key '{keyName}'.");

                logger?.LogInformation("Loaded cluster-shared relay key '{KeyName}' created concurrently by peer HA node.", keyName);
                return DecryptRowToEcdh(winner, secretProtector);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    private static ECDsa DecryptRowToEcdsa(RelayIdentityKey row, ISecretProtector secretProtector)
    {
        var payload = new EncryptedPayload(row.EncryptedPkcs8Base64, row.NonceBase64, row.TagBase64, row.KeyVersion);
        byte[] pkcs8 = secretProtector.Decrypt(payload);
        try
        {
            var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
            if (ecdsa.KeySize < 256)
            {
                ecdsa.Dispose();
                throw new CryptographicException($"Database relay key '{row.KeyName}' is weaker than NIST P-256.");
            }
            return ecdsa;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    private ECDsa? TryLoadLegacyDpapiKey(string fileName, byte[] entropy, ILogger? logger)
    {
        if (string.IsNullOrWhiteSpace(_legacyDataDirectory))
            return null;

        string path = Path.Combine(_legacyDataDirectory, fileName);
        if (!File.Exists(path))
            return null;

        try
        {
            byte[] blob = File.ReadAllBytes(path);
            byte[] pkcs8 = OperatingSystem.IsWindows() ? UnprotectWindows(blob, entropy) : blob;
            try
            {
                var ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
                if (ecdsa.KeySize < 256)
                {
                    ecdsa.Dispose();
                    return null;
                }
                return ecdsa;
            }
            finally
            {
                if (ReferenceEquals(pkcs8, blob) == false)
                    CryptographicOperations.ZeroMemory(pkcs8);
            }
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Could not migrate legacy key file '{Path}'; generating a fresh cluster key in database.", path);
            return null;
        }
    }

    /// <summary>
    /// Ensures keys were loaded from the shared database before use.
    /// In production, accessing keys before InitializeFromDatabaseAsync throws immediately so a node
    /// can never silently invent divergent random keys. Ephemeral keys are permitted ONLY when
    /// constructed explicitly with allowEphemeralFallbackForTests: true.
    /// </summary>
    private void EnsureLoaded()
    {
        if (IsInitialized) return;
        lock (_sync)
        {
            if (IsInitialized) return;
            if (!_allowEphemeralFallbackForTests)
            {
                throw new InvalidOperationException(
                    "RelayKeyStore has not been initialized from the database. Ensure DatabaseInitializer.InitializeAsync " +
                    "completes and ISecretProtector is registered before using Relay keys.");
            }
            var rc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var ss = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pe = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            SetKeysLocked(rc, ss, pe);
        }
    }

    private void SetKeysLocked(ECDsa relayClientKey, ECDsa serverSigningKey, ECDiffieHellman serverPairingEcdhKey)
    {
        _relayClientKey = relayClientKey;
        _serverSigningKey = serverSigningKey;
        _serverPairingEcdhKey = serverPairingEcdhKey;
        _relayClientPublicKeyPem = _relayClientKey.ExportSubjectPublicKeyInfoPem();
        _serverSigningPublicKeyPem = _serverSigningKey.ExportSubjectPublicKeyInfoPem();
        _serverSigningPublicKeySpkiDer = _serverSigningKey.ExportSubjectPublicKeyInfo();
        _serverSigningPublicKeyB64 = Convert.ToBase64String(_serverSigningPublicKeySpkiDer);
        _serverSigningKeyFingerprint = RelayCrypto.ComputePublicKeyFingerprint(_serverSigningPublicKeySpkiDer);
        _serverPairingEncryptionPublicKeySpkiDer = _serverPairingEcdhKey.ExportSubjectPublicKeyInfo();
        _serverPairingEncryptionPublicKeyB64 = Convert.ToBase64String(_serverPairingEncryptionPublicKeySpkiDer);

        if (_choiceFallbackSecret.Length > 0)
            CryptographicOperations.ZeroMemory(_choiceFallbackSecret);
        byte[] pkcs8 = _serverSigningKey.ExportPkcs8PrivateKey();
        try
        {
            _choiceFallbackSecret = HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                pkcs8,
                32,
                salt: null,
                info: Encoding.UTF8.GetBytes("DomainGate-MatchChoicesFallback-v2"));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }

        IsInitialized = true;
    }

    [SupportedOSPlatform("windows")]
    private static byte[] UnprotectWindows(byte[] blob, byte[] entropy) =>
        ProtectedData.Unprotect(blob, entropy, DataProtectionScope.LocalMachine);

    public void Dispose()
    {
        lock (_sync)
        {
            _relayClientKey?.Dispose();
            _serverSigningKey?.Dispose();
            _serverPairingEcdhKey?.Dispose();
            _relayClientKey = null;
            _serverSigningKey = null;
            _serverPairingEcdhKey = null;
            if (_choiceFallbackSecret.Length > 0)
            {
                CryptographicOperations.ZeroMemory(_choiceFallbackSecret);
                _choiceFallbackSecret = [];
            }
            IsInitialized = false;
        }
    }
}
