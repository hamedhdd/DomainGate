using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using DomainGate.Relay.Protocol;

namespace DomainGate.Infrastructure.Security;

/// <summary>
/// Manages DomainGate.Server's two persistent NIST P-256 identity keypairs, stored DPAPI-sealed
/// inside &lt;InstallDir&gt;\data\ (never in HKLM\SOFTWARE\DomainGate, which belongs to the endpoint CP):
/// 1. relay-client.key.dpapi  - authenticates the server's outbound WSS:443 connection to DomainGate.Relay
///                              and signs per-device push-token registration proofs.
/// 2. server-signing.key.dpapi - signs every server-&gt;phone RPC response; its public key fingerprint is
///                              pinned by the mobile app during QR pairing so an untrusted Relay cannot forge replies.
/// </summary>
public sealed class RelayKeyStore : IDisposable
{
    private static readonly byte[] RelayClientEntropy = Encoding.UTF8.GetBytes("DomainGate.RelayClientKey.v2");
    private static readonly byte[] ServerSigningEntropy = Encoding.UTF8.GetBytes("DomainGate.ServerSigningKey.v2");

    private readonly ECDsa _relayClientKey;
    private readonly ECDsa _serverSigningKey;

    public string RelayClientPublicKeyPem { get; }
    public string ServerSigningPublicKeyPem { get; }
    public byte[] ServerSigningPublicKeySpkiDer { get; }
    public string ServerSigningPublicKeyB64 { get; }
    public string ServerSigningKeyFingerprint { get; }

    public RelayKeyStore(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        _relayClientKey = LoadOrCreateKey(Path.Combine(dataDirectory, "relay-client.key.dpapi"), RelayClientEntropy);
        _serverSigningKey = LoadOrCreateKey(Path.Combine(dataDirectory, "server-signing.key.dpapi"), ServerSigningEntropy);

        RelayClientPublicKeyPem = _relayClientKey.ExportSubjectPublicKeyInfoPem();
        ServerSigningPublicKeyPem = _serverSigningKey.ExportSubjectPublicKeyInfoPem();
        ServerSigningPublicKeySpkiDer = _serverSigningKey.ExportSubjectPublicKeyInfo();
        ServerSigningPublicKeyB64 = Convert.ToBase64String(ServerSigningPublicKeySpkiDer);
        ServerSigningKeyFingerprint = RelayCrypto.ComputePublicKeyFingerprint(ServerSigningPublicKeySpkiDer);
    }

    public string SignConnectHandshake(string tenantId, long unixSeconds, string nonce) =>
        RelayCrypto.SignUtf8DerBase64(_relayClientKey, RelayCrypto.BuildConnectAuthCanonical(tenantId, unixSeconds, nonce));

    /// <summary>
    /// Issues a stateless cryptographic proof allowing a paired phone to register/rotate its FCM/APNs
    /// token for <paramref name="deviceRoutingId"/> on DomainGate.Relay without exposing any user identity.
    /// Verified locally on the Relay against AllowedServerPublicKeyPem.
    /// </summary>
    public string SignPushTokenRegistrationProof(string tenantId, string deviceRoutingId) =>
        RelayCrypto.SignUtf8DerBase64(_relayClientKey, $"DGv2|PUSHREG|{tenantId.Trim()}|{deviceRoutingId.Trim()}");

    public string SignServerResponse(string tenantId, string requestId, int statusCode, string bodyJson) =>
        RelayCrypto.SignUtf8DerBase64(_serverSigningKey, RelayCrypto.BuildServerResponseCanonical(tenantId, requestId, statusCode, bodyJson));

    private static ECDsa LoadOrCreateKey(string path, byte[] entropy)
    {
        if (File.Exists(path))
        {
            byte[] blob = File.ReadAllBytes(path);
            byte[] pkcs8 = UnprotectBytes(blob, entropy);
            try
            {
                var existing = ECDsa.Create();
                existing.ImportPkcs8PrivateKey(pkcs8, out _);
                if (existing.KeySize < 256)
                {
                    existing.Dispose();
                    throw new CryptographicException("Persisted ECDSA key is weaker than P-256.");
                }
                return existing;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
        }

        var created = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] newPkcs8 = created.ExportPkcs8PrivateKey();
        try
        {
            byte[] sealedBlob = ProtectBytes(newPkcs8, entropy);
            string tmp = path + ".tmp";
            File.WriteAllBytes(tmp, sealedBlob);
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(newPkcs8);
        }
        return created;
    }

    private static byte[] ProtectBytes(byte[] raw, byte[] entropy)
    {
        if (OperatingSystem.IsWindows())
            return ProtectWindows(raw, entropy);
        return (byte[])raw.Clone();
    }

    private static byte[] UnprotectBytes(byte[] blob, byte[] entropy)
    {
        if (OperatingSystem.IsWindows())
            return UnprotectWindows(blob, entropy);
        return (byte[])blob.Clone();
    }

    [SupportedOSPlatform("windows")]
    private static byte[] ProtectWindows(byte[] raw, byte[] entropy) =>
        ProtectedData.Protect(raw, entropy, DataProtectionScope.LocalMachine);

    [SupportedOSPlatform("windows")]
    private static byte[] UnprotectWindows(byte[] blob, byte[] entropy) =>
        ProtectedData.Unprotect(blob, entropy, DataProtectionScope.LocalMachine);

    public void Dispose()
    {
        _relayClientKey.Dispose();
        _serverSigningKey.Dispose();
    }
}
