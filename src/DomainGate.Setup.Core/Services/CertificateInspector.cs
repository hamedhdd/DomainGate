using System.Formats.Asn1;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DomainGate.Setup.Core.Interfaces;
using DomainGate.Setup.Core.Models;

namespace DomainGate.Setup.Core.Services;

/// <summary>
/// Inspects X.509 certificates per strict cryptographic policy:
/// - Rejects expired or not-yet-valid certificates
/// - Requires RSA >= 2048-bit or ECDSA >= 256-bit (P-256+)
/// - Rejects MD5 and SHA-1 signature algorithms
/// - Enforces Server Authentication EKU (1.3.6.1.5.5.7.3.1) when EKU extension is present
/// - Validates DNS Subject Alternative Names (SANs) against the configured Listen FQDN
/// - Detects self-signed certificates, optionally trusts lab certs in Root, and grants private-key read ACLs
/// </summary>
public sealed class CertificateInspector : ICertificateInspector
{
    private const string ServerAuthEkuOid = "1.3.6.1.5.5.7.3.1";
    private readonly TimeProvider _timeProvider;

    public CertificateInspector(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public TlsCertificateCandidate Inspect(X509Certificate2 cert, string? expectedFqdn = null)
    {
        var now = _timeProvider.GetUtcNow();
        var notBefore = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);

        bool isExpired = now > notAfter;
        bool isNotYetValid = now < notBefore;

        var (keyAlg, keySizeBits, weakKey) = InspectPublicKey(cert);
        string sigAlg = cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value ?? "Unknown";
        bool isSelfSigned = IsSelfSignedCertificate(cert);
        bool hasServerAuthEku = CheckServerAuthEku(cert);

        bool weakSig = sigAlg.Contains("md5", StringComparison.OrdinalIgnoreCase)
                    || sigAlg.Contains("sha1", StringComparison.OrdinalIgnoreCase)
                    || sigAlg.Contains("sha-1", StringComparison.OrdinalIgnoreCase);

        var sans = ExtractDnsSans(cert);
        bool matchesFqdn = true;
        var issues = new List<string>();

        if (!cert.HasPrivateKey)
            issues.Add("No private key available for Kestrel TLS.");
        if (isExpired)
            issues.Add($"Expired on {notAfter:yyyy-MM-dd}. Must be renewed immediately.");
        if (isNotYetValid)
            issues.Add($"Not valid until {notBefore:yyyy-MM-dd}.");
        if (weakKey)
            issues.Add($"Weak public key ({keyAlg} {keySizeBits}-bit). Minimum is RSA 2048-bit or ECDSA P-256.");
        if (weakSig)
            issues.Add($"Insecure signature algorithm '{sigAlg}'. Must use SHA-2 family (SHA-256+).");
        if (!hasServerAuthEku)
            issues.Add("Missing TLS Server Authentication EKU (1.3.6.1.5.5.7.3.1).");

        if (!string.IsNullOrWhiteSpace(expectedFqdn))
        {
            if (sans.Count == 0)
            {
                matchesFqdn = false;
                issues.Add($"Missing DNS Subject Alternative Name (SAN) extension for '{expectedFqdn}'.");
            }
            else if (!sans.Any(s => MatchesDnsName(s, expectedFqdn.Trim())))
            {
                matchesFqdn = false;
                issues.Add($"SAN entries ({string.Join(", ", sans)}) do not match '{expectedFqdn}'.");
            }
        }

        if (isSelfSigned)
            issues.Add("Self-signed certificate (acceptable for lab/dev only; use AD CS Enterprise CA in production).");

        return new TlsCertificateCandidate(
            cert.Thumbprint.ToUpperInvariant(),
            cert.Subject,
            cert.Issuer,
            notBefore,
            notAfter,
            keyAlg,
            keySizeBits,
            sigAlg,
            sans,
            cert.HasPrivateKey,
            isSelfSigned,
            isExpired,
            isNotYetValid,
            weakKey,
            weakSig,
            issues,
            hasServerAuthEku,
            matchesFqdn);
    }

    public IReadOnlyList<TlsCertificateCandidate> ListLocalMachineCertificates(string? expectedFqdn = null)
    {
        var results = new List<TlsCertificateCandidate>();
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var cert in store.Certificates)
            {
                if (!cert.HasPrivateKey) continue;
                results.Add(Inspect(cert, expectedFqdn));
            }
        }
        catch (CryptographicException)
        {
            // Store unreadable without permissions; return empty cleanly
        }

        return results
            .OrderByDescending(c => c.IsProductionReady)
            .ThenByDescending(c => c.IsUsableForLab)
            .ThenByDescending(c => c.NotAfterUtc)
            .ToList();
    }

    /// <summary>
    /// Creates an ECDSA P-256 / SHA-256 lab-only certificate with exact DNS SAN and Server Authentication EKU.
    /// Installs private+public cert in StoreName.My, and optionally installs the public-only cert into StoreName.Root
    /// so Kestrel (AllowInvalid=false) and strict TLS health checks validate the chain cleanly in lab setups.
    /// </summary>
    public TlsCertificateCandidate CreateLabSelfSignedCertificate(
        string dnsFqdn,
        StoreLocation storeLocation = StoreLocation.LocalMachine,
        bool installToTrustedRoot = true)
    {
        if (string.IsNullOrWhiteSpace(dnsFqdn))
            throw new ArgumentException("DNS FQDN is required.", nameof(dnsFqdn));

        string cleanFqdn = dnsFqdn.Trim();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={cleanFqdn}", ecdsa, HashAlgorithmName.SHA256);

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new(ServerAuthEkuOid) },
            critical: false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName(cleanFqdn);
        sanBuilder.AddDnsName("localhost");
        req.CertificateExtensions.Add(sanBuilder.Build());

        var now = _timeProvider.GetUtcNow();
        using var ephemeral = req.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(365));

        byte[] pfxBytes = ephemeral.Export(X509ContentType.Pfx);
        X509KeyStorageFlags flags = storeLocation == StoreLocation.LocalMachine
            ? X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet
            : X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet;

        using var persisted = X509CertificateLoader.LoadPkcs12(pfxBytes, null, flags);
        CryptographicOperations.ZeroMemory(pfxBytes);
        persisted.FriendlyName = $"DomainGate Lab TLS ({cleanFqdn})";

        using (var myStore = new X509Store(StoreName.My, storeLocation))
        {
            myStore.Open(OpenFlags.ReadWrite);
            myStore.Add(persisted);
        }

        if (installToTrustedRoot)
        {
            // Public certificate ONLY (zero private key) added to Trusted Root so strict AllowInvalid=false passes in lab
            using var publicOnly = X509CertificateLoader.LoadCertificate(persisted.RawData);
            publicOnly.FriendlyName = $"DomainGate Lab TLS Root ({cleanFqdn})";
            using var rootStore = new X509Store(StoreName.Root, storeLocation);
            rootStore.Open(OpenFlags.ReadWrite);
            var existing = rootStore.Certificates.Find(X509FindType.FindByThumbprint, publicOnly.Thumbprint, validOnly: false);
            if (existing.Count == 0)
            {
                rootStore.Add(publicOnly);
            }
        }

        return Inspect(persisted, cleanFqdn);
    }

    /// <summary>
    /// Grants NTFS Read access on the Windows CNG / CSP machine private key file for the selected certificate
    /// to the configured Windows Service account (gMSA or NT SERVICE\DomainGateAuthServer), preventing
    /// 'Keyset does not exist' errors during Kestrel TLS handshakes.
    /// </summary>
    public PrivateKeyAclResult GrantPrivateKeyReadAccess(
        string thumbprint,
        string serviceAccount,
        StoreLocation storeLocation = StoreLocation.LocalMachine)
    {
        if (ServiceAccountSidResolver.IsSystemAccount(serviceAccount))
            return new PrivateKeyAclResult(true, "Service runs as SYSTEM; private key read access already granted.");

        string normalized = thumbprint.Trim().Replace(" ", "").Replace(":", "").ToUpperInvariant();
        if (string.IsNullOrWhiteSpace(normalized))
            return new PrivateKeyAclResult(false, "Certificate thumbprint is empty.");

        var sid = ServiceAccountSidResolver.TryResolve(serviceAccount);
        if (sid is null)
            return new PrivateKeyAclResult(false, $"Could not resolve service account '{serviceAccount}' to a SID to grant TLS private-key read permission.");

        using var store = new X509Store(StoreName.My, storeLocation);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, normalized, validOnly: false);
        if (found.Count == 0)
            return new PrivateKeyAclResult(false, $"Certificate '{normalized}' not found in {storeLocation}\\My.");

        using var cert = found[0];
        string? keyFilePath = TryResolvePrivateKeyFilePath(cert, storeLocation);
        if (string.IsNullOrWhiteSpace(keyFilePath) || !File.Exists(keyFilePath))
        {
            return new PrivateKeyAclResult(false,
                $"Located certificate '{normalized}' but could not locate an on-disk CNG/CSP private key file (may be HSM/TPM KSP). Grant private-key Read permission to '{serviceAccount}' manually.");
        }

        var fileInfo = new FileInfo(keyFilePath);
        var acl = fileInfo.GetAccessControl();
        acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.Read, AccessControlType.Allow));
        fileInfo.SetAccessControl(acl);

        return new PrivateKeyAclResult(true,
            $"Granted Read access on TLS private key '{Path.GetFileName(keyFilePath)}' to '{serviceAccount}' ({sid.Value}).",
            keyFilePath);
    }

    public PrivateKeyAclResult RevokePrivateKeyReadAccess(string keyFilePath, string serviceAccount)
    {
        if (string.IsNullOrWhiteSpace(keyFilePath) || !File.Exists(keyFilePath))
            return new PrivateKeyAclResult(true, "Private key file not found; nothing to revoke.");
        if (ServiceAccountSidResolver.IsSystemAccount(serviceAccount))
            return new PrivateKeyAclResult(true, "Service account is SYSTEM; skipping private key ACL revocation.");

        var sid = ServiceAccountSidResolver.TryResolve(serviceAccount);
        if (sid is null)
            return new PrivateKeyAclResult(false, $"Could not resolve service account '{serviceAccount}' to revoke TLS private-key Read access.");

        var fileInfo = new FileInfo(keyFilePath);
        var acl = fileInfo.GetAccessControl();
        acl.RemoveAccessRule(new FileSystemAccessRule(sid, FileSystemRights.Read, AccessControlType.Allow));
        fileInfo.SetAccessControl(acl);
        return new PrivateKeyAclResult(true,
            $"Revoked Read access on TLS private key '{Path.GetFileName(keyFilePath)}' for '{serviceAccount}'.",
            keyFilePath);
    }

    public PrivateKeyAclResult RevokePrivateKeyReadAccessByThumbprint(
        string thumbprint,
        string serviceAccount,
        StoreLocation storeLocation = StoreLocation.LocalMachine)
    {
        if (ServiceAccountSidResolver.IsSystemAccount(serviceAccount))
            return new PrivateKeyAclResult(true, "Service account is SYSTEM; skipping private key ACL revocation.");

        string normalized = thumbprint.Trim().Replace(" ", "").Replace(":", "").ToUpperInvariant();
        if (string.IsNullOrWhiteSpace(normalized))
            return new PrivateKeyAclResult(true, "Previous certificate thumbprint is empty.");

        using var store = new X509Store(StoreName.My, storeLocation);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var found = store.Certificates.Find(X509FindType.FindByThumbprint, normalized, validOnly: false);
        if (found.Count == 0)
            return new PrivateKeyAclResult(true, $"Previous certificate '{normalized}' no longer present in {storeLocation}\\My.");

        using var cert = found[0];
        string? keyFilePath = TryResolvePrivateKeyFilePath(cert, storeLocation);
        if (string.IsNullOrWhiteSpace(keyFilePath))
            return new PrivateKeyAclResult(true, $"No on-disk private key file found for previous certificate '{normalized}'.");

        return RevokePrivateKeyReadAccess(keyFilePath, serviceAccount);
    }

    public static string? TryResolvePrivateKeyFilePath(X509Certificate2 cert, StoreLocation storeLocation = StoreLocation.LocalMachine)
    {
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string[] cngDirs = storeLocation == StoreLocation.LocalMachine
            ? [Path.Combine(programData, "Microsoft", "Crypto", "Keys"), Path.Combine(programData, "Microsoft", "Crypto", "SystemKeys")]
            : [Path.Combine(appData, "Microsoft", "Crypto", "Keys")];

        using (var rsa = cert.GetRSAPrivateKey())
        {
            if (rsa is RSACng rsaCng && !string.IsNullOrWhiteSpace(rsaCng.Key.UniqueName))
            {
                foreach (var dir in cngDirs)
                {
                    string candidate = Path.Combine(dir, rsaCng.Key.UniqueName);
                    if (File.Exists(candidate)) return candidate;
                }
            }
            if (rsa is RSACryptoServiceProvider rsaCsp)
            {
                string unique = rsaCsp.CspKeyContainerInfo.UniqueKeyContainerName;
                if (!string.IsNullOrWhiteSpace(unique))
                {
                    string cspDir = storeLocation == StoreLocation.LocalMachine
                        ? Path.Combine(programData, "Microsoft", "Crypto", "RSA", "MachineKeys")
                        : Path.Combine(appData, "Microsoft", "Crypto", "RSA");
                    string candidate = Path.Combine(cspDir, unique);
                    if (File.Exists(candidate)) return candidate;
                }
            }
        }

        using (var ecdsa = cert.GetECDsaPrivateKey())
        {
            if (ecdsa is ECDsaCng ecCng && !string.IsNullOrWhiteSpace(ecCng.Key.UniqueName))
            {
                foreach (var dir in cngDirs)
                {
                    string candidate = Path.Combine(dir, ecCng.Key.UniqueName);
                    if (File.Exists(candidate)) return candidate;
                }
            }
        }

        return null;
    }

    private static bool CheckServerAuthEku(X509Certificate2 cert)
    {
        foreach (var ext in cert.Extensions)
        {
            if (ext is X509EnhancedKeyUsageExtension eku && eku.EnhancedKeyUsages.Count > 0)
            {
                foreach (Oid oid in eku.EnhancedKeyUsages)
                {
                    if (string.Equals(oid.Value, ServerAuthEkuOid, StringComparison.Ordinal))
                        return true;
                }
                return false; // EKU extension present, but does NOT authorize TLS Server Authentication
            }
        }
        return true; // No EKU extension => unconstrained per RFC 5280
    }

    private static (string Alg, int Bits, bool Weak) InspectPublicKey(X509Certificate2 cert)
    {
        using var rsa = cert.GetRSAPublicKey();
        if (rsa is not null)
            return ("RSA", rsa.KeySize, rsa.KeySize < 2048);

        using var ecdsa = cert.GetECDsaPublicKey();
        if (ecdsa is not null)
            return ("ECDSA", ecdsa.KeySize, ecdsa.KeySize < 256);

        return (cert.PublicKey.Oid.FriendlyName ?? "Unknown", 0, true);
    }

    private static bool IsSelfSignedCertificate(X509Certificate2 cert)
    {
        if (!cert.SubjectName.RawData.SequenceEqual(cert.IssuerName.RawData))
            return false;

        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(cert);
            return chain.Build(cert) && chain.ChainElements.Count == 1;
        }
        catch
        {
            return true;
        }
    }

    private static IReadOnlyList<string> ExtractDnsSans(X509Certificate2 cert)
    {
        var list = new List<string>();
        foreach (var ext in cert.Extensions)
        {
            if (ext.Oid?.Value != "2.5.29.17") continue;
            try
            {
                var reader = new AsnReader(ext.RawData, AsnEncodingRules.DER);
                var seq = reader.ReadSequence();
                while (seq.HasData)
                {
                    var tag = seq.PeekTag();
                    if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 2) // dNSName
                    {
                        string dns = seq.ReadCharacterString(UniversalTagNumber.IA5String, tag);
                        if (!string.IsNullOrWhiteSpace(dns)) list.Add(dns);
                    }
                    else
                    {
                        seq.ReadEncodedValue();
                    }
                }
            }
            catch
            {
                // Ignore malformed SAN extension
            }
        }
        return list;
    }

    private static bool MatchesDnsName(string san, string fqdn)
    {
        if (san.Equals(fqdn, StringComparison.OrdinalIgnoreCase))
            return true;

        if (san.StartsWith("*.", StringComparison.Ordinal) && fqdn.Contains('.'))
        {
            string suffix = san[1..]; // ".corp.local"
            string parent = fqdn[fqdn.IndexOf('.')..];
            return parent.Equals(suffix, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }
}
