using System.Formats.Asn1;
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
/// - Detects self-signed certificates and validates DNS Subject Alternative Names (SANs)
/// </summary>
public sealed class CertificateInspector : ICertificateInspector
{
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

        // Self-signed root/dev certs are still audited for weak algorithms; leaf/intermediate SHA-1/MD5 is always weak.
        bool weakSig = sigAlg.Contains("md5", StringComparison.OrdinalIgnoreCase)
                    || sigAlg.Contains("sha1", StringComparison.OrdinalIgnoreCase)
                    || sigAlg.Contains("sha-1", StringComparison.OrdinalIgnoreCase);

        var sans = ExtractDnsSans(cert);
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
        if (isSelfSigned)
            issues.Add("Self-signed certificate (acceptable for lab/dev only; use AD CS Enterprise CA in production).");

        if (!string.IsNullOrWhiteSpace(expectedFqdn) && sans.Count > 0)
        {
            bool sanMatch = sans.Any(s => MatchesDnsName(s, expectedFqdn.Trim()));
            if (!sanMatch)
                issues.Add($"SAN entries ({string.Join(", ", sans)}) do not match '{expectedFqdn}'.");
        }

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
            issues);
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
    /// </summary>
    public TlsCertificateCandidate CreateLabSelfSignedCertificate(string dnsFqdn, StoreLocation storeLocation = StoreLocation.LocalMachine)
    {
        if (string.IsNullOrWhiteSpace(dnsFqdn))
            throw new ArgumentException("DNS FQDN is required.", nameof(dnsFqdn));

        string cleanFqdn = dnsFqdn.Trim();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={cleanFqdn}", ecdsa, HashAlgorithmName.SHA256);

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.1") }, // Server Authentication
            critical: false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName(cleanFqdn);
        sanBuilder.AddDnsName("localhost");
        req.CertificateExtensions.Add(sanBuilder.Build());

        var now = _timeProvider.GetUtcNow();
        using var ephemeral = req.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(365));

        // Re-import with PersistKeySet + MachineKeySet so Kestrel Windows Service can read the private key
        byte[] pfxBytes = ephemeral.Export(X509ContentType.Pfx);
        X509KeyStorageFlags flags = storeLocation == StoreLocation.LocalMachine
            ? X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet
            : X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet;

        using var persisted = X509CertificateLoader.LoadPkcs12(pfxBytes, null, flags);
        CryptographicOperations.ZeroMemory(pfxBytes);
        persisted.FriendlyName = $"DomainGate Lab TLS ({cleanFqdn})";

        using var store = new X509Store(StoreName.My, storeLocation);
        store.Open(OpenFlags.ReadWrite);
        store.Add(persisted);

        return Inspect(persisted, cleanFqdn);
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
            if (ext.Oid?.Value != "2.5.29.17") continue; // Subject Alternative Name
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
