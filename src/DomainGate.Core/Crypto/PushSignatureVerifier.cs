using System.Security.Cryptography;
using System.Text;
using DomainGate.Core.Interfaces;

namespace DomainGate.Core.Crypto;

/// <summary>
/// Verifies device-bound ECDSA P-256/P-384 signatures from the Companion Push PWA / mobile app.
/// Rejects weak curves (&lt; 256-bit) per cryptographic policy.
/// </summary>
public sealed class PushSignatureVerifier : IPushSignatureVerifier
{
    public static string BuildCanonicalPayload(Guid challengeId, string challengeNonce, string matchNumber, bool approved)
    {
        var decision = approved ? "APPROVE" : "DENY";
        return $"DomainGate:PushApproval:v1|{challengeId:N}|{challengeNonce}|{matchNumber.Trim()}|{decision}";
    }

    public bool VerifyApprovalSignature(
        string publicKeySpkiPem,
        Guid challengeId,
        string challengeNonce,
        string matchNumber,
        bool approved,
        string signatureBase64)
    {
        if (string.IsNullOrWhiteSpace(publicKeySpkiPem) || string.IsNullOrWhiteSpace(signatureBase64))
            return false;

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(signatureBase64.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        if (signature.Length is < 64 or > 256)
            return false;

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeySpkiPem);

            // Enforce minimum 256-bit ECC key strength (P-256 / P-384 / P-521).
            if (ecdsa.KeySize < 256)
                return false;

            byte[] payloadBytes = Encoding.UTF8.GetBytes(
                BuildCanonicalPayload(challengeId, challengeNonce, matchNumber, approved));

            // Web Crypto API produces IEEE P1363 (raw r||s), whereas native mobile SDKs often emit ASN.1 DER.
            if (ecdsa.VerifyData(payloadBytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                return true;

            return ecdsa.VerifyData(payloadBytes, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
