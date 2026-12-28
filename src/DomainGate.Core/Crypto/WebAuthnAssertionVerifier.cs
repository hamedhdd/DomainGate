using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Interfaces;
using DomainGate.Relay.Protocol;

namespace DomainGate.Core.Crypto;

/// <summary>
/// Pure .NET 9 W3C WebAuthn assertion verifier (§7.2) executed authoritatively on the Domain Controller
/// for every Approve / Deny / Fraud decision from a PWA authenticator (Platform == "pwa").
///
/// Cryptographically guarantees that a compromised Relay or malicious JavaScript can NEVER silently
/// approve sign-ins in the background: every assertion must carry a fresh hardware User-Verified (UV)
/// biometric signature bound to SHA-256(canonical DGv2 payload), expected RP ID, expected Origin,
/// and monotonically increasing signCount (when supported by the authenticator).
/// </summary>
public sealed class WebAuthnAssertionVerifier : IWebAuthnAssertionVerifier
{
    private const byte FlagUserPresent = 0x01;
    private const byte FlagUserVerified = 0x04;

    public WebAuthnVerificationResult VerifyAssertion(
        string publicKeySpkiPem,
        string expectedRpId,
        string expectedOrigin,
        long storedSignCount,
        string expectedCanonicalPayload,
        string? authenticatorDataBase64,
        string? clientDataJsonBase64,
        string? signatureBase64)
    {
        if (string.IsNullOrWhiteSpace(publicKeySpkiPem) ||
            string.IsNullOrWhiteSpace(expectedRpId) ||
            string.IsNullOrWhiteSpace(expectedOrigin) ||
            string.IsNullOrWhiteSpace(expectedCanonicalPayload) ||
            string.IsNullOrWhiteSpace(authenticatorDataBase64) ||
            string.IsNullOrWhiteSpace(clientDataJsonBase64) ||
            string.IsNullOrWhiteSpace(signatureBase64))
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "Missing required WebAuthn assertion fields.");
        }

        byte[] authData;
        byte[] clientDataBytes;
        byte[] signature;
        try
        {
            authData = Convert.FromBase64String(authenticatorDataBase64.Trim());
            clientDataBytes = Convert.FromBase64String(clientDataJsonBase64.Trim());
            signature = Convert.FromBase64String(signatureBase64.Trim());
        }
        catch (FormatException)
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "Malformed base64 in WebAuthn assertion.");
        }

        // 1. AuthenticatorData minimum length = 32 (rpIdHash) + 1 (flags) + 4 (signCount) = 37 bytes.
        if (authData.Length < 37 || authData.Length > 4096 || clientDataBytes.Length > 4096 || signature.Length is < 32 or > 512)
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "Invalid WebAuthn assertion buffer length.");
        }

        // 2. Verify rpIdHash == SHA-256(UTF8(expectedRpId))
        byte[] expectedRpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(expectedRpId.Trim().ToLowerInvariant()));
        if (!CryptographicOperations.FixedTimeEquals(authData.AsSpan(0, 32), expectedRpIdHash))
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "WebAuthn rpIdHash mismatch.");
        }

        // 3. Verify UP (User Present) and UV (User Verified — live Face ID / Touch ID / Fingerprint) flags
        byte flags = authData[32];
        if ((flags & FlagUserPresent) == 0 || (flags & FlagUserVerified) == 0)
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "WebAuthn User-Verified (UV) biometric flag was not set.");
        }

        // 4. Parse and validate clientDataJSON (type, challenge, origin, crossOrigin)
        string? cdType;
        string? cdChallenge;
        string? cdOrigin;
        bool cdCrossOrigin = false;
        try
        {
            using var doc = JsonDocument.Parse(clientDataBytes);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return new WebAuthnVerificationResult(false, storedSignCount, "WebAuthn clientDataJSON is not a JSON object.");

            cdType = root.TryGetProperty("type", out var tProp) && tProp.ValueKind == JsonValueKind.String ? tProp.GetString() : null;
            cdChallenge = root.TryGetProperty("challenge", out var cProp) && cProp.ValueKind == JsonValueKind.String ? cProp.GetString() : null;
            cdOrigin = root.TryGetProperty("origin", out var oProp) && oProp.ValueKind == JsonValueKind.String ? oProp.GetString() : null;
            if (root.TryGetProperty("crossOrigin", out var xProp) && xProp.ValueKind == JsonValueKind.True)
                cdCrossOrigin = true;
        }
        catch (JsonException)
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "Malformed WebAuthn clientDataJSON.");
        }

        if (!string.Equals(cdType, "webauthn.get", StringComparison.Ordinal))
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "WebAuthn clientDataJSON.type must be 'webauthn.get'.");
        }

        if (cdCrossOrigin)
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "Cross-origin WebAuthn assertions are not permitted.");
        }

        string normExpectedOrigin = NormalizeOrigin(expectedOrigin);
        string normActualOrigin = NormalizeOrigin(cdOrigin ?? string.Empty);
        if (string.IsNullOrEmpty(normExpectedOrigin) ||
            !string.Equals(normActualOrigin, normExpectedOrigin, StringComparison.OrdinalIgnoreCase))
        {
            return new WebAuthnVerificationResult(false, storedSignCount, $"WebAuthn origin mismatch (expected '{normExpectedOrigin}').");
        }

        // Challenge must be base64url(SHA-256(UTF8(expectedCanonicalPayload)))
        byte[] expectedChallengeHash = SHA256.HashData(Encoding.UTF8.GetBytes(expectedCanonicalPayload));
        string expectedChallengeB64Url = RelayCrypto.Base64UrlEncode(expectedChallengeHash);
        byte[] expectedChalBytes = Encoding.ASCII.GetBytes(expectedChallengeB64Url);
        byte[] actualChalBytes = Encoding.ASCII.GetBytes((cdChallenge ?? string.Empty).Trim());
        if (expectedChalBytes.Length != actualChalBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(expectedChalBytes, actualChalBytes))
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "WebAuthn challenge does not match DGv2 canonical decision payload.");
        }

        // 5. Verify cryptographic signature over (authenticatorData || SHA-256(clientDataJSON))
        byte[] clientDataHash = SHA256.HashData(clientDataBytes);
        byte[] signedData = new byte[authData.Length + clientDataHash.Length];
        Buffer.BlockCopy(authData, 0, signedData, 0, authData.Length);
        Buffer.BlockCopy(clientDataHash, 0, signedData, authData.Length, clientDataHash.Length);

        if (!VerifyPublicKeySignature(publicKeySpkiPem, signedData, signature))
        {
            return new WebAuthnVerificationResult(false, storedSignCount, "Invalid WebAuthn cryptographic signature.");
        }

        // 6. Verify signCount is strictly increasing whenever the authenticator implements a counter (> 0).
        // Per W3C WebAuthn §7.2 step 21, authenticators that do not track a counter always emit 0.
        uint newSignCount = BinaryPrimitives.ReadUInt32BigEndian(authData.AsSpan(33, 4));
        if ((newSignCount > 0 || storedSignCount > 0) && newSignCount <= storedSignCount)
        {
            return new WebAuthnVerificationResult(false, storedSignCount,
                $"WebAuthn signCount rollback or replay detected (received {newSignCount}, stored {storedSignCount}).");
        }

        return new WebAuthnVerificationResult(true, newSignCount);
    }

    public static string NormalizeOrigin(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        if (!Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri)) return string.Empty;
        if (!uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
            !uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
            return string.Empty;
        return uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
    }

    private static bool VerifyPublicKeySignature(string spkiPem, byte[] signedData, byte[] signature)
    {
        // Primary: NIST P-256 (or P-384/P-521) ECDSA (ES256, COSE alg -7)
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(spkiPem);
            if (ecdsa.KeySize < 256) return false;
            if (ecdsa.VerifyData(signedData, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                return true;
            return ecdsa.VerifyData(signedData, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            // Fall through to RSA check for RS256 (COSE alg -257) platform authenticators
        }
        catch (ArgumentException)
        {
            // Fall through to RSA check
        }

        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(spkiPem);
            if (rsa.KeySize < 2048) return false;
            return rsa.VerifyData(signedData, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch
        {
            return false;
        }
    }
}
