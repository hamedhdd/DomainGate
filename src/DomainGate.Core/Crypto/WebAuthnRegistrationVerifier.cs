using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DomainGate.Core.Interfaces;
using DomainGate.Relay.Protocol;

namespace DomainGate.Core.Crypto;

/// <summary>
/// Pure .NET 9 W3C WebAuthn §7.1 registration verifier (zero external NuGet dependencies)
/// executed on the Domain Controller when pairing a PWA authenticator.
///
/// Parses the CBOR attestationObject and embedded COSE_Key directly on the DC to:
/// 1. Verify clientDataJSON.type == "webauthn.create", crossOrigin != true, exact origin,
///    and challenge == base64url(SHA-256(UTF8(expectedChallengePayload))) bound to the pairing code.
/// 2. Verify authenticatorData rpIdHash == SHA-256(expectedRpId) and UP + UV + AT flags (0x45).
/// 3. Extract the authoritative credentialId, initial signCount, and EC2 (P-256/P-384/P-521) or
///    RSA (>= 2048-bit) COSE public key directly from authData instead of trusting a client-reported PEM.
/// 4. If the client also reported a credentialId or SPKI PEM, verify exact byte equality to block
///    malformed registrations and simple key swaps.
/// </summary>
public sealed class WebAuthnRegistrationVerifier : IWebAuthnRegistrationVerifier
{
    private const byte FlagUserPresent = 0x01;
    private const byte FlagUserVerified = 0x04;
    private const byte FlagAttestedCredentialData = 0x40;
    private const byte FlagExtensionData = 0x80;

    public WebAuthnRegistrationResult VerifyRegistration(
        string expectedRpId,
        string expectedOrigin,
        string expectedChallengePayload,
        string? attestationObjectBase64,
        string? clientDataJsonBase64,
        string? reportedCredentialIdBase64Url = null,
        string? reportedPublicKeySpkiPem = null)
    {
        if (string.IsNullOrWhiteSpace(expectedRpId) ||
            string.IsNullOrWhiteSpace(expectedOrigin) ||
            string.IsNullOrWhiteSpace(expectedChallengePayload) ||
            string.IsNullOrWhiteSpace(attestationObjectBase64) ||
            string.IsNullOrWhiteSpace(clientDataJsonBase64))
        {
            return Fail("Missing required WebAuthn registration attestationObject or clientDataJSON.");
        }

        byte[] attestationBytes;
        byte[] clientDataBytes;
        try
        {
            attestationBytes = Convert.FromBase64String(attestationObjectBase64.Trim());
            clientDataBytes = Convert.FromBase64String(clientDataJsonBase64.Trim());
        }
        catch (FormatException)
        {
            return Fail("Malformed base64 in WebAuthn registration payload.");
        }

        if (attestationBytes.Length is < 64 or > 16384 || clientDataBytes.Length is < 20 or > 4096)
            return Fail("Invalid WebAuthn registration payload length.");

        // 1. Validate clientDataJSON
        string? cdType;
        string? cdChallenge;
        string? cdOrigin;
        bool cdCrossOrigin = false;
        try
        {
            using var doc = JsonDocument.Parse(clientDataBytes);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return Fail("WebAuthn clientDataJSON is not a JSON object.");

            cdType = root.TryGetProperty("type", out var tp) && tp.ValueKind == JsonValueKind.String ? tp.GetString() : null;
            cdChallenge = root.TryGetProperty("challenge", out var cp) && cp.ValueKind == JsonValueKind.String ? cp.GetString() : null;
            cdOrigin = root.TryGetProperty("origin", out var op) && op.ValueKind == JsonValueKind.String ? op.GetString() : null;
            if (root.TryGetProperty("crossOrigin", out var xp) && xp.ValueKind == JsonValueKind.True)
                cdCrossOrigin = true;
        }
        catch (JsonException)
        {
            return Fail("Malformed WebAuthn clientDataJSON.");
        }

        if (!string.Equals(cdType, "webauthn.create", StringComparison.Ordinal))
            return Fail("WebAuthn clientDataJSON.type must be 'webauthn.create'.");

        if (cdCrossOrigin)
            return Fail("Cross-origin WebAuthn registrations are not permitted.");

        string normExpectedOrigin = WebAuthnAssertionVerifier.NormalizeOrigin(expectedOrigin);
        string normActualOrigin = WebAuthnAssertionVerifier.NormalizeOrigin(cdOrigin ?? string.Empty);
        if (string.IsNullOrEmpty(normExpectedOrigin) ||
            !string.Equals(normActualOrigin, normExpectedOrigin, StringComparison.OrdinalIgnoreCase))
        {
            return Fail($"WebAuthn registration origin mismatch (expected '{normExpectedOrigin}').");
        }

        byte[] expectedChalHash = SHA256.HashData(Encoding.UTF8.GetBytes(expectedChallengePayload));
        string expectedChalB64Url = RelayCrypto.Base64UrlEncode(expectedChalHash);
        byte[] expChalBytes = Encoding.ASCII.GetBytes(expectedChalB64Url);
        byte[] actChalBytes = Encoding.ASCII.GetBytes((cdChallenge ?? string.Empty).Trim());
        if (expChalBytes.Length != actChalBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(expChalBytes, actChalBytes))
        {
            return Fail("WebAuthn registration challenge does not match the pairing code.");
        }

        // 2. Parse CBOR attestationObject -> extract authData byte string
        byte[]? authData;
        try
        {
            authData = ExtractAuthDataFromAttestationObject(attestationBytes);
        }
        catch (FormatException ex)
        {
            return Fail($"Malformed CBOR attestationObject: {ex.Message}");
        }

        if (authData is null || authData.Length < 56)
            return Fail("WebAuthn attestationObject is missing valid authData.");

        // 3. Verify rpIdHash, flags (UP + UV + AT), and read initial signCount
        byte[] expectedRpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes(expectedRpId.Trim().ToLowerInvariant()));
        if (!CryptographicOperations.FixedTimeEquals(authData.AsSpan(0, 32), expectedRpIdHash))
            return Fail("WebAuthn registration rpIdHash mismatch.");

        byte flags = authData[32];
        if ((flags & FlagUserPresent) == 0 || (flags & FlagUserVerified) == 0)
            return Fail("WebAuthn registration requires User-Present (UP) and User-Verified (UV) biometric flags.");
        if ((flags & FlagAttestedCredentialData) == 0)
            return Fail("WebAuthn registration authData does not contain Attested Credential Data (AT flag unset).");

        uint initialSignCount = BinaryPrimitives.ReadUInt32BigEndian(authData.AsSpan(33, 4));
        int credIdLen = BinaryPrimitives.ReadUInt16BigEndian(authData.AsSpan(53, 2));
        if (credIdLen is < 1 or > 1023 || 55 + credIdLen >= authData.Length)
            return Fail("Invalid credentialId length in WebAuthn authData.");

        byte[] credIdBytes = authData.AsSpan(55, credIdLen).ToArray();
        string extractedCredIdB64Url = RelayCrypto.Base64UrlEncode(credIdBytes);

        if (!string.IsNullOrWhiteSpace(reportedCredentialIdBase64Url) &&
            !string.Equals(reportedCredentialIdBase64Url.Trim(), extractedCredIdB64Url, StringComparison.Ordinal))
        {
            return Fail("Reported WebAuthn credentialId does not match attestationObject authData.");
        }

        // 4. Parse COSE_Key CBOR map starting at offset (55 + credIdLen)
        byte[] spkiDer;
        string spkiPem;
        try
        {
            var reader = new MinimalCborReader(authData, 55 + credIdLen);
            (spkiDer, spkiPem) = ParseCosePublicKey(ref reader);
            if ((flags & FlagExtensionData) == 0 && reader.Offset != authData.Length)
                return Fail("Unexpected trailing bytes after COSE_Key in WebAuthn authData.");
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            return Fail($"Invalid COSE public key in WebAuthn attestationObject: {ex.Message}");
        }

        // 5. If client also reported an SPKI PEM (from response.getPublicKey()), verify byte-for-byte equality
        if (!string.IsNullOrWhiteSpace(reportedPublicKeySpkiPem))
        {
            byte[]? reportedDer = TryNormalizeSpkiPemToDer(reportedPublicKeySpkiPem);
            if (reportedDer is null || !CryptographicOperations.FixedTimeEquals(reportedDer, spkiDer))
                return Fail("Reported signing public key does not match the COSE key inside attestationObject.");
        }

        return new WebAuthnRegistrationResult(true, spkiPem, extractedCredIdB64Url, initialSignCount);
    }

    private static WebAuthnRegistrationResult Fail(string reason) =>
        new(false, string.Empty, string.Empty, 0, reason);

    private static byte[]? ExtractAuthDataFromAttestationObject(byte[] cbor)
    {
        var reader = new MinimalCborReader(cbor, 0);
        int mapCount = reader.ReadMapHeader();
        byte[]? authData = null;

        for (int i = 0; i < mapCount; i++)
        {
            string key = reader.ReadTextString();
            if (string.Equals(key, "authData", StringComparison.Ordinal))
                authData = reader.ReadByteString();
            else
                reader.SkipValue(0);
        }
        return authData;
    }

    private static (byte[] SpkiDer, string SpkiPem) ParseCosePublicKey(ref MinimalCborReader reader)
    {
        int mapCount = reader.ReadMapHeader();
        long? kty = null;
        long? alg = null;
        long? crv = null;
        byte[]? x = null;
        byte[]? y = null;
        byte[]? n = null;
        byte[]? e = null;

        for (int i = 0; i < mapCount; i++)
        {
            long label = reader.ReadInt64();
            switch (label)
            {
                case 1: // kty
                    kty = reader.ReadInt64();
                    break;
                case 3: // alg
                    alg = reader.ReadInt64();
                    break;
                case -1: // EC2 crv (int) OR RSA n (bstr)
                    if (reader.PeekMajorType() == 2)
                        n = reader.ReadByteString();
                    else
                        crv = reader.ReadInt64();
                    break;
                case -2: // EC2 x (bstr) OR RSA e (bstr)
                    byte[] val2 = reader.ReadByteString();
                    if (kty == 3 || n is not null) e = val2;
                    else x = val2;
                    break;
                case -3: // EC2 y (bstr)
                    y = reader.ReadByteString();
                    break;
                default:
                    reader.SkipValue(0);
                    break;
            }
        }

        if (kty == 2) // EC2
        {
            if (alg is not (-7 or -35 or -36))
                throw new FormatException($"Unsupported EC2 COSE algorithm ({alg}).");

            (ECCurve curve, int coordLen) = crv switch
            {
                1 => (ECCurve.NamedCurves.nistP256, 32),
                2 => (ECCurve.NamedCurves.nistP384, 48),
                3 => (ECCurve.NamedCurves.nistP521, 66),
                _ => throw new FormatException($"Unsupported EC2 curve ({crv}).")
            };

            if (x is null || y is null || x.Length != coordLen || y.Length != coordLen)
                throw new FormatException("Invalid EC2 public key coordinate length.");

            using var ecdsa = ECDsa.Create(new ECParameters { Curve = curve, Q = new ECPoint { X = x, Y = y } });
            return (ecdsa.ExportSubjectPublicKeyInfo(), ecdsa.ExportSubjectPublicKeyInfoPem());
        }

        if (kty == 3) // RSA
        {
            if (alg != -257)
                throw new FormatException($"Unsupported RSA COSE algorithm ({alg}).");

            // Handle key order where label -2 appeared before label 1
            byte[]? exp = e ?? x;
            if (n is null || exp is null || n.Length < 256 || exp.Length == 0)
                throw new FormatException("Invalid RSA COSE key (minimum 2048-bit modulus required).");

            using var rsa = RSA.Create(new RSAParameters { Modulus = n, Exponent = exp });
            if (rsa.KeySize < 2048)
                throw new FormatException("RSA key must be at least 2048 bits.");
            return (rsa.ExportSubjectPublicKeyInfo(), rsa.ExportSubjectPublicKeyInfoPem());
        }

        throw new FormatException($"Unsupported COSE key type ({kty}).");
    }

    private static byte[]? TryNormalizeSpkiPemToDer(string pem)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(pem);
            return ecdsa.ExportSubjectPublicKeyInfo();
        }
        catch { }

        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(pem);
            return rsa.ExportSubjectPublicKeyInfo();
        }
        catch { }

        return null;
    }

    /// <summary>
    /// Strict, bounded minimal RFC 8949 CBOR reader (definite-length items only, max nesting depth 16).
    /// </summary>
    private ref struct MinimalCborReader(byte[] buffer, int startOffset)
    {
        private readonly byte[] _buf = buffer;
        public int Offset { get; private set; } = startOffset;

        public int PeekMajorType()
        {
            if (Offset >= _buf.Length) throw new FormatException("Unexpected end of CBOR data.");
            return _buf[Offset] >> 5;
        }

        public int ReadMapHeader()
        {
            var (major, len) = ReadHeader();
            if (major != 5 || len > 256) throw new FormatException("Expected bounded CBOR map.");
            return (int)len;
        }

        public long ReadInt64()
        {
            var (major, val) = ReadHeader();
            if (major == 0)
            {
                if (val > long.MaxValue) throw new FormatException("CBOR integer overflow.");
                return (long)val;
            }
            if (major == 1)
            {
                if (val > long.MaxValue) throw new FormatException("CBOR negative integer overflow.");
                return -1L - (long)val;
            }
            throw new FormatException($"Expected CBOR integer (got major type {major}).");
        }

        public byte[] ReadByteString()
        {
            var (major, len) = ReadHeader();
            if (major != 2 || len > (ulong)(_buf.Length - Offset))
                throw new FormatException("Expected valid CBOR byte string.");
            int count = (int)len;
            byte[] slice = _buf.AsSpan(Offset, count).ToArray();
            Offset += count;
            return slice;
        }

        public string ReadTextString()
        {
            var (major, len) = ReadHeader();
            if (major != 3 || len > (ulong)(_buf.Length - Offset))
                throw new FormatException("Expected valid CBOR text string.");
            int count = (int)len;
            string text = Encoding.UTF8.GetString(_buf, Offset, count);
            Offset += count;
            return text;
        }

        public void SkipValue(int depth)
        {
            if (depth > 16) throw new FormatException("CBOR nesting depth exceeded.");
            if (Offset >= _buf.Length) throw new FormatException("Unexpected end of CBOR data.");

            byte initial = _buf[Offset];
            int major = initial >> 5;
            int ai = initial & 0x1F;

            if (major == 7)
            {
                Offset++;
                int extra = ai switch
                {
                    < 24 => 0,
                    24 => 1,
                    25 => 2,
                    26 => 4,
                    27 => 8,
                    _ => throw new FormatException("Indefinite or reserved CBOR simple value.")
                };
                if (Offset + extra > _buf.Length) throw new FormatException("Truncated CBOR simple/float value.");
                Offset += extra;
                return;
            }

            var (_, val) = ReadHeader();
            switch (major)
            {
                case 0:
                case 1:
                    return;
                case 2:
                case 3:
                    if (val > (ulong)(_buf.Length - Offset)) throw new FormatException("Truncated CBOR string.");
                    Offset += (int)val;
                    return;
                case 4:
                    if (val > 512) throw new FormatException("CBOR array too large.");
                    for (ulong i = 0; i < val; i++) SkipValue(depth + 1);
                    return;
                case 5:
                    if (val > 512) throw new FormatException("CBOR map too large.");
                    for (ulong i = 0; i < val; i++)
                    {
                        SkipValue(depth + 1);
                        SkipValue(depth + 1);
                    }
                    return;
                case 6:
                    SkipValue(depth + 1);
                    return;
                default:
                    throw new FormatException("Unknown CBOR major type.");
            }
        }

        private (int Major, ulong Value) ReadHeader()
        {
            if (Offset >= _buf.Length) throw new FormatException("Unexpected end of CBOR data.");
            byte initial = _buf[Offset++];
            int major = initial >> 5;
            int ai = initial & 0x1F;

            if (ai < 24) return (major, (ulong)ai);
            if (ai == 24)
            {
                if (Offset + 1 > _buf.Length) throw new FormatException("Truncated CBOR uint8.");
                return (major, _buf[Offset++]);
            }
            if (ai == 25)
            {
                if (Offset + 2 > _buf.Length) throw new FormatException("Truncated CBOR uint16.");
                ulong v = BinaryPrimitives.ReadUInt16BigEndian(_buf.AsSpan(Offset, 2));
                Offset += 2;
                return (major, v);
            }
            if (ai == 26)
            {
                if (Offset + 4 > _buf.Length) throw new FormatException("Truncated CBOR uint32.");
                ulong v = BinaryPrimitives.ReadUInt32BigEndian(_buf.AsSpan(Offset, 4));
                Offset += 4;
                return (major, v);
            }
            if (ai == 27)
            {
                if (Offset + 8 > _buf.Length) throw new FormatException("Truncated CBOR uint64.");
                ulong v = BinaryPrimitives.ReadUInt64BigEndian(_buf.AsSpan(Offset, 8));
                Offset += 8;
                return (major, v);
            }
            throw new FormatException("Indefinite-length CBOR is not permitted in WebAuthn.");
        }
    }
}
