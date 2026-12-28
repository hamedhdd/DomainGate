using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DomainGate.Relay.Protocol;

/// <summary>
/// Cross-platform cryptographic primitives shared by .NET 9 (Server &amp; Relay), Kotlin (Android),
/// and Swift (iOS). Built exclusively on standard NIST P-256 + SHA-256 + HKDF-SHA256 + AES-256-GCM
/// with zero third-party crypto dependencies.
/// </summary>
public static class RelayCrypto
{
    public const string EciesInfoPrefix = "DomainGate-ECIES-v2|";
    public const int AesKeyBytes = 32;
    public const int GcmNonceBytes = 12;
    public const int GcmTagBytes = 16;

    /// <summary>
    /// Domain-separated v2 canonical payload signed by the phone's hardware P-256 Signing Key.
    /// Format: DGv2|{tenantId}|{challengeId:N}|{challengeNonce}|{matchNumber}|{APPROVE|DENY|FRAUD}
    /// When One-Tap Approval (no number matching) is active, matchNumber is empty ("").
    /// </summary>
    public static string BuildApprovalPayloadV2(
        string tenantId,
        Guid challengeId,
        string challengeNonce,
        string? matchNumber,
        bool approved,
        bool fraudReported = false)
    {
        string decision = approved ? "APPROVE" : (fraudReported ? "FRAUD" : "DENY");
        return $"DGv2|{tenantId.Trim()}|{challengeId:N}|{challengeNonce.Trim()}|{(matchNumber ?? string.Empty).Trim()}|{decision}";
    }

    /// <summary>
    /// Canonical string signed by DomainGate.Server's Relay Client P-256 key when opening
    /// its outbound WebSocket connection to DomainGate.Relay (/v1/connect).
    /// </summary>
    public static string BuildConnectAuthCanonical(string tenantId, long unixSeconds, string nonce) =>
        $"DGv2|CONNECT|{tenantId.Trim()}|{unixSeconds}|{nonce.Trim()}";

    /// <summary>
    /// Canonical string signed by DomainGate.Server's Server Signing P-256 key on every
    /// RPC response sent through the Relay to mobile apps. Binds the phone's fresh random
    /// clientNonce, action, and deviceId so a malicious Relay cannot replay an older signed reply.
    /// Format: DGv2|RES|{tenantId}|{clientNonce}|{action}|{deviceId}|{statusCode}|{sha256Hex(bodyJson)}
    /// </summary>
    public static string BuildServerResponseCanonical(
        string tenantId,
        string clientNonce,
        string action,
        string? deviceId,
        int statusCode,
        string bodyJson)
    {
        string bodyHash = ComputeSha256Hex(bodyJson ?? string.Empty);
        return $"DGv2|RES|{tenantId.Trim()}|{clientNonce.Trim()}|{action.Trim().ToLowerInvariant()}|{(deviceId ?? string.Empty).Trim().ToLowerInvariant()}|{statusCode}|{bodyHash}";
    }

    public static bool IsValidClientNonce(string? clientNonce)
    {
        if (string.IsNullOrWhiteSpace(clientNonce))
            return false;
        string trimmed = clientNonce.Trim();
        if (trimmed.Length is < 16 or > 128)
            return false;
        foreach (char c in trimmed)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_'))
                return false;
        }
        return true;
    }

    /// <summary>
    /// Generates cryptographically random distinct 2-digit decoy numbers (10-99) alongside the real
    /// <paramref name="matchNumber"/> and returns all options sorted ascending.
    /// The caller MUST persist these choices on the PushChallenge row at creation time so repeated
    /// polls return identical options without any public-seed derivation oracle.
    /// </summary>
    public static IReadOnlyList<string> GenerateRandomMatchNumberChoices(string matchNumber, int choiceCount = 3)
    {
        if (!int.TryParse(matchNumber?.Trim(), out int realNum) || realNum is < 10 or > 99)
            return [];

        int targetCount = Math.Clamp(choiceCount, 3, 6);
        var numbers = new HashSet<int> { realNum };
        while (numbers.Count < targetCount)
        {
            numbers.Add(RandomNumberGenerator.GetInt32(10, 100));
        }

        int[] sorted = [.. numbers];
        Array.Sort(sorted);
        return sorted.Select(n => n.ToString("D2")).ToArray();
    }

    /// <summary>
    /// Parses a persisted comma-separated list of 2-digit match choices (e.g. "14,47,82").
    /// </summary>
    public static IReadOnlyList<string> ParseMatchNumberChoicesCsv(string? csv)
    {
        if (string.IsNullOrWhiteSpace(csv))
            return [];

        var parsed = new List<string>(6);
        foreach (string part in csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (part.Length == 2 && int.TryParse(part, out int n) && n is >= 10 and <= 99)
                parsed.Add(n.ToString("D2"));
        }
        return parsed.Count >= 3 ? parsed : [];
    }

    /// <summary>
    /// Server-secret-keyed HMAC fallback for legacy in-flight PushChallenge rows that predate
    /// persisted <c>MatchNumberChoicesCsv</c>. Uses a secret known ONLY to DomainGate.Server so
    /// neither the Relay nor a modified mobile client can compute which options are decoys.
    /// </summary>
    public static IReadOnlyList<string> BuildMatchNumberChoicesFromServerSecret(
        ReadOnlySpan<byte> serverSecret,
        Guid challengeId,
        string matchNumber,
        int choiceCount = 3)
    {
        if (serverSecret.Length < 16)
            throw new ArgumentException("Server secret must be at least 16 bytes.", nameof(serverSecret));
        if (!int.TryParse(matchNumber?.Trim(), out int realNum) || realNum is < 10 or > 99)
            return [];

        int targetCount = Math.Clamp(choiceCount, 3, 6);
        byte[] seed = HMACSHA256.HashData(serverSecret, Encoding.UTF8.GetBytes($"DGv2|CHOICES|{challengeId:N}"));
        var numbers = new HashSet<int> { realNum };
        int offset = 0;
        while (numbers.Count < targetCount && offset + 2 <= seed.Length)
        {
            int candidate = 10 + (BinaryPrimitives.ReadUInt16BigEndian(seed.AsSpan(offset, 2)) % 90);
            offset += 2;
            while (!numbers.Add(candidate))
            {
                candidate = candidate == 99 ? 10 : candidate + 1;
            }
        }

        int[] sorted = [.. numbers];
        Array.Sort(sorted);
        return sorted.Select(n => n.ToString("D2")).ToArray();
    }

    public static string NormalizePairingCodeAscii(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        return new string(raw.Trim().Where(char.IsAsciiLetterOrDigit).ToArray()).ToUpperInvariant();
    }

    public static byte[] BuildPairingRequestAad(string tenantId, string clientNonce) =>
        Encoding.UTF8.GetBytes($"{tenantId.Trim()}|PAIR|{clientNonce.Trim()}");

    public static byte[] BuildPairingResponseBearerAad(string tenantId, Guid deviceId, string clientNonce) =>
        Encoding.UTF8.GetBytes($"{tenantId.Trim()}|PAIRRES|{deviceId:N}|{clientNonce.Trim()}");

    public static bool VerifyRegisteredPairKeyFingerprints(
        string? returnedSigningFingerprint,
        string? returnedEncryptionFingerprint,
        string expectedSigningFingerprint,
        string expectedEncryptionFingerprint)
    {
        if (string.IsNullOrWhiteSpace(returnedSigningFingerprint) ||
            string.IsNullOrWhiteSpace(returnedEncryptionFingerprint) ||
            string.IsNullOrWhiteSpace(expectedSigningFingerprint) ||
            string.IsNullOrWhiteSpace(expectedEncryptionFingerprint))
            return false;

        return string.Equals(returnedSigningFingerprint.Trim(), expectedSigningFingerprint.Trim(), StringComparison.OrdinalIgnoreCase) &&
               string.Equals(returnedEncryptionFingerprint.Trim(), expectedEncryptionFingerprint.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    public static string ComputeSha256Hex(string utf8Text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(utf8Text))).ToLowerInvariant();

    /// <summary>
    /// Human-verifiable SHA-256 fingerprint of a SubjectPublicKeyInfo (SPKI) DER public key,
    /// formatted as "SHA256:AABB-CCDD-EEFF-0011-2233-4455-6677-8899".
    /// </summary>
    public static string ComputePublicKeyFingerprint(ReadOnlySpan<byte> spkiDer)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(spkiDer, hash);
        string hex = Convert.ToHexString(hash[..16]); // 128-bit display fingerprint (32 hex chars)
        var sb = new StringBuilder("SHA256:", 48);
        for (int i = 0; i < hex.Length; i += 4)
        {
            if (i > 0) sb.Append('-');
            sb.Append(hex, i, 4);
        }
        return sb.ToString();
    }

    public static string SignUtf8DerBase64(ECDsa privateKey, string canonicalUtf8)
    {
        byte[] sig = privateKey.SignData(
            Encoding.UTF8.GetBytes(canonicalUtf8),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);
        return Convert.ToBase64String(sig);
    }

    public static bool VerifyUtf8SignatureBase64(ReadOnlySpan<byte> spkiDer, string canonicalUtf8, string signatureBase64)
    {
        if (spkiDer.IsEmpty || string.IsNullOrWhiteSpace(signatureBase64))
            return false;

        byte[] sig;
        try { sig = Convert.FromBase64String(signatureBase64.Trim()); }
        catch (FormatException) { return false; }

        if (sig.Length is < 64 or > 256)
            return false;

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spkiDer, out _);
            if (ecdsa.KeySize < 256)
                return false;

            byte[] data = Encoding.UTF8.GetBytes(canonicalUtf8);
            if (ecdsa.VerifyData(data, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                return true;
            return ecdsa.VerifyData(data, sig, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    public static bool VerifyUtf8SignaturePem(string spkiPem, string canonicalUtf8, string signatureBase64)
    {
        if (string.IsNullOrWhiteSpace(spkiPem))
            return false;
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(spkiPem);
            return VerifyUtf8SignatureBase64(ecdsa.ExportSubjectPublicKeyInfo(), canonicalUtf8, signatureBase64);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// End-to-end encrypts plaintext to a phone's P-256 SPKI public key using ephemeral P-256 ECDH +
    /// HKDF-SHA256 + AES-256-GCM.
    /// </summary>
    public static EncryptedChallengeEnvelope EciesEncrypt(
        ReadOnlySpan<byte> recipientSpkiDer,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> aad)
    {
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] nonce = RandomNumberGenerator.GetBytes(GcmNonceBytes);
        return EciesEncryptDeterministic(ephemeral, recipientSpkiDer, nonce, plaintext, aad);
    }

    /// <summary>
    /// Deterministic ECIES helper (accepts explicit ephemeral key + nonce) for cross-platform
    /// .NET / Kotlin / Swift test-vector verification.
    /// </summary>
    public static EncryptedChallengeEnvelope EciesEncryptDeterministic(
        ECDiffieHellman ephemeralKey,
        ReadOnlySpan<byte> recipientSpkiDer,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> aad)
    {
        if (nonce.Length != GcmNonceBytes)
            throw new ArgumentException($"Nonce must be {GcmNonceBytes} bytes.", nameof(nonce));

        using var recipientPub = ECDiffieHellman.Create();
        recipientPub.ImportSubjectPublicKeyInfo(recipientSpkiDer, out _);
        if (recipientPub.KeySize != 256)
            throw new CryptographicException("Recipient encryption key must be NIST P-256.");

        byte[] epkSpkiDer = ephemeralKey.ExportSubjectPublicKeyInfo();
        byte[] sharedSecret = ephemeralKey.DeriveRawSecretAgreement(recipientPub.PublicKey);
        byte[] aesKey = DeriveEciesKey(sharedSecret, epkSpkiDer, recipientSpkiDer);
        try
        {
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[GcmTagBytes];
            using var gcm = new AesGcm(aesKey, GcmTagBytes);
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);

            return new EncryptedChallengeEnvelope(
                Convert.ToBase64String(epkSpkiDer),
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(ciphertext),
                Convert.ToBase64String(tag));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            CryptographicOperations.ZeroMemory(aesKey);
        }
    }

    public static byte[] EciesDecrypt(
        ECDiffieHellman recipientPrivateKey,
        EncryptedChallengeEnvelope envelope,
        ReadOnlySpan<byte> aad)
    {
        byte[] epkSpkiDer = Convert.FromBase64String(envelope.EpkSpkiB64);
        byte[] nonce = Convert.FromBase64String(envelope.NonceB64);
        byte[] ciphertext = Convert.FromBase64String(envelope.CiphertextB64);
        byte[] tag = Convert.FromBase64String(envelope.TagB64);

        if (nonce.Length != GcmNonceBytes || tag.Length != GcmTagBytes)
            throw new CryptographicException("Invalid ECIES nonce or tag length.");

        using var epkPub = ECDiffieHellman.Create();
        epkPub.ImportSubjectPublicKeyInfo(epkSpkiDer, out _);
        if (epkPub.KeySize != 256)
            throw new CryptographicException("Ephemeral public key must be NIST P-256.");

        byte[] recipientSpkiDer = recipientPrivateKey.ExportSubjectPublicKeyInfo();
        byte[] sharedSecret = recipientPrivateKey.DeriveRawSecretAgreement(epkPub.PublicKey);
        byte[] aesKey = DeriveEciesKey(sharedSecret, epkSpkiDer, recipientSpkiDer);
        try
        {
            byte[] plaintext = new byte[ciphertext.Length];
            using var gcm = new AesGcm(aesKey, GcmTagBytes);
            gcm.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            CryptographicOperations.ZeroMemory(aesKey);
        }
    }

    private static byte[] DeriveEciesKey(
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> epkSpkiDer,
        ReadOnlySpan<byte> recipientSpkiDer)
    {
        // Info binds both ephemeral and recipient SPKI DER keys to prevent key-substitution attacks.
        byte[] prefix = Encoding.UTF8.GetBytes(EciesInfoPrefix);
        byte[] info = new byte[prefix.Length + epkSpkiDer.Length + recipientSpkiDer.Length];
        prefix.CopyTo(info, 0);
        epkSpkiDer.CopyTo(info.AsSpan(prefix.Length));
        recipientSpkiDer.CopyTo(info.AsSpan(prefix.Length + epkSpkiDer.Length));

        // Salt is empty (RFC 5869 treats empty salt as 32 zero bytes for SHA-256 — identical across .NET, Kotlin, Swift).
        byte[] key = new byte[AesKeyBytes];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, key, ReadOnlySpan<byte>.Empty, info);
        return key;
    }

    public static string EncodePairingQrUri(PairingQrPayload payload)
    {
        string json = System.Text.Json.JsonSerializer.Serialize(payload, RelayJson.Options);
        string b64Url = Base64UrlEncode(Encoding.UTF8.GetBytes(json));
        return $"domaingate://pair?d={b64Url}";
    }

    public static PairingQrPayload? DecodePairingQrUri(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri)) return null;
        string trimmed = uri.Trim();
        const string prefix = "domaingate://pair?d=";
        if (!trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return null;
        string b64Url = trimmed[prefix.Length..];
        try
        {
            byte[] bytes = Base64UrlDecode(b64Url);
            return System.Text.Json.JsonSerializer.Deserialize<PairingQrPayload>(bytes, RelayJson.Options);
        }
        catch
        {
            return null;
        }
    }

    public static string Base64UrlEncode(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Base64UrlDecode(string b64Url)
    {
        string s = b64Url.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }
}
