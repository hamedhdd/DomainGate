using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DomainGate.Relay.Protocol;

namespace DomainGate.Relay;

/// <summary>
/// Pure .NET 9 implementation of RFC 8291 (Message Encryption for Web Push) using the
/// RFC 8188 'aes128gcm' content coding — zero third-party packages.
/// Works natively with Apple iOS 16.4+ Safari Web Push, Chrome/Android, Edge, and Firefox.
/// </summary>
public static class WebPushCrypto
{
    private const int SaltBytes = 16;
    private const int AuthSecretBytes = 16;
    private const int UncompressedP256Bytes = 65;
    private const int Aes128KeyBytes = 16;
    private const int GcmNonceBytes = 12;
    private const int GcmTagBytes = 16;
    private const uint DefaultRecordSize = 4096;

    private static readonly byte[] WebPushInfoPrefix = Encoding.ASCII.GetBytes("WebPush: info\0");
    private static readonly byte[] CekInfo = Encoding.ASCII.GetBytes("Content-Encoding: aes128gcm\0");
    private static readonly byte[] NonceInfo = Encoding.ASCII.GetBytes("Content-Encoding: nonce\0");

    public static byte[] EncryptAes128Gcm(
        string subscriberP256dhBase64Url,
        string subscriberAuthBase64Url,
        ReadOnlySpan<byte> plaintext)
    {
        byte[] uaPublic = RelayCrypto.Base64UrlDecode(subscriberP256dhBase64Url);
        byte[] authSecret = RelayCrypto.Base64UrlDecode(subscriberAuthBase64Url);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        using var asEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        return EncryptAes128GcmDeterministic(uaPublic, authSecret, asEphemeral, salt, plaintext);
    }

    public static byte[] EncryptAes128GcmDeterministic(
        ReadOnlySpan<byte> uaPublicUncompressed,
        ReadOnlySpan<byte> authSecret,
        ECDiffieHellman asKeyPair,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> plaintext)
    {
        if (uaPublicUncompressed.Length != UncompressedP256Bytes || uaPublicUncompressed[0] != 0x04)
            throw new CryptographicException("Subscriber p256dh key must be a 65-byte uncompressed NIST P-256 point.");
        if (authSecret.Length != AuthSecretBytes)
            throw new CryptographicException("Subscriber auth secret must be 16 bytes.");
        if (salt.Length != SaltBytes)
            throw new ArgumentException("Salt must be 16 bytes.", nameof(salt));
        if (plaintext.Length > 3800)
            throw new ArgumentException("Web Push payload exceeds single-record limit.", nameof(plaintext));

        byte[] asPublic = ExportUncompressedPoint(asKeyPair);
        using var uaEcdh = ImportUncompressedP256PublicKey(uaPublicUncompressed);
        byte[] ecdhSecret = asKeyPair.DeriveRawSecretAgreement(uaEcdh.PublicKey);

        byte[] prkKey = new byte[32];
        byte[] ikm = new byte[32];
        byte[] prk = new byte[32];
        byte[] cek = new byte[Aes128KeyBytes];
        byte[] nonce = new byte[GcmNonceBytes];
        byte[] paddedPlain = new byte[plaintext.Length + 1];

        try
        {
            // RFC 8291 Section 3.3:
            // PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret)
            // key_info = "WebPush: info" || 0x00 || ua_public || as_public
            // IKM = HKDF-Expand(PRK_key, key_info, 32)
            HKDF.Extract(HashAlgorithmName.SHA256, ecdhSecret, authSecret, prkKey);
            byte[] keyInfo = new byte[WebPushInfoPrefix.Length + UncompressedP256Bytes + UncompressedP256Bytes];
            WebPushInfoPrefix.CopyTo(keyInfo, 0);
            uaPublicUncompressed.CopyTo(keyInfo.AsSpan(WebPushInfoPrefix.Length));
            asPublic.CopyTo(keyInfo.AsSpan(WebPushInfoPrefix.Length + UncompressedP256Bytes));
            HKDF.Expand(HashAlgorithmName.SHA256, prkKey, ikm, keyInfo);

            // RFC 8188 Section 2.2:
            // PRK = HMAC-SHA-256(salt, IKM)
            // CEK = HKDF-Expand(PRK, "Content-Encoding: aes128gcm\0", 16)
            // NONCE = HKDF-Expand(PRK, "Content-Encoding: nonce\0", 12)
            HKDF.Extract(HashAlgorithmName.SHA256, ikm, salt, prk);
            HKDF.Expand(HashAlgorithmName.SHA256, prk, cek, CekInfo);
            HKDF.Expand(HashAlgorithmName.SHA256, prk, nonce, NonceInfo);

            // Final record delimiter byte = 0x02 (RFC 8188)
            plaintext.CopyTo(paddedPlain);
            paddedPlain[^1] = 0x02;

            byte[] ciphertext = new byte[paddedPlain.Length];
            byte[] tag = new byte[GcmTagBytes];
            using (var gcm = new AesGcm(cek, GcmTagBytes))
            {
                gcm.Encrypt(nonce, paddedPlain, ciphertext, tag);
            }

            // Header: salt(16) || rs(4) || idlen(1) || keyid(65) || ciphertext || tag(16)
            int headerLen = SaltBytes + 4 + 1 + UncompressedP256Bytes;
            byte[] output = new byte[headerLen + ciphertext.Length + GcmTagBytes];
            salt.CopyTo(output.AsSpan(0, SaltBytes));
            BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(SaltBytes, 4), DefaultRecordSize);
            output[SaltBytes + 4] = UncompressedP256Bytes;
            asPublic.CopyTo(output.AsSpan(SaltBytes + 5, UncompressedP256Bytes));
            ciphertext.CopyTo(output.AsSpan(headerLen));
            tag.CopyTo(output.AsSpan(headerLen + ciphertext.Length));
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ecdhSecret);
            CryptographicOperations.ZeroMemory(prkKey);
            CryptographicOperations.ZeroMemory(ikm);
            CryptographicOperations.ZeroMemory(prk);
            CryptographicOperations.ZeroMemory(cek);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(paddedPlain);
        }
    }

    /// <summary>
    /// Decodes and decrypts an RFC 8291 'aes128gcm' body (used by automated tests to verify RFC 8291 parity).
    /// </summary>
    public static byte[] DecryptAes128Gcm(
        ECDiffieHellman uaPrivateKey,
        ReadOnlySpan<byte> authSecret,
        ReadOnlySpan<byte> body)
    {
        int headerLen = SaltBytes + 4 + 1 + UncompressedP256Bytes;
        if (body.Length <= headerLen + GcmTagBytes)
            throw new CryptographicException("Truncated aes128gcm payload.");

        ReadOnlySpan<byte> salt = body[..SaltBytes];
        byte idLen = body[SaltBytes + 4];
        if (idLen != UncompressedP256Bytes)
            throw new CryptographicException("Unexpected keyid length in aes128gcm header.");

        ReadOnlySpan<byte> asPublic = body.Slice(SaltBytes + 5, UncompressedP256Bytes);
        byte[] uaPublic = ExportUncompressedPoint(uaPrivateKey);
        using var asEcdh = ImportUncompressedP256PublicKey(asPublic);
        byte[] ecdhSecret = uaPrivateKey.DeriveRawSecretAgreement(asEcdh.PublicKey);

        byte[] prkKey = new byte[32];
        byte[] ikm = new byte[32];
        byte[] prk = new byte[32];
        byte[] cek = new byte[Aes128KeyBytes];
        byte[] nonce = new byte[GcmNonceBytes];

        try
        {
            HKDF.Extract(HashAlgorithmName.SHA256, ecdhSecret, authSecret, prkKey);
            byte[] keyInfo = new byte[WebPushInfoPrefix.Length + UncompressedP256Bytes + UncompressedP256Bytes];
            WebPushInfoPrefix.CopyTo(keyInfo, 0);
            uaPublic.CopyTo(keyInfo.AsSpan(WebPushInfoPrefix.Length));
            asPublic.CopyTo(keyInfo.AsSpan(WebPushInfoPrefix.Length + UncompressedP256Bytes));
            HKDF.Expand(HashAlgorithmName.SHA256, prkKey, ikm, keyInfo);

            HKDF.Extract(HashAlgorithmName.SHA256, ikm, salt, prk);
            HKDF.Expand(HashAlgorithmName.SHA256, prk, cek, CekInfo);
            HKDF.Expand(HashAlgorithmName.SHA256, prk, nonce, NonceInfo);

            int ctLen = body.Length - headerLen - GcmTagBytes;
            ReadOnlySpan<byte> ciphertext = body.Slice(headerLen, ctLen);
            ReadOnlySpan<byte> tag = body.Slice(headerLen + ctLen, GcmTagBytes);

            byte[] padded = new byte[ctLen];
            using (var gcm = new AesGcm(cek, GcmTagBytes))
            {
                gcm.Decrypt(nonce, ciphertext, tag, padded);
            }

            // Strip trailing 0x00 padding and single final delimiter 0x02
            int end = padded.Length - 1;
            while (end >= 0 && padded[end] == 0x00) end--;
            if (end < 0 || padded[end] != 0x02)
                throw new CryptographicException("Missing RFC 8188 final record delimiter.");

            return padded[..end];
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ecdhSecret);
            CryptographicOperations.ZeroMemory(prkKey);
            CryptographicOperations.ZeroMemory(ikm);
            CryptographicOperations.ZeroMemory(prk);
            CryptographicOperations.ZeroMemory(cek);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    public static byte[] ExportUncompressedPoint(ECDiffieHellman ecdh)
    {
        var p = ecdh.ExportParameters(includePrivateParameters: false);
        byte[] point = new byte[UncompressedP256Bytes];
        point[0] = 0x04;
        Buffer.BlockCopy(p.Q.X!, 0, point, 1, 32);
        Buffer.BlockCopy(p.Q.Y!, 0, point, 33, 32);
        return point;
    }

    private static ECDiffieHellman ImportUncompressedP256PublicKey(ReadOnlySpan<byte> point)
    {
        if (point.Length != UncompressedP256Bytes || point[0] != 0x04)
            throw new CryptographicException("Invalid uncompressed NIST P-256 point.");
        var p = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = point.Slice(1, 32).ToArray(),
                Y = point.Slice(33, 32).ToArray()
            }
        };
        return ECDiffieHellman.Create(p);
    }
}
