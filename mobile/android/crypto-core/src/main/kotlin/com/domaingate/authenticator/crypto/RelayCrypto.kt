package com.domaingate.authenticator.crypto

import com.domaingate.authenticator.data.EncryptedChallengeEnvelope
import com.domaingate.authenticator.data.PairingQrPayload
import kotlinx.serialization.json.Json
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure JCA implementation of the DomainGate Relay DGv2 cryptographic specification.
 * Verified byte-for-byte against DomainGate.Relay.Protocol (.NET 9) via docs/relay-test-vectors.json.
 */
object RelayCrypto {
    private const val ECIES_INFO_PREFIX = "DomainGate-ECIES-v2|"
    private const val AES_KEY_BYTES = 32
    private const val GCM_NONCE_BYTES = 12
    private const val GCM_TAG_BYTES = 16

    val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    /**
     * Builds the domain-separated DGv2 approval payload signed by the Android Keystore P-256 key.
     * Format: DGv2|{tenantId}|{challengeIdNoHyphens}|{challengeNonce}|{matchNumber}|{APPROVE|DENY|FRAUD}
     */
    fun buildApprovalPayloadV2(
        tenantId: String,
        challengeId: String,
        challengeNonce: String,
        matchNumber: String?,
        approved: Boolean,
        fraudReported: Boolean = false
    ): String {
        val compactId = challengeId.replace("-", "").lowercase()
        val decision = when {
            approved -> "APPROVE"
            fraudReported -> "FRAUD"
            else -> "DENY"
        }
        return "DGv2|${tenantId.trim()}|$compactId|${challengeNonce.trim()}|${(matchNumber ?: "").trim()}|$decision"
    }

    fun buildServerResponseCanonical(
        tenantId: String,
        clientNonce: String,
        action: String,
        deviceId: String?,
        statusCode: Int,
        bodyJson: String
    ): String {
        val bodyHash = sha256Hex(bodyJson.toByteArray(Charsets.UTF_8))
        val normAction = action.trim().lowercase()
        val normDevice = (deviceId ?: "").trim().lowercase()
        return "DGv2|RES|${tenantId.trim()}|${clientNonce.trim()}|$normAction|$normDevice|$statusCode|$bodyHash"
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun computePublicKeyFingerprint(spkiDer: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
        val hex = digest.copyOfRange(0, 16).joinToString("") { "%02X".format(it) }
        val grouped = hex.chunked(4).joinToString("-")
        return "SHA256:$grouped"
    }

    fun buildPairingRequestAad(tenantId: String, clientNonce: String): ByteArray =
        "${tenantId.trim()}|PAIR|${clientNonce.trim()}".toByteArray(Charsets.UTF_8)

    fun buildPairingResponseBearerAad(tenantId: String, deviceId: String, clientNonce: String): ByteArray {
        val compactId = deviceId.replace("-", "").lowercase()
        return "${tenantId.trim()}|PAIRRES|$compactId|${clientNonce.trim()}".toByteArray(Charsets.UTF_8)
    }

    fun verifyRegisteredPairKeyFingerprints(
        returnedSigningFingerprint: String?,
        returnedEncryptionFingerprint: String?,
        expectedSigningFingerprint: String,
        expectedEncryptionFingerprint: String
    ): Boolean {
        if (returnedSigningFingerprint.isNullOrBlank() ||
            returnedEncryptionFingerprint.isNullOrBlank() ||
            expectedSigningFingerprint.isBlank() ||
            expectedEncryptionFingerprint.isBlank()
        ) return false

        return returnedSigningFingerprint.trim().equals(expectedSigningFingerprint.trim(), ignoreCase = true) &&
            returnedEncryptionFingerprint.trim().equals(expectedEncryptionFingerprint.trim(), ignoreCase = true)
    }

    /**
     * End-to-end encrypts plaintext to DomainGate.Server's P-256 ECDH pairing key using
     * ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM (byte-for-byte identical to .NET RelayCrypto.EciesEncrypt).
     */
    fun eciesEncrypt(
        recipientSpkiDer: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray
    ): EncryptedChallengeEnvelope {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val ephemeral = kpg.generateKeyPair()
        val epkSpkiDer = ephemeral.public.encoded

        val recipientPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(recipientSpkiDer))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(ephemeral.private)
        ka.doPhase(recipientPub, true)
        val sharedSecret = ka.generateSecret()

        val infoPrefix = ECIES_INFO_PREFIX.toByteArray(Charsets.UTF_8)
        val info = ByteArray(infoPrefix.size + epkSpkiDer.size + recipientSpkiDer.size)
        System.arraycopy(infoPrefix, 0, info, 0, infoPrefix.size)
        System.arraycopy(epkSpkiDer, 0, info, infoPrefix.size, epkSpkiDer.size)
        System.arraycopy(recipientSpkiDer, 0, info, infoPrefix.size + epkSpkiDer.size, recipientSpkiDer.size)

        val aesKey = hkdfSha256(sharedSecret, ByteArray(32), info, AES_KEY_BYTES)
        val nonce = ByteArray(GCM_NONCE_BYTES).also { SecureRandom().nextBytes(it) }
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BYTES * 8, nonce))
            cipher.updateAAD(aad)
            val combined = cipher.doFinal(plaintext)
            require(combined.size >= GCM_TAG_BYTES) { "Invalid AES-GCM output length" }
            val ctLen = combined.size - GCM_TAG_BYTES
            val ciphertext = combined.copyOfRange(0, ctLen)
            val tag = combined.copyOfRange(ctLen, combined.size)

            val enc = Base64.getEncoder()
            return EncryptedChallengeEnvelope(
                epkSpkiB64 = enc.encodeToString(epkSpkiDer),
                nonceB64 = enc.encodeToString(nonce),
                ciphertextB64 = enc.encodeToString(ciphertext),
                tagB64 = enc.encodeToString(tag)
            )
        } finally {
            sharedSecret.fill(0)
            aesKey.fill(0)
        }
    }

    fun verifyUtf8SignatureDerBase64(
        spkiDer: ByteArray,
        canonicalUtf8: String,
        signatureDerB64: String
    ): Boolean {
        if (spkiDer.isEmpty() || signatureDerB64.isBlank()) return false
        return try {
            val sigBytes = Base64.getDecoder().decode(signatureDerB64.trim())
            val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer))
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(pubKey)
            verifier.update(canonicalUtf8.toByteArray(Charsets.UTF_8))
            verifier.verify(sigBytes)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Decrypts an ECIES-P256-HKDF-SHA256-AES256GCM challenge envelope from DomainGate.Server.
     */
    fun eciesDecrypt(
        recipientPrivateKey: PrivateKey,
        recipientSpkiDer: ByteArray,
        envelope: EncryptedChallengeEnvelope,
        aad: ByteArray
    ): ByteArray {
        val epkSpkiDer = Base64.getDecoder().decode(envelope.epkSpkiB64)
        val nonce = Base64.getDecoder().decode(envelope.nonceB64)
        val ciphertext = Base64.getDecoder().decode(envelope.ciphertextB64)
        val tag = Base64.getDecoder().decode(envelope.tagB64)

        require(nonce.size == GCM_NONCE_BYTES) { "Invalid ECIES nonce size" }
        require(tag.size == GCM_TAG_BYTES) { "Invalid ECIES tag size" }

        val epkPub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(epkSpkiDer))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(recipientPrivateKey)
        ka.doPhase(epkPub, true)
        val sharedSecret = ka.generateSecret()

        val infoPrefix = ECIES_INFO_PREFIX.toByteArray(Charsets.UTF_8)
        val info = ByteArray(infoPrefix.size + epkSpkiDer.size + recipientSpkiDer.size)
        System.arraycopy(infoPrefix, 0, info, 0, infoPrefix.size)
        System.arraycopy(epkSpkiDer, 0, info, infoPrefix.size, epkSpkiDer.size)
        System.arraycopy(recipientSpkiDer, 0, info, infoPrefix.size + epkSpkiDer.size, recipientSpkiDer.size)

        val aesKey = hkdfSha256(sharedSecret, ByteArray(32), info, AES_KEY_BYTES)
        try {
            val combined = ByteArray(ciphertext.size + tag.size)
            System.arraycopy(ciphertext, 0, combined, 0, ciphertext.size)
            System.arraycopy(tag, 0, combined, ciphertext.size, tag.size)

            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(GCM_TAG_BYTES * 8, nonce))
            cipher.updateAAD(aad)
            return cipher.doFinal(combined)
        } finally {
            sharedSecret.fill(0)
            aesKey.fill(0)
        }
    }

    /**
     * RFC 5869 HKDF-SHA256 (extract + single-block expand for 32-byte AES-256 key).
     */
    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val extractMac = Mac.getInstance("HmacSHA256")
        extractMac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = extractMac.doFinal(ikm)

        val expandMac = Mac.getInstance("HmacSHA256")
        expandMac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArray(length)
        var offset = 0
        var counter: Byte = 1
        var prev = ByteArray(0)
        try {
            while (offset < length) {
                expandMac.reset()
                expandMac.update(prev)
                expandMac.update(info)
                expandMac.update(counter)
                prev = expandMac.doFinal()
                val copyLen = minOf(prev.size, length - offset)
                System.arraycopy(prev, 0, out, offset, copyLen)
                offset += copyLen
                counter++
            }
            return out
        } finally {
            prk.fill(0)
            prev.fill(0)
        }
    }

    fun decodePairingQrUri(uri: String): PairingQrPayload? {
        val trimmed = uri.trim()
        val prefix = "domaingate://pair?d="
        if (!trimmed.startsWith(prefix, ignoreCase = true)) return null
        return try {
            val b64Url = trimmed.substring(prefix.length)
            val bytes = Base64.getUrlDecoder().decode(b64Url)
            val decoded = json.decodeFromString<PairingQrPayload>(String(bytes, Charsets.UTF_8))
            if (decoded.v != 2 || decoded.relayUrl.isBlank() || decoded.serverSignPubKeyB64.isBlank()) null
            else decoded
        } catch (_: Exception) {
            null
        }
    }

    fun spkiDerToPem(spkiDer: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(spkiDer).chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$b64\n-----END PUBLIC KEY-----"
    }
}
