package com.domaingate.authenticator.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Generates and manages per-account hardware-backed keys inside AndroidKeyStore:
 * 1. Signing key (P-256 ECDSA): non-exportable, StrongBox when available (TEE fallback),
 *    bound to fresh biometric/device-credential auth via BiometricPrompt.CryptoObject(Signature).
 * 2. Encryption key (P-256 ECDH): AndroidKeyStore PURPOSE_AGREE_KEY on API 31+, or Keystore-AES-GCM
 *    sealed PKCS#8 P-256 key on API 26-30, used exclusively to decrypt ECIES challenge details.
 */
class HardwareKeyManager(private val context: Context) {
    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val wrapAlias = "dg_enc_wrap_master_v1"

    private fun signAlias(accountId: String) = "dg_sign_$accountId"
    private fun encAlias(accountId: String) = "dg_enc_$accountId"
    private fun encFallbackFile(accountId: String) = File(context.noBackupFilesDir, "dg_enc_$accountId.bin")

    /**
     * Provisions both signing and encryption P-256 keypairs for a newly paired account.
     * Returns whether the signing key is backed by dedicated StrongBox hardware.
     */
    fun provisionAccountKeys(accountId: String): Boolean {
        val strongBox = generateBiometricSigningKey(signAlias(accountId))
        generateEncryptionKey(accountId)
        return strongBox
    }

    private fun generateBiometricSigningKey(alias: String): Boolean {
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)

        fun buildSpec(useStrongBox: Boolean): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                // 0 seconds = require fresh biometric/PIN unlock on every single approval tap!
                builder.setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && useStrongBox) {
                builder.setIsStrongBoxBacked(true)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                builder.setInvalidatedByBiometricEnrollment(true)
            }
            return builder.build()
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                kpg.initialize(buildSpec(useStrongBox = true))
                kpg.generateKeyPair()
                return true
            } catch (_: StrongBoxUnavailableException) {
                // Fall through cleanly to TEE-backed AndroidKeyStore
            } catch (_: Exception) {
                // Some OEMs throw ProviderException when StrongBox rejects device-credential combo
            }
        }

        kpg.initialize(buildSpec(useStrongBox = false))
        kpg.generateKeyPair()
        return false
    }

    private fun generateEncryptionKey(accountId: String) {
        val alias = encAlias(accountId)
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        val fb = encFallbackFile(accountId)
        if (fb.exists()) fb.delete()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_AGREE_KEY)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .build()
            kpg.initialize(spec)
            kpg.generateKeyPair()
        } else {
            // API 26-30: generate P-256 keypair and seal private PKCS#8 + public SPKI with AndroidKeyStore AES-256-GCM
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"))
            val kp = kpg.generateKeyPair()
            val pkcs8 = kp.private.encoded
            val spki = kp.public.encoded
            val blob = sealWithWrapKey("${Base64.getEncoder().encodeToString(pkcs8)}|${Base64.getEncoder().encodeToString(spki)}".toByteArray(Charsets.UTF_8))
            fb.writeBytes(blob)
            pkcs8.fill(0)
        }
    }

    fun getSigningPublicKeySpkiDer(accountId: String): ByteArray {
        val cert = keyStore.getCertificate(signAlias(accountId))
            ?: error("Signing key missing for account $accountId")
        return cert.publicKey.encoded
    }

    fun exportSigningPublicKeyPem(accountId: String): String =
        RelayCrypto.spkiDerToPem(getSigningPublicKeySpkiDer(accountId))

    fun exportEncryptionPublicKeySpkiB64(accountId: String): String =
        Base64.getEncoder().encodeToString(getEncryptionPublicKeySpkiDer(accountId))

    fun getEncryptionPublicKeySpkiDer(accountId: String): ByteArray {
        val alias = encAlias(accountId)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && keyStore.containsAlias(alias)) {
            return keyStore.getCertificate(alias).publicKey.encoded
        }
        val (_, spki) = loadFallbackEncryptionKey(accountId)
        return spki
    }

    fun getEncryptionPrivateKey(accountId: String): PrivateKey {
        val alias = encAlias(accountId)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && keyStore.containsAlias(alias)) {
            return keyStore.getKey(alias, null) as PrivateKey
        }
        val (priv, _) = loadFallbackEncryptionKey(accountId)
        return priv
    }

    /**
     * Initializes an ECDSA SHA256withECDSA Signature object backed by the biometric-locked Keystore key.
     * Pass this directly into BiometricPrompt.CryptoObject(sig).
     */
    fun createBiometricSignatureObject(accountId: String): Signature {
        val privateKey = keyStore.getKey(signAlias(accountId), null) as? PrivateKey
            ?: error("Biometric signing key missing for account $accountId")
        return Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
        }
    }

    fun isKeyInsideSecureHardware(accountId: String): Boolean {
        return try {
            val privateKey = keyStore.getKey(signAlias(accountId), null) as? PrivateKey ?: return false
            val factory = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX ||
                    info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
            } else {
                @Suppress("DEPRECATION")
                info.isInsideSecureHardware
            }
        } catch (_: Exception) {
            false
        }
    }

    fun deleteAccountKeys(accountId: String) {
        runCatching { keyStore.deleteEntry(signAlias(accountId)) }
        runCatching { keyStore.deleteEntry(encAlias(accountId)) }
        runCatching { encFallbackFile(accountId).delete() }
    }

    private fun getOrCreateWrapKey(): SecretKey {
        if (keyStore.containsAlias(wrapAlias)) {
            return keyStore.getKey(wrapAlias, null) as SecretKey
        }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        kg.init(
            KeyGenParameterSpec.Builder(wrapAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return kg.generateKey()
    }

    private fun sealWithWrapKey(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateWrapKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        return byteArrayOf(iv.size.toByte()) + iv + ct
    }

    private fun unsealWithWrapKey(blob: ByteArray): ByteArray {
        val ivLen = blob[0].toInt() and 0xFF
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateWrapKey(), GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }

    private fun loadFallbackEncryptionKey(accountId: String): Pair<PrivateKey, ByteArray> {
        val raw = String(unsealWithWrapKey(encFallbackFile(accountId).readBytes()), Charsets.UTF_8)
        val parts = raw.split("|")
        val pkcs8 = Base64.getDecoder().decode(parts[0])
        val spki = Base64.getDecoder().decode(parts[1])
        val priv = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
        pkcs8.fill(0)
        return priv to spki
    }
}
