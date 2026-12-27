package com.domaingate.authenticator.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.domaingate.authenticator.crypto.RelayCrypto
import kotlinx.serialization.encodeToString
import java.io.File
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class AccountVaultException(message: String, cause: Throwable? = null) : IOException(message, cause)

/**
 * Stores paired accounts (device bearer tokens, routing secrets, pinned server fingerprints)
 * encrypted at rest using an AndroidKeyStore AES-256-GCM master key in noBackupFilesDir.
 *
 * Safety:
 * - Never swallows decryption errors into an empty list (prevents subsequent saves from wiping accounts).
 * - Checks atomic file rename results and throws IOException rather than silently losing writes.
 */
class SecureAccountStore(context: Context) {
    private val keyAlias = "dg_accounts_vault_aes256_v1"
    private val storeFile = File(context.noBackupFilesDir, "paired_accounts.vault")
    private val fcmTokenFile = File(context.noBackupFilesDir, "last_fcm_token.txt")
    private val fcmRegisteredFile = File(context.noBackupFilesDir, "fcm_registered.flag")
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    @Synchronized
    fun listAccounts(): List<PairedAccount> {
        if (!storeFile.exists()) return emptyList()
        return try {
            val blob = storeFile.readBytes()
            if (blob.isEmpty()) return emptyList()
            val ivLen = blob[0].toInt() and 0xFF
            if (ivLen < 12 || blob.size <= 1 + ivLen + 16) {
                throw AccountVaultException("Paired accounts vault file is truncated or corrupt.")
            }
            val iv = blob.copyOfRange(1, 1 + ivLen)
            val ct = blob.copyOfRange(1 + ivLen, blob.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            val json = String(cipher.doFinal(ct), Charsets.UTF_8)
            RelayCrypto.json.decodeFromString<List<PairedAccount>>(json)
        } catch (ex: AccountVaultException) {
            throw ex
        } catch (ex: Exception) {
            throw AccountVaultException(
                "Unable to unlock local account vault (Android Keystore unavailable or corrupted). Existing accounts were NOT erased.",
                ex
            )
        }
    }

    @Synchronized
    fun upsertAccount(account: PairedAccount) {
        val current = listAccounts().filterNot {
            it.id == account.id ||
                (it.tenantId.equals(account.tenantId, ignoreCase = true) &&
                    it.userDisplay.equals(account.userDisplay, ignoreCase = true))
        } + account
        saveAll(current)
    }

    @Synchronized
    fun removeAccount(accountId: String) {
        val remaining = listAccounts().filterNot { it.id == accountId }
        saveAll(remaining)
        if (remaining.isEmpty()) {
            markFcmRegisteredForRelay(false)
        }
    }

    @Synchronized
    fun markFcmRegisteredForRelay(registered: Boolean) {
        runCatching {
            if (registered) {
                fcmRegisteredFile.writeText("1", Charsets.UTF_8)
            } else if (fcmRegisteredFile.exists()) {
                fcmRegisteredFile.delete()
            }
        }
    }

    @Synchronized
    fun isFcmRegisteredForRelay(): Boolean =
        runCatching { fcmRegisteredFile.exists() && loadLastFcmToken() != null }.getOrDefault(false)

    @Synchronized
    fun saveLastFcmToken(token: String) {
        val trimmed = token.trim()
        if (trimmed.isEmpty()) return
        val tmp = File(fcmTokenFile.parentFile, fcmTokenFile.name + ".tmp")
        tmp.writeText(trimmed, Charsets.UTF_8)
        if (!tmp.renameTo(fcmTokenFile)) {
            fcmTokenFile.writeText(trimmed, Charsets.UTF_8)
            tmp.delete()
        }
    }

    @Synchronized
    fun loadLastFcmToken(): String? {
        if (!fcmTokenFile.exists()) return null
        return runCatching { fcmTokenFile.readText(Charsets.UTF_8).trim().ifEmpty { null } }.getOrNull()
    }

    private fun saveAll(accounts: List<PairedAccount>) {
        val plaintext = RelayCrypto.json.encodeToString(accounts).toByteArray(Charsets.UTF_8)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            val iv = cipher.iv
            val ct = cipher.doFinal(plaintext)
            val tmp = File(storeFile.parentFile, storeFile.name + ".tmp")
            tmp.writeBytes(byteArrayOf(iv.size.toByte()) + iv + ct)
            if (!tmp.renameTo(storeFile)) {
                // Fallback on filesystems where renameTo fails over an existing destination file
                if (storeFile.exists() && !storeFile.delete()) {
                    tmp.delete()
                    throw AccountVaultException("Failed to replace existing paired accounts vault atomically.")
                }
                if (!tmp.renameTo(storeFile)) {
                    tmp.delete()
                    throw AccountVaultException("Failed to commit paired accounts vault to storage.")
                }
            }
        } finally {
            plaintext.fill(0)
        }
    }

    private fun getOrCreateKey(): SecretKey {
        if (keyStore.containsAlias(keyAlias)) {
            return keyStore.getKey(keyAlias, null) as SecretKey
        }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        kg.init(
            KeyGenParameterSpec.Builder(keyAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return kg.generateKey()
    }
}
