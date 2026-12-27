package com.domaingate.authenticator.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.domaingate.authenticator.crypto.RelayCrypto
import kotlinx.serialization.encodeToString
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores paired accounts (device bearer tokens, routing secrets, pinned server fingerprints)
 * encrypted at rest using an AndroidKeyStore AES-256-GCM master key in noBackupFilesDir.
 */
class SecureAccountStore(context: Context) {
    private val keyAlias = "dg_accounts_vault_aes256_v1"
    private val storeFile = File(context.noBackupFilesDir, "paired_accounts.vault")
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    @Synchronized
    fun listAccounts(): List<PairedAccount> {
        if (!storeFile.exists()) return emptyList()
        return try {
            val blob = storeFile.readBytes()
            val ivLen = blob[0].toInt() and 0xFF
            val iv = blob.copyOfRange(1, 1 + ivLen)
            val ct = blob.copyOfRange(1 + ivLen, blob.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
            val json = String(cipher.doFinal(ct), Charsets.UTF_8)
            RelayCrypto.json.decodeFromString<List<PairedAccount>>(json)
        } catch (_: Exception) {
            emptyList()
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
        saveAll(listAccounts().filterNot { it.id == accountId })
    }

    private fun saveAll(accounts: List<PairedAccount>) {
        val plaintext = RelayCrypto.json.encodeToString(accounts).toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val ct = cipher.doFinal(plaintext)
        val tmp = File(storeFile.parentFile, storeFile.name + ".tmp")
        tmp.writeBytes(byteArrayOf(iv.size.toByte()) + iv + ct)
        tmp.renameTo(storeFile)
        plaintext.fill(0)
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
