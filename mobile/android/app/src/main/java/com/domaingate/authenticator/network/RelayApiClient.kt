package com.domaingate.authenticator.network

import com.domaingate.authenticator.crypto.HardwareKeyManager
import com.domaingate.authenticator.crypto.RelayCrypto
import com.domaingate.authenticator.data.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * Relay-only HTTPS client for DomainGate.Relay.
 * - Never connects directly to internal DCs.
 * - Generates a fresh 16-byte random clientNonce on every RPC request and verifies the DC's pinned
 *   Server Signing Key signature over DGv2|RES|tenant|clientNonce|action|deviceId|status|sha256(body)
 *   so a compromised Relay cannot forge, modify, or replay older signed responses.
 * - Strictly requires ECIES-encrypted challenge envelopes (rejects any unencrypted challenge).
 */
class RelayApiClient(private val keyManager: HardwareKeyManager) {
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()
    private val secureRandom = SecureRandom()
    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    suspend fun checkHealth(relayBaseUrl: String): Result<RelayHealthResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val url = "${relayBaseUrl.trimEnd('/')}/health"
            val req = Request.Builder().url(url).get().build()
            http.newCall(req).execute().use { resp ->
                val text = resp.body?.string() ?: error("Empty health response")
                if (!resp.isSuccessful) error("Relay returned HTTP ${resp.code}")
                RelayCrypto.json.decodeFromString<RelayHealthResponse>(text)
            }
        }
    }

    suspend fun pairDevice(
        qr: PairingQrPayload,
        accountId: String,
        deviceName: String
    ): Result<RelayPairResponse> = withContext(Dispatchers.IO) {
        runCatching {
            // Verify the QR's embedded server signing key matches its displayed fingerprint before trusting it.
            val pinnedSpkiDer = Base64.getDecoder().decode(qr.serverSignPubKeyB64)
            val computedFp = RelayCrypto.computePublicKeyFingerprint(pinnedSpkiDer)
            require(computedFp.equals(qr.serverKeyFingerprint, ignoreCase = true)) {
                "Server key fingerprint mismatch in QR code."
            }

            val serverPairEncB64 = qr.serverEncryptionPublicKeySpkiB64?.trim()
            require(!serverPairEncB64.isNullOrBlank()) {
                "Pairing QR code is missing the server encryption key (requires DomainGate Server v2.8.0+)."
            }
            val serverPairEncSpkiDer = Base64.getDecoder().decode(serverPairEncB64)

            val localSignSpkiDer = keyManager.getSigningPublicKeySpkiDer(accountId)
            val localEncSpkiDer = keyManager.getEncryptionPublicKeySpkiDer(accountId)
            val localSignFp = RelayCrypto.computePublicKeyFingerprint(localSignSpkiDer)
            val localEncFp = RelayCrypto.computePublicKeyFingerprint(localEncSpkiDer)

            val pairBody = RelayPairRequest(
                domain = qr.domain,
                username = qr.username,
                pairingCode = qr.pairingCode,
                deviceName = deviceName,
                signingPublicKeySpkiPem = RelayCrypto.spkiDerToPem(localSignSpkiDer),
                encryptionPublicKeySpkiB64 = Base64.getEncoder().encodeToString(localEncSpkiDer)
            )
            val clientNonce = generateClientNonceHex()
            val pairPlainBytes = RelayCrypto.json.encodeToString(pairBody).toByteArray(Charsets.UTF_8)
            val pairAad = RelayCrypto.buildPairingRequestAad(qr.tenantId, clientNonce)
            val encEnvelope = RelayCrypto.eciesEncrypt(serverPairEncSpkiDer, pairPlainBytes, pairAad)
            val wrappedBody = RelayEncryptedPairRequest(encEnvelope)

            val rpcResp = sendRpc(
                relayBaseUrl = qr.relayUrl,
                tenantId = qr.tenantId,
                action = "pair",
                deviceId = null,
                bearerToken = null,
                bodyJson = RelayCrypto.json.encodeToString(wrappedBody),
                pinnedServerSignSpkiDer = pinnedSpkiDer,
                explicitClientNonce = clientNonce
            )

            if (rpcResp.statusCode != 200) {
                error("Pairing rejected (HTTP ${rpcResp.statusCode}): ${rpcResp.bodyJson}")
            }
            val parsed = RelayCrypto.json.decodeFromString<RelayPairResponse>(rpcResp.bodyJson)

            // Confirm the Domain Controller actually stored THIS phone's signing & encryption keys (blocks Relay key-swap MITM).
            if (!RelayCrypto.verifyRegisteredPairKeyFingerprints(
                    parsed.registeredSigningKeyFingerprint,
                    parsed.registeredEncryptionKeyFingerprint,
                    localSignFp,
                    localEncFp
                )
            ) {
                error("Server registered different device keys than this phone generated — refusing pairing (possible Relay tampering).")
            }

            val encBearer = parsed.encryptedDeviceBearerToken
            val bearerToken = if (encBearer != null) {
                val encPriv = keyManager.getEncryptionPrivateKey(accountId)
                val bearerAad = RelayCrypto.buildPairingResponseBearerAad(parsed.tenantId, parsed.deviceId, clientNonce)
                String(RelayCrypto.eciesDecrypt(encPriv, localEncSpkiDer, encBearer, bearerAad), Charsets.UTF_8)
            } else {
                parsed.deviceBearerToken
            }
            require(bearerToken.isNotBlank()) { "Server response did not contain a valid device bearer token." }
            parsed.copy(deviceBearerToken = bearerToken)
        }
    }

    suspend fun fetchPendingChallenges(account: PairedAccount): Result<List<PendingChallengeUi>> = withContext(Dispatchers.IO) {
        runCatching {
            val pinnedSpkiDer = Base64.getDecoder().decode(account.serverSignPubKeyB64)
            val rpcResp = sendRpc(
                relayBaseUrl = account.relayUrl,
                tenantId = account.tenantId,
                action = "pending",
                deviceId = account.deviceId,
                bearerToken = account.deviceBearerToken,
                bodyJson = "{}",
                pinnedServerSignSpkiDer = pinnedSpkiDer
            )
            if (rpcResp.statusCode != 200) {
                error("Unable to fetch challenges (HTTP ${rpcResp.statusCode})")
            }

            val pending = RelayCrypto.json.decodeFromString<RelayPendingResponse>(rpcResp.bodyJson)
            val encPrivKey = keyManager.getEncryptionPrivateKey(account.id)
            val encSpkiDer = keyManager.getEncryptionPublicKeySpkiDer(account.id)

            // Strictly ECIES-only: RelayPendingChallengeItem.encryptedDetails is non-null.
            pending.challenges.map { item ->
                val aad = "${account.tenantId}|${item.challengeId.replace("-", "").lowercase()}".toByteArray(Charsets.UTF_8)
                val plainBytes = RelayCrypto.eciesDecrypt(encPrivKey, encSpkiDer, item.encryptedDetails, aad)
                val details = RelayCrypto.json.decodeFromString<DecryptedChallengeDetails>(String(plainBytes, Charsets.UTF_8))
                PendingChallengeUi(account, details)
            }
        }
    }

    suspend fun submitDecision(
        account: PairedAccount,
        challengeId: String,
        approved: Boolean,
        matchNumber: String,
        signatureDerB64: String,
        fraudReported: Boolean
    ): Result<RelayRespondResponse> = withContext(Dispatchers.IO) {
        runCatching {
            val pinnedSpkiDer = Base64.getDecoder().decode(account.serverSignPubKeyB64)
            val body = RelayRespondRequest(
                challengeId = challengeId,
                approved = approved,
                matchNumber = matchNumber,
                signatureBase64 = signatureDerB64,
                fraudReported = fraudReported
            )
            val rpcResp = sendRpc(
                relayBaseUrl = account.relayUrl,
                tenantId = account.tenantId,
                action = "respond",
                deviceId = account.deviceId,
                bearerToken = account.deviceBearerToken,
                bodyJson = RelayCrypto.json.encodeToString(body),
                pinnedServerSignSpkiDer = pinnedSpkiDer
            )
            val parsed = RelayCrypto.json.decodeFromString<RelayRespondResponse>(rpcResp.bodyJson)
            // Return both accepted (200) and server-signed terminal rejections (400, e.g., wrong match number)
            // so ApprovalActivity immediately clears the challenge and informs the user.
            if (rpcResp.statusCode != 200 && rpcResp.statusCode != 400) {
                error(parsed.message.ifBlank { "Approval rejected (HTTP ${rpcResp.statusCode})" })
            }
            parsed
        }
    }

    suspend fun registerPushToken(account: PairedAccount, pushToken: String): Result<Boolean> = withContext(Dispatchers.IO) {
        runCatching {
            val url = "${account.relayUrl.trimEnd('/')}/v1/t/${account.tenantId}/push-token"
            val payload = RelayCrypto.json.encodeToString(
                RegisterPushTokenRequest(account.deviceRoutingId, account.routingSecret, "android", pushToken)
            )
            val req = Request.Builder().url(url).post(payload.toRequestBody(jsonMediaType)).build()
            http.newCall(req).execute().use { resp ->
                val raw = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) error("Push token registration failed (HTTP ${resp.code})")
                val parsed = runCatching {
                    RelayCrypto.json.decodeFromString<RegisterPushTokenResponse>(raw)
                }.getOrNull()
                parsed?.registered == true && parsed.fcmEnabled
            }
        }
    }

    private fun generateClientNonceHex(): String {
        val bytes = ByteArray(16)
        secureRandom.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun sendRpc(
        relayBaseUrl: String,
        tenantId: String,
        action: String,
        deviceId: String?,
        bearerToken: String?,
        bodyJson: String,
        pinnedServerSignSpkiDer: ByteArray,
        explicitClientNonce: String? = null
    ): RelayRpcResponse {
        val clientNonce = explicitClientNonce?.takeIf { it.isNotBlank() } ?: generateClientNonceHex()
        val rpcRequest = RelayRpcRequest(
            action = action,
            deviceId = deviceId,
            bearerToken = bearerToken,
            bodyJson = bodyJson,
            clientNonce = clientNonce
        )
        val url = "${relayBaseUrl.trimEnd('/')}/v1/t/$tenantId/rpc"
        val reqJson = RelayCrypto.json.encodeToString(rpcRequest)
        val req = Request.Builder().url(url).post(reqJson.toRequestBody(jsonMediaType)).build()

        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string() ?: ""
            if (resp.code == 503) error("Your organization's DomainGate server is currently unreachable.")
            if (resp.code == 504) error("Your organization's DomainGate server timed out.")
            if (!resp.isSuccessful) error("Relay returned HTTP ${resp.code}")

            val rpcResp = RelayCrypto.json.decodeFromString<RelayRpcResponse>(raw)
            val echoedNonce = rpcResp.clientNonce
            val serverSig = rpcResp.serverSignatureBase64
            if (serverSig.isNullOrBlank() || echoedNonce.isNullOrBlank()) {
                error("Missing server cryptographic signature or clientNonce — refusing untrusted Relay reply.")
            }
            if (echoedNonce != clientNonce) {
                error("Server response clientNonce mismatch — possible Relay replay attack!")
            }
            val canonical = RelayCrypto.buildServerResponseCanonical(
                tenantId = tenantId,
                clientNonce = clientNonce,
                action = action,
                deviceId = deviceId,
                statusCode = rpcResp.statusCode,
                bodyJson = rpcResp.bodyJson
            )
            if (!RelayCrypto.verifyUtf8SignatureDerBase64(pinnedServerSignSpkiDer, canonical, serverSig)) {
                error("Server response signature verification FAILED — possible Relay tampering!")
            }
            return rpcResp
        }
    }
}
