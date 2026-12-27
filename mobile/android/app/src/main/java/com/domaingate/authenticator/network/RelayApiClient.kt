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
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * Relay-only HTTPS client for DomainGate.Relay.
 * - Never connects directly to internal DCs.
 * - Verifies the DC's pinned Server Signing Key signature on EVERY RPC response.
 * - Decrypts ECIES challenge envelopes exclusively using the device's hardware P-256 encryption key.
 */
class RelayApiClient(private val keyManager: HardwareKeyManager) {
    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()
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

            val pairBody = RelayPairRequest(
                domain = qr.domain,
                username = qr.username,
                pairingCode = qr.pairingCode,
                deviceName = deviceName,
                signingPublicKeySpkiPem = keyManager.exportSigningPublicKeyPem(accountId),
                encryptionPublicKeySpkiB64 = keyManager.exportEncryptionPublicKeySpkiB64(accountId)
            )
            val rpcResp = sendRpc(
                relayBaseUrl = qr.relayUrl,
                tenantId = qr.tenantId,
                rpcRequest = RelayRpcRequest(
                    action = "pair",
                    bodyJson = RelayCrypto.json.encodeToString(pairBody)
                ),
                pinnedServerSignSpkiDer = pinnedSpkiDer
            )

            if (rpcResp.statusCode != 200) {
                error("Pairing rejected (HTTP ${rpcResp.statusCode}): ${rpcResp.bodyJson}")
            }
            RelayCrypto.json.decodeFromString<RelayPairResponse>(rpcResp.bodyJson)
        }
    }

    suspend fun fetchPendingChallenges(account: PairedAccount): Result<List<PendingChallengeUi>> = withContext(Dispatchers.IO) {
        runCatching {
            val pinnedSpkiDer = Base64.getDecoder().decode(account.serverSignPubKeyB64)
            val rpcResp = sendRpc(
                relayBaseUrl = account.relayUrl,
                tenantId = account.tenantId,
                rpcRequest = RelayRpcRequest(
                    action = "pending",
                    deviceId = account.deviceId,
                    bearerToken = account.deviceBearerToken,
                    bodyJson = "{}"
                ),
                pinnedServerSignSpkiDer = pinnedSpkiDer
            )
            if (rpcResp.statusCode != 200) {
                error("Unable to fetch challenges (HTTP ${rpcResp.statusCode})")
            }

            val pending = RelayCrypto.json.decodeFromString<RelayPendingResponse>(rpcResp.bodyJson)
            val encPrivKey = keyManager.getEncryptionPrivateKey(account.id)
            val encSpkiDer = keyManager.getEncryptionPublicKeySpkiDer(account.id)

            pending.challenges.mapNotNull { item ->
                val enc = item.encryptedDetails
                val plain = item.plaintextDetails
                val details = when {
                    enc != null -> {
                        val aad = "${account.tenantId}|${item.challengeId.replace("-", "").lowercase()}".toByteArray(Charsets.UTF_8)
                        val plainBytes = RelayCrypto.eciesDecrypt(encPrivKey, encSpkiDer, enc, aad)
                        RelayCrypto.json.decodeFromString<DecryptedChallengeDetails>(String(plainBytes, Charsets.UTF_8))
                    }
                    plain != null -> plain
                    else -> null
                }
                details?.let { PendingChallengeUi(account, it) }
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
                rpcRequest = RelayRpcRequest(
                    action = "respond",
                    deviceId = account.deviceId,
                    bearerToken = account.deviceBearerToken,
                    bodyJson = RelayCrypto.json.encodeToString(body)
                ),
                pinnedServerSignSpkiDer = pinnedSpkiDer
            )
            val parsed = RelayCrypto.json.decodeFromString<RelayRespondResponse>(rpcResp.bodyJson)
            if (rpcResp.statusCode != 200 || !parsed.accepted) {
                error(parsed.message.ifBlank { "Approval rejected (HTTP ${rpcResp.statusCode})" })
            }
            parsed
        }
    }

    suspend fun registerPushToken(account: PairedAccount, pushToken: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val url = "${account.relayUrl.trimEnd('/')}/v1/t/${account.tenantId}/push-token"
            val payload = RelayCrypto.json.encodeToString(
                RegisterPushTokenRequest(account.deviceRoutingId, account.routingSecret, "android", pushToken)
            )
            val req = Request.Builder().url(url).post(payload.toRequestBody(jsonMediaType)).build()
            http.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) error("Push token registration failed (HTTP ${resp.code})")
            }
        }
    }

    private fun sendRpc(
        relayBaseUrl: String,
        tenantId: String,
        rpcRequest: RelayRpcRequest,
        pinnedServerSignSpkiDer: ByteArray
    ): RelayRpcResponse {
        val url = "${relayBaseUrl.trimEnd('/')}/v1/t/$tenantId/rpc"
        val reqJson = RelayCrypto.json.encodeToString(rpcRequest)
        val req = Request.Builder().url(url).post(reqJson.toRequestBody(jsonMediaType)).build()

        http.newCall(req).execute().use { resp ->
            val raw = resp.body?.string() ?: ""
            if (resp.code == 503) error("Your organization's DomainGate server is currently unreachable.")
            if (resp.code == 504) error("Your organization's DomainGate server timed out.")
            if (!resp.isSuccessful) error("Relay returned HTTP ${resp.code}")

            val rpcResp = RelayCrypto.json.decodeFromString<RelayRpcResponse>(raw)
            val reqId = rpcResp.requestId ?: resp.header("X-DG-Request-Id")
            val serverSig = rpcResp.serverSignatureBase64
            if (serverSig.isNullOrBlank() || reqId.isNullOrBlank()) {
                error("Missing server cryptographic signature or request ID — refusing untrusted Relay reply.")
            }
            val canonical = RelayCrypto.buildServerResponseCanonical(tenantId, reqId, rpcResp.statusCode, rpcResp.bodyJson)
            if (!RelayCrypto.verifyUtf8SignatureDerBase64(pinnedServerSignSpkiDer, canonical, serverSig)) {
                error("Server response signature verification FAILED — possible Relay tampering!")
            }
            return rpcResp
        }
    }
}
