package com.domaingate.authenticator.data

import kotlinx.serialization.Serializable

@Serializable
data class PairingQrPayload(
    val v: Int = 2,
    val relayUrl: String,
    val tenantId: String,
    val domain: String,
    val username: String,
    val pairingCode: String,
    val serverSignPubKeyB64: String,
    val serverKeyFingerprint: String
)

@Serializable
data class PairedAccount(
    val id: String,
    val relayUrl: String,
    val tenantId: String,
    val domain: String,
    val username: String,
    val userDisplay: String,
    val deviceId: String,
    val deviceName: String,
    val deviceBearerToken: String,
    val deviceRoutingId: String,
    val routingSecret: String,
    val serverSignPubKeyB64: String,
    val serverKeyFingerprint: String,
    val strongBoxBacked: Boolean,
    val pairedAtEpochMs: Long
)

@Serializable
data class RelayRpcRequest(
    val action: String,
    val deviceId: String? = null,
    val bearerToken: String? = null,
    val clientIp: String? = null,
    val bodyJson: String
)

@Serializable
data class RelayRpcResponse(
    val statusCode: Int,
    val bodyJson: String,
    val serverSignatureBase64: String? = null,
    val requestId: String? = null
)

@Serializable
data class RelayPairRequest(
    val domain: String,
    val username: String,
    val pairingCode: String,
    val deviceName: String,
    val signingPublicKeySpkiPem: String,
    val encryptionPublicKeySpkiB64: String
)

@Serializable
data class RelayPairResponse(
    val deviceId: String,
    val deviceName: String,
    val deviceBearerToken: String,
    val deviceRoutingId: String,
    val routingSecret: String,
    val user: String,
    val tenantId: String,
    val serverSignPubKeyB64: String,
    val serverKeyFingerprint: String,
    val correlationId: String
)

@Serializable
data class EncryptedChallengeEnvelope(
    val epkSpkiB64: String,
    val nonceB64: String,
    val ciphertextB64: String,
    val tagB64: String
)

@Serializable
data class DecryptedChallengeDetails(
    val challengeId: String,
    val user: String,
    val machineName: String,
    val clientIp: String,
    val scenario: String,
    val isSelfService: Boolean = false,
    val requireNumberMatch: Boolean = false,
    val challengeNonce: String,
    val createdAtUtc: String,
    val expiresAtUtc: String
)

@Serializable
data class RelayPendingChallengeItem(
    val challengeId: String,
    val expiresAtUtc: String,
    val encryptedDetails: EncryptedChallengeEnvelope? = null,
    val plaintextDetails: DecryptedChallengeDetails? = null
)

@Serializable
data class RelayPendingResponse(
    val deviceId: String,
    val deviceName: String,
    val user: String,
    val tenantId: String,
    val challenges: List<RelayPendingChallengeItem>
)

@Serializable
data class RelayRespondRequest(
    val challengeId: String,
    val approved: Boolean,
    val matchNumber: String = "",
    val signatureBase64: String,
    val fraudReported: Boolean = false
)

@Serializable
data class RelayRespondResponse(
    val accepted: Boolean,
    val message: String,
    val correlationId: String? = null
)

@Serializable
data class RegisterPushTokenRequest(
    val deviceRoutingId: String,
    val routingSecret: String,
    val platform: String = "android",
    val pushToken: String
)

@Serializable
data class RelayHealthResponse(
    val status: String,
    val service: String = "DomainGate.Relay",
    val tenantId: String = "",
    val connectedServers: Int = 0,
    val registeredDevices: Int = 0,
    val pushProvider: String = "",
    val uptimeSeconds: Long = 0
)

data class PendingChallengeUi(
    val account: PairedAccount,
    val details: DecryptedChallengeDetails
)
