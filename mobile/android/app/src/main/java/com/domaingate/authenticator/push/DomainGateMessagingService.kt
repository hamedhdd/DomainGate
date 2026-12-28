package com.domaingate.authenticator.push

import com.domaingate.authenticator.crypto.HardwareKeyManager
import com.domaingate.authenticator.data.SecureAccountStore
import com.domaingate.authenticator.network.RelayApiClient
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Receives opaque FCM data-only wake-up messages ("dg_wake") from DomainGate.Relay and
 * rotates the device's FCM token automatically across all paired accounts on token refresh.
 *
 * Zero-knowledge contract: FCM payloads contain ONLY { type: "dg_wake", challengeId, expiresAtUtc }.
 * Challenge details are fetched and decrypted inside MainActivity via ECIES after waking the user.
 */
class DomainGateMessagingService : FirebaseMessagingService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onNewToken(token: String) {
        super.onNewToken(token)
        val trimmed = token.trim()
        if (trimmed.isEmpty()) return

        serviceScope.launch {
            val store = SecureAccountStore(applicationContext)
            store.saveLastFcmToken(trimmed)
            val accounts = runCatching { store.listAccounts() }.getOrNull() ?: return@launch
            if (accounts.isEmpty()) return@launch

            val api = RelayApiClient(HardwareKeyManager(applicationContext))
            var allFcmEnabled = true
            for (acct in accounts) {
                val fcmActive = api.registerPushToken(acct, trimmed).getOrDefault(false)
                if (!fcmActive) {
                    allFcmEnabled = false
                }
            }
            store.markFcmRegisteredForRelay(allFcmEnabled)
            RelayWakeService.syncServiceState(applicationContext)
        }
    }

    override fun onMessageReceived(message: RemoteMessage) {
        super.onMessageReceived(message)
        val data = message.data
        if (!data["type"].equals("dg_wake", ignoreCase = true)) {
            return
        }
        val challengeId = data["challengeId"]?.trim().orEmpty()
        if (challengeId.isEmpty()) return

        NotificationHelper.showSignInRequestNotification(applicationContext, challengeId)
    }
}
