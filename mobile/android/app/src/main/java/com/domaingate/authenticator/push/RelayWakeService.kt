package com.domaingate.authenticator.push

import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.content.ContextCompat
import com.domaingate.authenticator.data.PairedAccount
import com.domaingate.authenticator.data.SecureAccountStore
import com.google.firebase.FirebaseApp
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.*
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

enum class WakeListenerMode {
    IDLE,
    FCM_PRIMARY,
    STREAM_CONNECTING,
    STREAM_CONNECTED,
    STOPPED_TIMEOUT,
    STOPPED_BOOT_RESTRICTED,
    STOPPED
}

data class WakeListenerStatus(
    val mode: WakeListenerMode = WakeListenerMode.IDLE,
    val connectedStreams: Int = 0,
    val totalAccounts: Int = 0,
    val message: String = ""
) {
    val isStoppedNeedingAttention: Boolean
        get() = totalAccounts > 0 && mode in setOf(
            WakeListenerMode.STOPPED,
            WakeListenerMode.STOPPED_TIMEOUT,
            WakeListenerMode.STOPPED_BOOT_RESTRICTED
        )
}

/**
 * Fallback zero-Firebase background push listener (WSS:443 to DomainGate.Relay /wake-stream).
 *
 * Wake priority & Android 15 compliance:
 * - FCM is the primary wake mechanism whenever Firebase is bundled & registered with the Relay;
 *   when FCM is active, this foreground service stops itself so no persistent FGS is needed.
 * - On devices/deployments without FCM (de-Googled / no google-services.json), runs with
 *   foregroundServiceType="specialUse" (declared with PROPERTY_SPECIAL_USE_FGS_SUBTYPE).
 * - Overrides onTimeout() (Android 14/15) to call stopSelf() cleanly and surface a
 *   "background listener stopped — open app" status rather than crashing with RemoteServiceException.
 * - Handles Android 15 BOOT_COMPLETED foreground-service restrictions cleanly without swallowing
 *   errors silently, and automatically reconnects whenever MainActivity returns to the foreground.
 */
class RelayWakeService : Service() {
    companion object {
        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var connectedStreamCount: Int = 0
            private set

        private val _statusFlow = MutableStateFlow(WakeListenerStatus())
        val statusFlow: StateFlow<WakeListenerStatus> = _statusFlow.asStateFlow()

        fun isFcmPrimaryActive(context: Context): Boolean {
            val firebaseReady = runCatching { FirebaseApp.getApps(context).isNotEmpty() }.getOrDefault(false)
            if (!firebaseReady) return false
            return runCatching { SecureAccountStore(context).isFcmRegisteredForRelay() }.getOrDefault(false)
        }

        fun syncServiceState(context: Context, fromBoot: Boolean = false) {
            val appCtx = context.applicationContext
            val accounts = runCatching { SecureAccountStore(appCtx).listAccounts() }.getOrDefault(emptyList())
            val intent = Intent(appCtx, RelayWakeService::class.java)

            if (accounts.isEmpty()) {
                appCtx.stopService(intent)
                NotificationHelper.cancelListenerStoppedNotification(appCtx)
                _statusFlow.value = WakeListenerStatus(WakeListenerMode.IDLE, 0, 0, "No paired accounts.")
                return
            }

            // Primary wake path: when Firebase Cloud Messaging is configured and registered on the Relay,
            // do not run a redundant foreground WebSocket service.
            if (isFcmPrimaryActive(appCtx)) {
                appCtx.stopService(intent)
                NotificationHelper.cancelListenerStoppedNotification(appCtx)
                _statusFlow.value = WakeListenerStatus(
                    mode = WakeListenerMode.FCM_PRIMARY,
                    connectedStreams = 0,
                    totalAccounts = accounts.size,
                    message = "FCM push active (primary)"
                )
                return
            }

            try {
                ContextCompat.startForegroundService(appCtx, intent)
                NotificationHelper.cancelListenerStoppedNotification(appCtx)
            } catch (ex: Exception) {
                val mode = if (fromBoot) WakeListenerMode.STOPPED_BOOT_RESTRICTED else WakeListenerMode.STOPPED
                val reason = if (fromBoot) {
                    "Background listener stopped after reboot — open app to reconnect."
                } else {
                    "Background listener stopped — open app to reconnect."
                }
                isRunning = false
                connectedStreamCount = 0
                _statusFlow.value = WakeListenerStatus(mode, 0, accounts.size, reason)
                if (fromBoot) {
                    runCatching { NotificationHelper.showListenerStoppedNotification(appCtx, reason) }
                }
            }
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS) // Required for persistent WebSockets
        .pingInterval(30, TimeUnit.SECONDS)
        .build()

    private val activeSockets = ConcurrentHashMap<String, WebSocket>()
    private val connectedIds = ConcurrentHashMap.newKeySet<String>()
    private val jobsByAccount = ConcurrentHashMap<String, Job>()
    private val json = Json { ignoreUnknownKeys = true }
    @Volatile
    private var stoppedByTimeout = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        isRunning = true
        stoppedByTimeout = false
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val accounts = runCatching { SecureAccountStore(applicationContext).listAccounts() }.getOrDefault(emptyList())
        if (accounts.isEmpty()) {
            _statusFlow.value = WakeListenerStatus(WakeListenerMode.IDLE, 0, 0)
            stopSelf()
            return START_NOT_STICKY
        }

        if (isFcmPrimaryActive(applicationContext)) {
            _statusFlow.value = WakeListenerStatus(
                WakeListenerMode.FCM_PRIMARY,
                0,
                accounts.size,
                "FCM push active (primary)"
            )
            stopSelf()
            return START_NOT_STICKY
        }

        val notif = NotificationHelper.buildRelayServiceNotification(applicationContext, connectedIds.size, accounts.size)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NotificationHelper.RELAY_SERVICE_NOTIFICATION_ID,
                    notif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NotificationHelper.RELAY_SERVICE_NOTIFICATION_ID, notif)
            }
        } catch (_: Exception) {
            isRunning = false
            connectedStreamCount = 0
            val msg = "Background listener stopped — open app to reconnect."
            _statusFlow.value = WakeListenerStatus(WakeListenerMode.STOPPED, 0, accounts.size, msg)
            runCatching { NotificationHelper.showListenerStoppedNotification(applicationContext, msg) }
            stopSelf()
            return START_NOT_STICKY
        }

        NotificationHelper.cancelListenerStoppedNotification(applicationContext)
        reconcileStreams(accounts)
        return START_STICKY
    }

    override fun onTimeout(startId: Int) {
        handleForegroundTimeout()
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        handleForegroundTimeout()
    }

    private fun handleForegroundTimeout() {
        stoppedByTimeout = true
        val total = maxOf(jobsByAccount.size, 1)
        val msg = "Background listener stopped by Android — open app to reconnect."
        _statusFlow.value = WakeListenerStatus(WakeListenerMode.STOPPED_TIMEOUT, 0, total, msg)
        runCatching { NotificationHelper.showListenerStoppedNotification(applicationContext, msg) }
        stopSelf()
    }

    private fun reconcileStreams(accounts: List<PairedAccount>) {
        val desiredIds = accounts.map { it.id }.toSet()

        for (oldId in jobsByAccount.keys.toList()) {
            if (oldId !in desiredIds) {
                jobsByAccount.remove(oldId)?.cancel()
                activeSockets.remove(oldId)?.close(1000, "Account removed")
                connectedIds.remove(oldId)
            }
        }

        for (acct in accounts) {
            if (!jobsByAccount.containsKey(acct.id)) {
                jobsByAccount[acct.id] = scope.launch {
                    maintainAccountWakeStream(acct)
                }
            }
        }
        publishStreamState(accounts.size)
        updateServiceNotification(accounts.size)
    }

    private suspend fun maintainAccountWakeStream(account: PairedAccount) {
        val backoffMs = longArrayOf(3_000L, 6_000L, 12_000L, 25_000L, 30_000L)
        var attempt = 0

        while (currentCoroutineContext().isActive) {
            val closedSignal = CompletableDeferred<Unit>()
            val everOpened = AtomicBoolean(false)

            val wsUrl = buildWakeStreamUrl(account)
            val request = Request.Builder()
                .url(wsUrl)
                .header("X-DG-Routing-Id", account.deviceRoutingId)
                .header("X-DG-Routing-Secret", account.routingSecret)
                .build()

            val socket = httpClient.newWebSocket(request, object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    everOpened.set(true)
                    attempt = 0
                    connectedIds.add(account.id)
                    connectedStreamCount = connectedIds.size
                    publishStreamState(jobsByAccount.size)
                    updateServiceNotification(jobsByAccount.size)
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    handleOpaqueWakeMessage(text)
                }

                override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                    webSocket.close(1000, null)
                }

                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                    connectedIds.remove(account.id)
                    connectedStreamCount = connectedIds.size
                    publishStreamState(jobsByAccount.size)
                    updateServiceNotification(jobsByAccount.size)
                    closedSignal.complete(Unit)
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    connectedIds.remove(account.id)
                    connectedStreamCount = connectedIds.size
                    publishStreamState(jobsByAccount.size)
                    updateServiceNotification(jobsByAccount.size)
                    closedSignal.complete(Unit)
                }
            })

            activeSockets[account.id] = socket
            try {
                closedSignal.await()
            } finally {
                activeSockets.remove(account.id, socket)
                runCatching { socket.cancel() }
            }

            if (!currentCoroutineContext().isActive) break
            val wait = if (everOpened.get()) 3_000L else backoffMs[minOf(attempt, backoffMs.lastIndex)]
            attempt++
            delay(wait)
        }
    }

    private fun publishStreamState(totalAccounts: Int) {
        if (stoppedByTimeout) return
        val total = maxOf(totalAccounts, 0)
        val connected = connectedIds.size
        _statusFlow.value = when {
            total == 0 -> WakeListenerStatus(WakeListenerMode.IDLE, 0, 0)
            connected > 0 -> WakeListenerStatus(
                WakeListenerMode.STREAM_CONNECTED,
                connected,
                total,
                "Connected ($connected/$total live stream active)"
            )
            else -> WakeListenerStatus(
                WakeListenerMode.STREAM_CONNECTING,
                0,
                total,
                "Connecting to Relay…"
            )
        }
    }

    private fun handleOpaqueWakeMessage(rawJson: String) {
        runCatching {
            val obj = json.parseToJsonElement(rawJson).jsonObject
            val type = obj["type"]?.jsonPrimitive?.content ?: return
            if (!type.equals("dg_wake", ignoreCase = true)) return
            val challengeId = obj["challengeId"]?.jsonPrimitive?.content?.trim().orEmpty()
            if (challengeId.isNotEmpty()) {
                NotificationHelper.showSignInRequestNotification(applicationContext, challengeId)
            }
        }
    }

    private fun buildWakeStreamUrl(account: PairedAccount): String {
        val base = account.relayUrl.trim().trimEnd('/')
        val wsBase = when {
            base.startsWith("https://", ignoreCase = true) -> "wss://" + base.substring(8)
            base.startsWith("http://", ignoreCase = true) -> "ws://" + base.substring(7)
            else -> base
        }
        return "$wsBase/v1/t/${account.tenantId}/wake-stream"
    }

    private fun updateServiceNotification(totalAccounts: Int) {
        runCatching {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(
                NotificationHelper.RELAY_SERVICE_NOTIFICATION_ID,
                NotificationHelper.buildRelayServiceNotification(applicationContext, connectedIds.size, maxOf(totalAccounts, 1))
            )
        }
    }

    override fun onDestroy() {
        val totalBefore = jobsByAccount.size
        isRunning = false
        connectedStreamCount = 0
        for (ws in activeSockets.values) runCatching { ws.close(1000, "Service stopped") }
        activeSockets.clear()
        connectedIds.clear()
        jobsByAccount.clear()
        scope.cancel()
        httpClient.dispatcher.executorService.shutdown()

        if (!stoppedByTimeout && _statusFlow.value.mode !in setOf(
                WakeListenerMode.IDLE,
                WakeListenerMode.FCM_PRIMARY,
                WakeListenerMode.STOPPED_BOOT_RESTRICTED
            )
        ) {
            val accountsCount = runCatching { SecureAccountStore(applicationContext).listAccounts().size }
                .getOrDefault(totalBefore)
            if (accountsCount > 0 && !isFcmPrimaryActive(applicationContext)) {
                _statusFlow.value = WakeListenerStatus(
                    WakeListenerMode.STOPPED,
                    0,
                    accountsCount,
                    "Background listener stopped — open app to reconnect."
                )
            }
        }
        super.onDestroy()
    }
}
