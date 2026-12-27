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
import kotlinx.coroutines.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.*
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lightweight zero-Firebase background push listener.
 * Maintains a low-overhead WSS:443 wake-stream per paired account to DomainGate.Relay
 * (/v1/t/{tenantId}/wake-stream) authenticated by the device's stateless routingSecret.
 *
 * When a Windows/RDP logon occurs, the Relay pushes an opaque { type: "dg_wake", challengeId }
 * frame immediately, firing a real high-priority Android push notification even when the app
 * is closed or the phone screen is locked — with ZERO Google Firebase dependency required.
 */
class RelayWakeService : Service() {
    companion object {
        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var connectedStreamCount: Int = 0
            private set

        fun syncServiceState(context: Context) {
            val accounts = runCatching { SecureAccountStore(context).listAccounts() }.getOrDefault(emptyList())
            val intent = Intent(context, RelayWakeService::class.java)
            if (accounts.isEmpty()) {
                context.stopService(intent)
            } else {
                runCatching { ContextCompat.startForegroundService(context, intent) }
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

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        isRunning = true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val accounts = runCatching { SecureAccountStore(applicationContext).listAccounts() }.getOrDefault(emptyList())
        if (accounts.isEmpty()) {
            stopSelf()
            return START_NOT_STICKY
        }

        val notif = NotificationHelper.buildRelayServiceNotification(applicationContext, connectedIds.size, accounts.size)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NotificationHelper.RELAY_SERVICE_NOTIFICATION_ID,
                notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NotificationHelper.RELAY_SERVICE_NOTIFICATION_ID, notif)
        }

        reconcileStreams(accounts)
        return START_STICKY
    }

    private fun reconcileStreams(accounts: List<PairedAccount>) {
        val desiredIds = accounts.map { it.id }.toSet()

        // Tear down removed accounts
        for (oldId in jobsByAccount.keys.toList()) {
            if (oldId !in desiredIds) {
                jobsByAccount.remove(oldId)?.cancel()
                activeSockets.remove(oldId)?.close(1000, "Account removed")
                connectedIds.remove(oldId)
            }
        }

        // Start persistent reconnect loops for new accounts
        for (acct in accounts) {
            if (!jobsByAccount.containsKey(acct.id)) {
                jobsByAccount[acct.id] = scope.launch {
                    maintainAccountWakeStream(acct)
                }
            }
        }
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
                    updateServiceNotification(jobsByAccount.size)
                    closedSignal.complete(Unit)
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    connectedIds.remove(account.id)
                    connectedStreamCount = connectedIds.size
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
        isRunning = false
        connectedStreamCount = 0
        for (ws in activeSockets.values) runCatching { ws.close(1000, "Service stopped") }
        activeSockets.clear()
        connectedIds.clear()
        jobsByAccount.clear()
        scope.cancel()
        httpClient.dispatcher.executorService.shutdown()
        super.onDestroy()
    }
}
