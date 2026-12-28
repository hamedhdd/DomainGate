package com.domaingate.authenticator

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.domaingate.authenticator.crypto.HardwareKeyManager
import com.domaingate.authenticator.data.*
import com.domaingate.authenticator.network.RelayApiClient
import com.domaingate.authenticator.push.NotificationHelper
import com.domaingate.authenticator.push.RelayWakeService
import com.domaingate.authenticator.ui.*
import com.google.firebase.messaging.FirebaseMessaging
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.tasks.await
import java.util.UUID

/**
 * Account management & diagnostics activity.
 * NEVER shown over the lock screen (no showWhenLocked / turnScreenOn).
 * All sign-in approvals open in isolated ApprovalActivity.
 */
class MainActivity : FragmentActivity() {
    private lateinit var keyManager: HardwareKeyManager
    private lateinit var accountStore: SecureAccountStore
    private lateinit var relayApi: RelayApiClient

    private val accountsState = mutableStateListOf<PairedAccount>()
    private var incomingPairUriState by mutableStateOf<String?>(null)
    private var showPairScreenState by mutableStateOf(false)
    private var selectedTabState by mutableIntStateOf(0)
    private var isRefreshingState by mutableStateOf(false)
    private var isSubmittingState by mutableStateOf(false)
    private var statusMessageState by mutableStateOf<String?>(null)
    private var errorMessageState by mutableStateOf<String?>(null)
    private var vaultLockedErrorState by mutableStateOf<String?>(null)
    private var lastLaunchedChallengeId: String? = null
    private val relayHealthMap = mutableStateMapOf<String, Result<RelayHealthResponse>>()

    private val notifPermLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        // User permission choice recorded; diagnostics view reflects current state.
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Prevent screenshots & recent-apps thumbnails across the entire authenticator app (FLAG_SECURE).
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        NotificationHelper.ensureChannels(this)
        keyManager = HardwareKeyManager(this)
        accountStore = SecureAccountStore(this)
        relayApi = RelayApiClient(keyManager)

        try {
            accountsState.addAll(accountStore.listAccounts())
        } catch (ex: AccountVaultException) {
            vaultLockedErrorState = ex.message
            statusMessageState = ex.message
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }

        handleIncomingIntent(intent)
        if (accountsState.isNotEmpty()) {
            RelayWakeService.syncServiceState(this)
            syncFcmTokensForAllAccounts()
        }

        setContent {
            val wakeStatus by RelayWakeService.statusFlow.collectAsState()
            DomainGateTheme {
                // Lightweight foreground check complements instant background RelayWakeService & FCM
                LaunchedEffect(accountsState.size, showPairScreenState) {
                    while (!showPairScreenState && accountsState.isNotEmpty()) {
                        if (!isSubmittingState) {
                            pollAllAccountsQuietly()
                        }
                        delay(4000)
                    }
                }

                if (showPairScreenState) {
                    PairScreen(
                        initialQrUri = incomingPairUriState,
                        isBusy = isSubmittingState,
                        errorMessage = errorMessageState,
                        onConfirmPair = { qr, devName -> performPairing(qr, devName) },
                        onCancel = {
                            showPairScreenState = false
                            incomingPairUriState = null
                            errorMessageState = null
                        }
                    )
                } else {
                    Scaffold(
                        bottomBar = {
                            NavigationBar {
                                NavigationBarItem(
                                    selected = selectedTabState == 0,
                                    onClick = { selectedTabState = 0 },
                                    icon = { Icon(Icons.Rounded.AccountCircle, contentDescription = "Accounts") },
                                    label = { Text("Accounts") }
                                )
                                NavigationBarItem(
                                    selected = selectedTabState == 1,
                                    onClick = {
                                        selectedTabState = 1
                                        runRelayDiagnostics()
                                    },
                                    icon = { Icon(Icons.Rounded.MonitorHeart, contentDescription = "Diagnostics") },
                                    label = { Text("Diagnostics") }
                                )
                            }
                        }
                    ) { pad ->
                        Box(Modifier.padding(pad)) {
                            if (selectedTabState == 0) {
                                AccountsScreen(
                                    accounts = accountsState,
                                    wakeStatus = wakeStatus,
                                    isRefreshing = isRefreshingState,
                                    statusMessage = statusMessageState,
                                    onRefreshNow = { pollAllAccountsInteractive() },
                                    onReconnectListener = {
                                        RelayWakeService.syncServiceState(this@MainActivity)
                                        syncFcmTokensForAllAccounts()
                                    },
                                    onAddAccount = {
                                        if (vaultLockedErrorState != null) {
                                            statusMessageState = vaultLockedErrorState
                                        } else {
                                            errorMessageState = null
                                            incomingPairUriState = null
                                            showPairScreenState = true
                                        }
                                    },
                                    onRemoveAccount = { acct ->
                                        try {
                                            accountStore.removeAccount(acct.id)
                                            keyManager.deleteAccountKeys(acct.id)
                                            accountsState.removeAll { it.id == acct.id }
                                            RelayWakeService.syncServiceState(this@MainActivity)
                                            statusMessageState = "Removed ${acct.userDisplay}."
                                        } catch (ex: AccountVaultException) {
                                            statusMessageState = ex.message
                                        }
                                    }
                                )
                            } else {
                                StatusDiagnosticsScreen(
                                    accounts = accountsState,
                                    wakeStatus = wakeStatus,
                                    healthByRelay = relayHealthMap,
                                    isChecking = isRefreshingState,
                                    onReconnectListener = {
                                        RelayWakeService.syncServiceState(this@MainActivity)
                                        syncFcmTokensForAllAccounts()
                                    },
                                    onRunDiagnostics = { runRelayDiagnostics() }
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (accountsState.isNotEmpty()) {
            // Returning to foreground always allows reconnecting the fallback wake listener if Android 15 paused it.
            RelayWakeService.syncServiceState(this)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val dataUri = intent?.dataString
        if (!dataUri.isNullOrBlank() && dataUri.startsWith("domaingate://pair", ignoreCase = true)) {
            incomingPairUriState = dataUri
            showPairScreenState = true
        }
    }

    private fun openApprovalActivity(challengeId: String) {
        val intent = Intent(this, ApprovalActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(ApprovalActivity.EXTRA_CHALLENGE_ID, challengeId)
        }
        startActivity(intent)
    }

    private fun performPairing(qr: PairingQrPayload, deviceName: String) {
        lifecycleScope.launch {
            isSubmittingState = true
            errorMessageState = null
            val accountId = UUID.randomUUID().toString()
            try {
                val strongBox = keyManager.provisionAccountKeys(accountId)
                val res = relayApi.pairDevice(qr, accountId, deviceName).getOrThrow()
                val paired = PairedAccount(
                    id = accountId,
                    relayUrl = qr.relayUrl.trimEnd('/'),
                    tenantId = res.tenantId,
                    domain = qr.domain,
                    username = qr.username,
                    userDisplay = res.user,
                    deviceId = res.deviceId,
                    deviceName = res.deviceName,
                    deviceBearerToken = res.deviceBearerToken,
                    deviceRoutingId = res.deviceRoutingId,
                    routingSecret = res.routingSecret,
                    serverSignPubKeyB64 = res.serverSignPubKeyB64,
                    serverKeyFingerprint = res.serverKeyFingerprint,
                    strongBoxBacked = strongBox,
                    pairedAtEpochMs = System.currentTimeMillis()
                )
                accountStore.upsertAccount(paired)
                accountsState.clear()
                accountsState.addAll(accountStore.listAccounts())

                // Register FCM as primary wake path ONLY when every paired account's Relay confirms fcmEnabled=true.
                val fcmActiveForNew = registerCurrentFcmTokenForAccount(paired)
                val allFcmActive = if (accountsState.size <= 1) {
                    fcmActiveForNew
                } else {
                    fcmActiveForNew && checkAllAccountsFcmEnabled()
                }
                accountStore.markFcmRegisteredForRelay(allFcmActive)
                RelayWakeService.syncServiceState(this@MainActivity)

                showPairScreenState = false
                incomingPairUriState = null
                val pushNote = if (allFcmActive) "FCM push active" else "Relay wake-stream active"
                statusMessageState = "Paired ${paired.userDisplay} (${if (strongBox) "StrongBox" else "Keystore TEE"} · $pushNote)."
            } catch (ex: Exception) {
                keyManager.deleteAccountKeys(accountId)
                errorMessageState = ex.message ?: "Pairing failed."
            } finally {
                isSubmittingState = false
            }
        }
    }

    private suspend fun fetchCurrentFcmToken(): String? {
        return try {
            val token = FirebaseMessaging.getInstance().token.await()?.trim()
            if (!token.isNullOrEmpty()) {
                accountStore.saveLastFcmToken(token)
                token
            } else {
                accountStore.loadLastFcmToken()
            }
        } catch (_: Exception) {
            accountStore.loadLastFcmToken()
        }
    }

    private suspend fun registerCurrentFcmTokenForAccount(account: PairedAccount): Boolean {
        val token = fetchCurrentFcmToken() ?: return false
        return relayApi.registerPushToken(account, token).getOrDefault(false)
    }

    private suspend fun checkAllAccountsFcmEnabled(): Boolean {
        val token = fetchCurrentFcmToken() ?: return false
        val currentAccounts = accountsState.toList()
        if (currentAccounts.isEmpty()) return false
        for (acct in currentAccounts) {
            if (!relayApi.registerPushToken(acct, token).getOrDefault(false)) {
                return false
            }
        }
        return true
    }

    private fun syncFcmTokensForAllAccounts() {
        lifecycleScope.launch {
            val token = fetchCurrentFcmToken()
            if (token == null) {
                accountStore.markFcmRegisteredForRelay(false)
                RelayWakeService.syncServiceState(this@MainActivity)
                return@launch
            }
            val currentAccounts = accountsState.toList()
            if (currentAccounts.isEmpty()) return@launch
            var allFcmEnabled = true
            for (acct in currentAccounts) {
                if (!relayApi.registerPushToken(acct, token).getOrDefault(false)) {
                    allFcmEnabled = false
                }
            }
            accountStore.markFcmRegisteredForRelay(allFcmEnabled)
            RelayWakeService.syncServiceState(this@MainActivity)
        }
    }

    private suspend fun pollAllAccountsQuietly() {
        for (acct in accountsState.toList()) {
            val res = relayApi.fetchPendingChallenges(acct)
            val first = res.getOrNull()?.firstOrNull()
            if (first != null && first.details.challengeId != lastLaunchedChallengeId) {
                lastLaunchedChallengeId = first.details.challengeId
                openApprovalActivity(first.details.challengeId)
                return
            }
        }
    }

    private fun pollAllAccountsInteractive() {
        lifecycleScope.launch {
            isRefreshingState = true
            statusMessageState = null
            var foundId: String? = null
            var lastErr: String? = null
            for (acct in accountsState.toList()) {
                val res = relayApi.fetchPendingChallenges(acct)
                res.onSuccess { list ->
                    if (list.isNotEmpty() && foundId == null) {
                        foundId = list.first().details.challengeId
                    }
                }.onFailure { lastErr = it.message }
            }
            if (foundId != null) {
                lastLaunchedChallengeId = foundId
                openApprovalActivity(foundId!!)
            } else {
                statusMessageState = lastErr ?: "No pending sign-in requests right now."
            }
            isRefreshingState = false
        }
    }

    private fun runRelayDiagnostics() {
        lifecycleScope.launch {
            isRefreshingState = true
            for (url in accountsState.map { it.relayUrl }.distinct()) {
                relayHealthMap[url] = relayApi.checkHealth(url)
            }
            isRefreshingState = false
        }
    }
}
