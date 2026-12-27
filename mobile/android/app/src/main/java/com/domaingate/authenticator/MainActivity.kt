package com.domaingate.authenticator

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.domaingate.authenticator.crypto.HardwareKeyManager
import com.domaingate.authenticator.crypto.RelayCrypto
import com.domaingate.authenticator.data.*
import com.domaingate.authenticator.network.RelayApiClient
import com.domaingate.authenticator.push.NotificationHelper
import com.domaingate.authenticator.ui.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Base64
import java.util.UUID

class MainActivity : FragmentActivity() {
    private lateinit var keyManager: HardwareKeyManager
    private lateinit var accountStore: SecureAccountStore
    private lateinit var relayApi: RelayApiClient

    private val accountsState = mutableStateListOf<PairedAccount>()
    private var activeChallengeState by mutableStateOf<PendingChallengeUi?>(null)
    private var incomingPairUriState by mutableStateOf<String?>(null)
    private var showPairScreenState by mutableStateOf(false)
    private var selectedTabState by mutableIntStateOf(0)
    private var isRefreshingState by mutableStateOf(false)
    private var isSubmittingState by mutableStateOf(false)
    private var statusMessageState by mutableStateOf<String?>(null)
    private var errorMessageState by mutableStateOf<String?>(null)
    private val relayHealthMap = mutableStateMapOf<String, Result<RelayHealthResponse>>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Prevent screenshots & recent-apps thumbnails across the entire authenticator app (FLAG_SECURE).
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        NotificationHelper.ensureChannel(this)
        keyManager = HardwareKeyManager(this)
        accountStore = SecureAccountStore(this)
        relayApi = RelayApiClient(keyManager)

        accountsState.addAll(accountStore.listAccounts())
        handleIncomingIntent(intent)

        setContent {
            DomainGateTheme {
                // Foreground 4-second poll so approvals work seamlessly even without FCM delivery.
                LaunchedEffect(accountsState.size, showPairScreenState) {
                    while (!showPairScreenState && accountsState.isNotEmpty()) {
                        if (activeChallengeState == null && !isSubmittingState) {
                            pollAllAccountsQuietly()
                        }
                        delay(4000)
                    }
                }

                val challenge = activeChallengeState
                when {
                    challenge != null -> {
                        ApprovalScreen(
                            challengeUi = challenge,
                            isSubmitting = isSubmittingState,
                            errorMessage = errorMessageState,
                            onApprove = { matchNum -> triggerBiometricAndSubmit(challenge, approved = true, matchNumber = matchNum, fraudReported = false) },
                            onDeny = { fraud -> triggerBiometricAndSubmit(challenge, approved = false, matchNumber = "", fraudReported = fraud) }
                        )
                    }

                    showPairScreenState -> {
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
                    }

                    else -> {
                        Scaffold(
                            bottomBar = {
                                NavigationBar {
                                    NavigationBarItem(
                                        selected = selectedTabState == 0,
                                        onClick = { selectedTabState = 0 },
                                        icon = {},
                                        label = { Text("Accounts") }
                                    )
                                    NavigationBarItem(
                                        selected = selectedTabState == 1,
                                        onClick = {
                                            selectedTabState = 1
                                            runRelayDiagnostics()
                                        },
                                        icon = {},
                                        label = { Text("Diagnostics") }
                                    )
                                }
                            }
                        ) { pad ->
                            Box(Modifier.padding(pad)) {
                                if (selectedTabState == 0) {
                                    AccountsScreen(
                                        accounts = accountsState,
                                        isRefreshing = isRefreshingState,
                                        statusMessage = statusMessageState,
                                        onRefreshNow = { pollAllAccountsInteractive() },
                                        onAddAccount = {
                                            errorMessageState = null
                                            incomingPairUriState = null
                                            showPairScreenState = true
                                        },
                                        onRemoveAccount = { acct ->
                                            keyManager.deleteAccountKeys(acct.id)
                                            accountStore.removeAccount(acct.id)
                                            accountsState.removeAll { it.id == acct.id }
                                            statusMessageState = "Removed ${acct.userDisplay}."
                                        }
                                    )
                                } else {
                                    StatusDiagnosticsScreen(
                                        accounts = accountsState,
                                        healthByRelay = relayHealthMap,
                                        isChecking = isRefreshingState,
                                        onRunDiagnostics = { runRelayDiagnostics() }
                                    )
                                }
                            }
                        }
                    }
                }
            }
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
        } else if (intent?.hasExtra("challengeId") == true) {
            pollAllAccountsInteractive()
        }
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
                showPairScreenState = false
                incomingPairUriState = null
                statusMessageState = "Paired ${paired.userDisplay} (${if (strongBox) "StrongBox" else "Keystore TEE"})."
            } catch (ex: Exception) {
                keyManager.deleteAccountKeys(accountId)
                errorMessageState = ex.message ?: "Pairing failed."
            } finally {
                isSubmittingState = false
            }
        }
    }

    /**
     * Prompts the user for biometric / device credential unlock bound directly to the hardware
     * AndroidKeyStore ECDSA Signature via BiometricPrompt.CryptoObject, then signs DGv2 and submits via Relay.
     */
    private fun triggerBiometricAndSubmit(
        challengeUi: PendingChallengeUi,
        approved: Boolean,
        matchNumber: String,
        fraudReported: Boolean
    ) {
        errorMessageState = null
        val d = challengeUi.details
        val acct = challengeUi.account

        val signatureObj = try {
            keyManager.createBiometricSignatureObject(acct.id)
        } catch (ex: Exception) {
            errorMessageState = "Hardware key unavailable (biometrics changed? Re-pair account): ${ex.message}"
            return
        }

        val canonical = RelayCrypto.buildApprovalPayloadV2(
            tenantId = acct.tenantId,
            challengeId = d.challengeId,
            challengeNonce = d.challengeNonce,
            matchNumber = matchNumber,
            approved = approved,
            fraudReported = fraudReported
        )

        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val unlockedSig = result.cryptoObject?.signature
                    if (unlockedSig == null) {
                        errorMessageState = "Biometric verification did not unlock hardware signing key."
                        return
                    }
                    lifecycleScope.launch {
                        isSubmittingState = true
                        try {
                            unlockedSig.update(canonical.toByteArray(Charsets.UTF_8))
                            val sigB64 = Base64.getEncoder().encodeToString(unlockedSig.sign())
                            val resp = relayApi.submitDecision(
                                account = acct,
                                challengeId = d.challengeId,
                                approved = approved,
                                matchNumber = matchNumber,
                                signatureDerB64 = sigB64,
                                fraudReported = fraudReported
                            ).getOrThrow()
                            activeChallengeState = null
                            statusMessageState = resp.message
                        } catch (ex: Exception) {
                            errorMessageState = ex.message ?: "Failed to submit signed decision."
                        } finally {
                            isSubmittingState = false
                        }
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON
                    ) {
                        errorMessageState = "Biometric error: $errString"
                    }
                }
            }
        )

        val promptTitle = when {
            approved -> "Approve sign-in to ${d.machineName}"
            fraudReported -> "Confirm fraud report"
            else -> "Confirm sign-in denial"
        }

        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(promptTitle)
            .setSubtitle("${d.user} · ${d.scenario}")

        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
            infoBuilder.setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
        } else {
            infoBuilder
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
        }

        prompt.authenticate(infoBuilder.build(), BiometricPrompt.CryptoObject(signatureObj))
    }

    private suspend fun pollAllAccountsQuietly() {
        for (acct in accountsState.toList()) {
            val res = relayApi.fetchPendingChallenges(acct)
            val first = res.getOrNull()?.firstOrNull()
            if (first != null) {
                activeChallengeState = first
                return
            }
        }
    }

    private fun pollAllAccountsInteractive() {
        lifecycleScope.launch {
            isRefreshingState = true
            statusMessageState = null
            var found = false
            var lastErr: String? = null
            for (acct in accountsState.toList()) {
                val res = relayApi.fetchPendingChallenges(acct)
                res.onSuccess { list ->
                    if (list.isNotEmpty() && !found) {
                        activeChallengeState = list.first()
                        found = true
                    }
                }.onFailure { lastErr = it.message }
            }
            if (!found) {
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
