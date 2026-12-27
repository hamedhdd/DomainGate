package com.domaingate.authenticator

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.domaingate.authenticator.crypto.HardwareKeyManager
import com.domaingate.authenticator.crypto.RelayCrypto
import com.domaingate.authenticator.data.*
import com.domaingate.authenticator.network.RelayApiClient
import com.domaingate.authenticator.push.NotificationHelper
import com.domaingate.authenticator.ui.ApprovalScreen
import com.domaingate.authenticator.ui.DomainGateTheme
import kotlinx.coroutines.launch
import java.util.Base64

/**
 * Isolated activity dedicated solely to reviewing and signing Windows/AD MFA push requests.
 * - Only this activity has showWhenLocked / turnScreenOn (MainActivity never opens over lock screen).
 * - While KeyguardManager.isKeyguardLocked is true, ZERO challenge details are fetched or decrypted;
 *   only "Sign-in request — unlock to review" is displayed while requestDismissKeyguard() runs.
 * - Once unlocked, fetches and decrypts the ECIES challenge, prompts 3-number selection + hardware
 *   BiometricPrompt (CryptoObject), submits the signed DGv2 decision, and exits via finishAndRemoveTask().
 */
class ApprovalActivity : FragmentActivity() {
    companion object {
        const val EXTRA_CHALLENGE_ID = "challengeId"
    }

    private lateinit var keyManager: HardwareKeyManager
    private lateinit var accountStore: SecureAccountStore
    private lateinit var relayApi: RelayApiClient
    private lateinit var keyguardManager: KeyguardManager

    private var isDeviceLockedState by mutableStateOf(true)
    private var isLoadingState by mutableStateOf(false)
    private var isSubmittingState by mutableStateOf(false)
    private var activeChallengeState by mutableStateOf<PendingChallengeUi?>(null)
    private var errorMessageState by mutableStateOf<String?>(null)
    private var completedMessageState by mutableStateOf<String?>(null)
    private var requestedChallengeId: String? = null
    private var dismissRequestedOnce = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Block screenshots & recent-apps snapshots on the approval activity
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        }

        keyManager = HardwareKeyManager(this)
        accountStore = SecureAccountStore(this)
        relayApi = RelayApiClient(keyManager)
        keyguardManager = getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager

        requestedChallengeId = intent?.getStringExtra(EXTRA_CHALLENGE_ID)
        refreshLockStateAndProceed()

        setContent {
            DomainGateTheme {
                when {
                    isDeviceLockedState -> {
                        LockedPrivacyGateScreen(
                            onUnlockClick = { requestUnlockKeyguard() },
                            onDismiss = { finishAndRemoveTask() }
                        )
                    }

                    completedMessageState != null -> {
                        ResultOverlayScreen(
                            message = completedMessageState!!,
                            onClose = { finishAndRemoveTask() }
                        )
                    }

                    activeChallengeState != null -> {
                        val challenge = activeChallengeState!!
                        ApprovalScreen(
                            challengeUi = challenge,
                            isSubmitting = isSubmittingState,
                            errorMessage = errorMessageState,
                            onApprove = { chosenNumber ->
                                triggerBiometricAndSubmit(
                                    challengeUi = challenge,
                                    approved = true,
                                    matchNumber = chosenNumber,
                                    fraudReported = false
                                )
                            },
                            onDeny = { fraud ->
                                triggerBiometricAndSubmit(
                                    challengeUi = challenge,
                                    approved = false,
                                    matchNumber = "",
                                    fraudReported = fraud
                                )
                            }
                        )
                    }

                    isLoadingState -> {
                        LoadingApprovalScreen()
                    }

                    else -> {
                        ResultOverlayScreen(
                            message = errorMessageState ?: "This sign-in request has already expired or been handled.",
                            onClose = { finishAndRemoveTask() }
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        requestedChallengeId = intent.getStringExtra(EXTRA_CHALLENGE_ID)
        completedMessageState = null
        errorMessageState = null
        refreshLockStateAndProceed()
    }

    override fun onResume() {
        super.onResume()
        val nowLocked = keyguardManager.isKeyguardLocked
        if (isDeviceLockedState && !nowLocked) {
            isDeviceLockedState = false
            loadPendingChallenge()
        }
    }

    private fun refreshLockStateAndProceed() {
        val locked = keyguardManager.isKeyguardLocked
        isDeviceLockedState = locked
        if (locked) {
            if (!dismissRequestedOnce) {
                dismissRequestedOnce = true
                requestUnlockKeyguard()
            }
        } else {
            loadPendingChallenge()
        }
    }

    private fun requestUnlockKeyguard() {
        if (!keyguardManager.isKeyguardLocked) {
            isDeviceLockedState = false
            loadPendingChallenge()
            return
        }
        keyguardManager.requestDismissKeyguard(
            this,
            object : KeyguardManager.KeyguardDismissCallback() {
                override fun onDismissSucceeded() {
                    runOnUiThread {
                        isDeviceLockedState = false
                        loadPendingChallenge()
                    }
                }

                override fun onDismissCancelled() {
                    runOnUiThread {
                        isDeviceLockedState = keyguardManager.isKeyguardLocked
                    }
                }

                override fun onDismissError() {
                    runOnUiThread {
                        isDeviceLockedState = keyguardManager.isKeyguardLocked
                    }
                }
            }
        )
    }

    private fun loadPendingChallenge() {
        if (keyguardManager.isKeyguardLocked) {
            isDeviceLockedState = true
            return
        }
        lifecycleScope.launch {
            isLoadingState = true
            errorMessageState = null
            try {
                val accounts = accountStore.listAccounts()
                val targetId = requestedChallengeId?.replace("-", "")?.lowercase()
                var matched: PendingChallengeUi? = null
                var fallbackFirst: PendingChallengeUi? = null
                var lastErr: String? = null

                for (acct in accounts) {
                    val res = relayApi.fetchPendingChallenges(acct)
                    res.onSuccess { list ->
                        if (fallbackFirst == null && list.isNotEmpty()) {
                            fallbackFirst = list.first()
                        }
                        if (!targetId.isNullOrBlank() && matched == null) {
                            matched = list.firstOrNull {
                                it.details.challengeId.replace("-", "").lowercase() == targetId
                            }
                        }
                    }.onFailure { lastErr = it.message }
                }

                if (!targetId.isNullOrBlank()) {
                    // Never substitute a different sign-in request when launched for a specific notification.
                    activeChallengeState = matched
                    if (matched == null) {
                        if (lastErr != null) {
                            errorMessageState = lastErr
                        } else {
                            completedMessageState = "This sign-in request has expired or was already handled."
                        }
                    }
                } else {
                    activeChallengeState = fallbackFirst
                    if (activeChallengeState == null && lastErr != null) {
                        errorMessageState = lastErr
                    }
                }
            } catch (ex: Exception) {
                errorMessageState = ex.message ?: "Unable to load sign-in request."
            } finally {
                isLoadingState = false
            }
        }
    }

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
                            NotificationHelper.cancelNotification(applicationContext, d.challengeId)
                            activeChallengeState = null
                            completedMessageState = if (resp.accepted) {
                                resp.message.ifBlank {
                                    if (approved) "Sign-in approved." else "Sign-in denied."
                                }
                            } else {
                                resp.message.ifBlank {
                                    "Wrong number — sign-in blocked. Try again on Windows."
                                }
                            }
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
            approved && matchNumber.isNotBlank() -> "Approve sign-in ($matchNumber) to ${d.machineName}"
            approved -> "Approve sign-in to ${d.machineName}"
            fraudReported -> "Confirm fraud report"
            else -> "Confirm sign-in denial"
        }

        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(promptTitle)
            .setSubtitle("${d.user} · ${d.scenario}")

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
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
}

@Composable
private fun LockedPrivacyGateScreen(onUnlockClick: () -> Unit, onDismiss: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(cs.background)
            .padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = cs.primaryContainer,
            modifier = Modifier.size(64.dp)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = Icons.Rounded.Lock,
                    contentDescription = null,
                    tint = cs.primary,
                    modifier = Modifier.size(30.dp)
                )
            }
        }
        Spacer(Modifier.height(20.dp))
        Text(
            "Sign-in request",
            fontSize = 22.sp,
            fontWeight = FontWeight.SemiBold,
            color = cs.onBackground
        )
        Spacer(Modifier.height(8.dp))
        Text(
            "Unlock your device to review sign-in details.",
            fontSize = 14.sp,
            color = cs.onSurfaceVariant,
            textAlign = TextAlign.Center
        )
        Spacer(Modifier.height(28.dp))
        Button(
            onClick = onUnlockClick,
            shape = RoundedCornerShape(10.dp),
            modifier = Modifier.fillMaxWidth().height(50.dp)
        ) {
            Text("Unlock to review", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
        }
        Spacer(Modifier.height(8.dp))
        TextButton(onClick = onDismiss) {
            Text("Dismiss")
        }
    }
}

@Composable
private fun LoadingApprovalScreen() {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(cs.background)
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        CircularProgressIndicator(color = cs.primary)
        Spacer(Modifier.height(16.dp))
        Text("Decrypting sign-in request…", color = cs.onSurfaceVariant, fontSize = 14.sp)
    }
}

@Composable
private fun ResultOverlayScreen(message: String, onClose: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(cs.background)
            .padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            message,
            fontSize = 16.sp,
            fontWeight = FontWeight.Medium,
            color = cs.onBackground,
            textAlign = TextAlign.Center
        )
        Spacer(Modifier.height(24.dp))
        Button(
            onClick = onClose,
            shape = RoundedCornerShape(10.dp),
            modifier = Modifier.fillMaxWidth().height(48.dp)
        ) {
            Text("Done")
        }
    }
}
