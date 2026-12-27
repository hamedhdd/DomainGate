package com.domaingate.authenticator.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.domaingate.authenticator.data.PendingChallengeUi
import kotlinx.coroutines.delay
import java.time.Duration
import java.time.Instant

/**
 * Full-screen FLAG_SECURE sign-in approval view (follows device Light/Dark theme).
 * - Default secure flow (requireNumberMatch == true): presents 3 shuffled 2-digit numbers
 *   derived server-side inside the ECIES envelope; tapping the matching number shown on Windows
 *   immediately triggers hardware BiometricPrompt (CryptoObject) and signs DGv2.
 * - Backwards-compatible fallback: if matchNumberChoices is empty on an older server, offers
 *   a 2-digit numeric input box.
 * - Opt-in local unlock flow (requireNumberMatch == false): One-Tap "Approve with biometrics".
 * - Anti-MFA-fatigue: Prominent context card + Deny + "This wasn't me" (SIEM fraud alert).
 */
@Composable
fun ApprovalScreen(
    challengeUi: PendingChallengeUi,
    isSubmitting: Boolean,
    errorMessage: String?,
    onApprove: (matchNumber: String) -> Unit,
    onDeny: (fraudReported: Boolean) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val dark = isSystemInDarkTheme()
    val approveColor = if (dark) ApproveGreenDark else ApproveGreen
    val denyColor = if (dark) DenyRedDark else DenyRed
    val warnColor = if (dark) WarnAmberDark else WarnAmber

    val d = challengeUi.details
    val hasThreeChoices = d.requireNumberMatch && d.matchNumberChoices.size == 3
    var matchInput by remember(d.challengeId) { mutableStateOf("") }
    var remainingSeconds by remember(d.challengeId) { mutableLongStateOf(60L) }

    LaunchedEffect(d.challengeId, d.expiresAtUtc) {
        val exp = runCatching { Instant.parse(d.expiresAtUtc) }.getOrNull() ?: Instant.now().plusSeconds(60)
        while (true) {
            val sec = Duration.between(Instant.now(), exp).seconds.coerceAtLeast(0)
            remainingSeconds = sec
            if (sec <= 0L) break
            delay(1000)
        }
    }

    val expired = remainingSeconds <= 0L
    val canApproveFallback = !isSubmitting && !expired && (!d.requireNumberMatch || matchInput.trim().length == 2)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(cs.background)
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = if (d.isSelfService) warnColor else cs.primary
                ) {
                    Text(
                        if (d.isSelfService) "Self-service factor change" else "Windows sign-in request",
                        color = Color.White,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
                Text(
                    if (expired) "Expired" else "${remainingSeconds}s left",
                    color = if (remainingSeconds <= 15) denyColor else cs.onSurfaceVariant,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }

            Text(
                if (d.isSelfService) "Approve adding a new MFA factor?" else "Approve this Windows sign-in?",
                color = cs.onBackground,
                fontSize = 23.sp,
                fontWeight = FontWeight.SemiBold
            )

            LinearProgressIndicator(
                progress = { (remainingSeconds / 60f).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().height(5.dp),
                color = if (remainingSeconds <= 15) denyColor else cs.primary,
                trackColor = cs.surfaceVariant
            )

            // High-contrast ECIES-decrypted context card
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = cs.surface,
                border = BorderStroke(1.dp, cs.outline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    DetailRow("Account", d.user, mono = true)
                    HorizontalDivider(color = cs.outline)
                    DetailRow("Workstation / Server", d.machineName, mono = true)
                    HorizontalDivider(color = cs.outline)
                    DetailRow("Sign-in type", formatScenario(d.scenario))
                    HorizontalDivider(color = cs.outline)
                    DetailRow("Source IP", d.clientIp.ifBlank { "Local console" }, mono = true)
                }
            }

            // 3-number tap selection (default) OR fallback 2-digit entry if older server omits choices
            if (hasThreeChoices) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = cs.surface,
                    border = BorderStroke(1.dp, cs.outline),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(
                            "Tap the matching number shown on your Windows screen",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                            color = cs.onSurface
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            d.matchNumberChoices.forEach { choice ->
                                Button(
                                    onClick = { onApprove(choice) },
                                    enabled = !isSubmitting && !expired,
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = cs.primary,
                                        contentColor = cs.onPrimary
                                    ),
                                    shape = RoundedCornerShape(12.dp),
                                    modifier = Modifier.weight(1f).height(68.dp)
                                ) {
                                    if (isSubmitting) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(18.dp),
                                            color = cs.onPrimary,
                                            strokeWidth = 2.dp
                                        )
                                    } else {
                                        Text(
                                            choice,
                                            fontSize = 24.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            fontFamily = FontFamily.Monospace
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (d.requireNumberMatch) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = cs.surface,
                    border = BorderStroke(1.dp, cs.outline),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "Enter the 2-digit number shown on your Windows screen",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                            color = cs.onSurface
                        )
                        OutlinedTextField(
                            value = matchInput,
                            onValueChange = { if (it.length <= 2 && it.all(Char::isDigit)) matchInput = it },
                            placeholder = { Text("00") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.width(120.dp)
                        )
                    }
                }
            }

            if (errorMessage != null) {
                Text(errorMessage, color = denyColor, fontSize = 13.sp)
            }
        }

        Spacer(Modifier.height(16.dp))

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (!hasThreeChoices) {
                Button(
                    onClick = { onApprove(if (d.requireNumberMatch) matchInput.trim() else "") },
                    enabled = canApproveFallback,
                    colors = ButtonDefaults.buttonColors(containerColor = approveColor, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().height(52.dp)
                ) {
                    if (isSubmitting) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), color = Color.White, strokeWidth = 2.dp)
                        Spacer(Modifier.width(10.dp))
                    }
                    Text("Approve with biometrics", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = { onDeny(false) },
                    enabled = !isSubmitting && !expired,
                    border = BorderStroke(1.dp, cs.outline),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f).height(48.dp)
                ) {
                    Text("Deny", color = cs.onBackground)
                }

                Button(
                    onClick = { onDeny(true) },
                    enabled = !isSubmitting && !expired,
                    colors = ButtonDefaults.buttonColors(containerColor = denyColor, contentColor = Color.White),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f).height(48.dp)
                ) {
                    Text("This wasn't me")
                }
            }
        }
    }
}

private fun formatScenario(raw: String): String = when (raw) {
    "RemoteDesktop" -> "Remote Desktop (RDP)"
    "InteractiveLogon" -> "Windows Interactive Logon"
    "WorkstationUnlock" -> "Workstation Unlock"
    "UacElevation" -> "Administrator UAC Elevation"
    else -> raw
}
