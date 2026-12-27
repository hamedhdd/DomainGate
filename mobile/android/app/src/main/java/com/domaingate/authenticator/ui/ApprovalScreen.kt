package com.domaingate.authenticator.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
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
 * Full-screen FLAG_SECURE sign-in approval view.
 * - Default everyday flow: One-Tap "Approve" -> triggers hardware BiometricPrompt (CryptoObject) -> signs DGv2.
 * - Optional policy flow: If requireNumberMatch == true (e.g. first registration or Tier-0 admin rule),
 *   prompts for the 2-digit number shown on the Windows screen before unlocking biometrics.
 * - Anti-MFA-fatigue: Prominent context card + Deny + "No, this wasn't me" (triggers SIEM fraud alert).
 */
@Composable
fun ApprovalScreen(
    challengeUi: PendingChallengeUi,
    isSubmitting: Boolean,
    errorMessage: String?,
    onApprove: (matchNumber: String) -> Unit,
    onDeny: (fraudReported: Boolean) -> Unit
) {
    val d = challengeUi.details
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
    val canApprove = !isSubmitting && !expired && (!d.requireNumberMatch || matchInput.trim().length == 2)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GraphiteInk)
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
                    color = if (d.isSelfService) WarnAmber else SteelCobalt
                ) {
                    Text(
                        if (d.isSelfService) "SELF-SERVICE FACTOR CHANGE" else "WINDOWS SIGN-IN REQUEST",
                        color = Color.White,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
                Text(
                    if (expired) "Expired" else "${remainingSeconds}s left",
                    color = if (remainingSeconds <= 15) Color(0xFFFCA5A5) else Color(0xFFD1D5DB),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }

            Text(
                if (d.isSelfService) "Approve adding a new MFA factor?" else "Approve this Windows sign-in?",
                color = Color.White,
                fontSize = 24.sp,
                fontWeight = FontWeight.SemiBold
            )

            // Live expiration progress track
            LinearProgressIndicator(
                progress = { (remainingSeconds / 60f).coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth().height(5.dp),
                color = if (remainingSeconds <= 15) DenyRed else SteelCobalt,
                trackColor = Color(0xFF2D323B)
            )

            // High-contrast context card (decrypted E2EE on device)
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = CardWhite,
                border = BorderStroke(1.dp, HairlineBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    DetailRow("Account", d.user, mono = true)
                    HorizontalDivider(color = HairlineBorder)
                    DetailRow("Workstation / Server", d.machineName, mono = true)
                    HorizontalDivider(color = HairlineBorder)
                    DetailRow("Sign-in Type", formatScenario(d.scenario))
                    HorizontalDivider(color = HairlineBorder)
                    DetailRow("Source IP", d.clientIp.ifBlank { "Internal network" }, mono = true)
                }
            }

            if (d.requireNumberMatch) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = CardWhite,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            "Enter the 2-digit number shown on your Windows screen",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                            color = GraphiteInk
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
                Text(errorMessage, color = Color(0xFFFCA5A5), fontSize = 13.sp)
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(
                onClick = { onApprove(if (d.requireNumberMatch) matchInput.trim() else "") },
                enabled = canApprove,
                colors = ButtonDefaults.buttonColors(containerColor = ApproveGreen),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp)
            ) {
                if (isSubmitting) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = Color.White, strokeWidth = 2.dp)
                    Spacer(Modifier.width(10.dp))
                }
                Text("Approve with biometrics", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = { onDeny(false) },
                    enabled = !isSubmitting && !expired,
                    border = BorderStroke(1.dp, Color(0xFF4B5563)),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f).height(48.dp)
                ) {
                    Text("Deny", color = Color.White)
                }

                Button(
                    onClick = { onDeny(true) },
                    enabled = !isSubmitting && !expired,
                    colors = ButtonDefaults.buttonColors(containerColor = DenyRed),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f).height(48.dp)
                ) {
                    Text("This wasn't me", color = Color.White)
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
