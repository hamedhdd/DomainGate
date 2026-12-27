package com.domaingate.authenticator.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.domaingate.authenticator.data.PairedAccount
import com.domaingate.authenticator.data.RelayHealthResponse
import com.domaingate.authenticator.push.WakeListenerMode
import com.domaingate.authenticator.push.WakeListenerStatus

@Composable
fun AccountsScreen(
    accounts: List<PairedAccount>,
    wakeStatus: WakeListenerStatus,
    isRefreshing: Boolean,
    statusMessage: String?,
    onRefreshNow: () -> Unit,
    onReconnectListener: () -> Unit,
    onAddAccount: () -> Unit,
    onRemoveAccount: (PairedAccount) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val dark = isSystemInDarkTheme()
    val approveColor = if (dark) ApproveGreenDark else ApproveGreen
    val denyColor = if (dark) DenyRedDark else DenyRed
    val warnColor = if (dark) WarnAmberDark else WarnAmber
    var confirmRemove by remember { mutableStateOf<PairedAccount?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(cs.background)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text("DomainGate", fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = cs.onBackground)
                Text("Hardware-backed Active Directory 2FA", fontSize = 13.sp, color = cs.onSurfaceVariant)
            }
            FilledTonalIconButton(
                onClick = onAddAccount,
                modifier = Modifier.size(44.dp),
                colors = IconButtonDefaults.filledTonalIconButtonColors(
                    containerColor = cs.primaryContainer,
                    contentColor = cs.onPrimaryContainer
                )
            ) {
                Icon(
                    imageVector = Icons.Rounded.Add,
                    contentDescription = "Add account"
                )
            }
        }

        if (wakeStatus.isStoppedNeedingAttention) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = warnColor.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, warnColor),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            "Background listener stopped",
                            color = cs.onSurface,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            wakeStatus.message.ifBlank { "Open app or tap Reconnect to resume push alerts." },
                            color = cs.onSurfaceVariant,
                            fontSize = 12.sp
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    TextButton(onClick = onReconnectListener) {
                        Text("Reconnect", color = warnColor, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        if (statusMessage != null) {
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = cs.primaryContainer,
                border = BorderStroke(1.dp, cs.outline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(statusMessage, color = cs.onPrimaryContainer, fontSize = 13.sp, modifier = Modifier.padding(12.dp))
            }
        }

        if (accounts.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = cs.surface,
                border = BorderStroke(1.dp, cs.outline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("No accounts paired yet", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = cs.onSurface)
                    Text(
                        "Tap the + button above to scan the pairing QR code from your IT Admin Console or Self-Service Portal.",
                        fontSize = 14.sp,
                        color = cs.onSurfaceVariant
                    )
                }
            }
        } else {
            OutlinedButton(
                onClick = onRefreshNow,
                enabled = !isRefreshing,
                border = BorderStroke(1.dp, cs.outline),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                if (isRefreshing) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                }
                Spacer(Modifier.width(8.dp))
                Text(if (isRefreshing) "Checking for sign-in requests…" else "Check for pending sign-in requests")
            }

            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(accounts, key = { it.id }) { acct ->
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = cs.surface,
                        border = BorderStroke(1.dp, cs.outline),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    acct.userDisplay,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 16.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = cs.onSurface
                                )
                                Surface(
                                    shape = RoundedCornerShape(6.dp),
                                    color = cs.surfaceVariant
                                ) {
                                    Text(
                                        if (acct.strongBoxBacked) "StrongBox" else "Keystore TEE",
                                        fontSize = 11.sp,
                                        color = if (acct.strongBoxBacked) approveColor else cs.primary,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                                    )
                                }
                            }
                            Text("Relay: ${acct.relayUrl} (${acct.tenantId})", fontSize = 12.sp, color = cs.onSurfaceVariant)
                            Text("Pinned key: ${acct.serverKeyFingerprint}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = cs.onSurfaceVariant)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                IconButton(onClick = { confirmRemove = acct }) {
                                    Icon(
                                        imageVector = Icons.Rounded.DeleteOutline,
                                        contentDescription = "Remove ${acct.userDisplay}",
                                        tint = denyColor
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    confirmRemove?.let { target ->
        AlertDialog(
            onDismissRequest = { confirmRemove = null },
            title = { Text("Remove ${target.userDisplay}?") },
            text = { Text("This deletes the device's local hardware keys. You will need a new pairing QR code to re-enroll.") },
            confirmButton = {
                TextButton(onClick = {
                    onRemoveAccount(target)
                    confirmRemove = null
                }) { Text("Remove", color = denyColor) }
            },
            dismissButton = {
                TextButton(onClick = { confirmRemove = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
fun StatusDiagnosticsScreen(
    accounts: List<PairedAccount>,
    wakeStatus: WakeListenerStatus,
    healthByRelay: Map<String, Result<RelayHealthResponse>>,
    isChecking: Boolean,
    onReconnectListener: () -> Unit,
    onRunDiagnostics: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val dark = isSystemInDarkTheme()
    val approveColor = if (dark) ApproveGreenDark else ApproveGreen
    val denyColor = if (dark) DenyRedDark else DenyRed
    val warnColor = if (dark) WarnAmberDark else WarnAmber

    val context = LocalContext.current
    val notifGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    } else true
    val pm = context.getSystemService(PowerManager::class.java)
    val batteryUnrestricted = pm?.isIgnoringBatteryOptimizations(context.packageName) ?: true

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(cs.background)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("Status & diagnostics", fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = cs.onBackground)

        Surface(
            shape = RoundedCornerShape(12.dp),
            color = cs.surface,
            border = BorderStroke(1.dp, cs.outline),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Device readiness", fontWeight = FontWeight.SemiBold, fontSize = 15.sp, color = cs.onSurface)
                DetailRow("Notifications permission", if (notifGranted) "Granted" else "Disabled (enable in Android Settings)")
                DetailRow(
                    "Push wake delivery",
                    when {
                        accounts.isEmpty() -> "Idle (pair an account first)"
                        wakeStatus.mode == WakeListenerMode.FCM_PRIMARY -> "FCM active (primary)"
                        wakeStatus.mode == WakeListenerMode.STREAM_CONNECTED ->
                            "Relay wake-stream (${wakeStatus.connectedStreams}/${accounts.size} connected)"
                        wakeStatus.mode == WakeListenerMode.STREAM_CONNECTING -> "Connecting to Relay wake-stream…"
                        wakeStatus.isStoppedNeedingAttention -> "Background listener stopped — open app / tap Reconnect"
                        else -> "Initializing…"
                    }
                )
                if (wakeStatus.isStoppedNeedingAttention) {
                    OutlinedButton(
                        onClick = onReconnectListener,
                        border = BorderStroke(1.dp, warnColor),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Reconnect background listener", color = warnColor)
                    }
                }
                DetailRow(
                    "Battery optimization",
                    if (batteryUnrestricted) "Unrestricted (recommended)" else "Optimized — disable for reliable background delivery"
                )
            }
        }

        Button(
            onClick = onRunDiagnostics,
            enabled = !isChecking,
            shape = RoundedCornerShape(10.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(if (isChecking) "Testing relay reachability…" else "Test Relay reachability")
        }

        val uniqueRelays = accounts.map { it.relayUrl }.distinct()
        uniqueRelays.forEach { url ->
            val res = healthByRelay[url]
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = cs.surface,
                border = BorderStroke(1.dp, cs.outline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(url, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, fontFamily = FontFamily.Monospace, color = cs.onSurface)
                    when {
                        res == null -> Text("Not tested yet", fontSize = 13.sp, color = cs.onSurfaceVariant)
                        res.isSuccess -> {
                            val h = res.getOrThrow()
                            Text(
                                "Reachable · Status: ${h.status} (TLS verified)",
                                fontSize = 13.sp,
                                color = if (h.status.equals("healthy", ignoreCase = true)) approveColor else warnColor
                            )
                        }
                        else -> Text("Unreachable: ${res.exceptionOrNull()?.message}", fontSize = 13.sp, color = denyColor)
                    }
                }
            }
        }
    }
}
