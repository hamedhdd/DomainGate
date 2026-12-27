package com.domaingate.authenticator.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.domaingate.authenticator.data.PairedAccount
import com.domaingate.authenticator.data.RelayHealthResponse

@Composable
fun AccountsScreen(
    accounts: List<PairedAccount>,
    isRefreshing: Boolean,
    statusMessage: String?,
    onRefreshNow: () -> Unit,
    onAddAccount: () -> Unit,
    onRemoveAccount: (PairedAccount) -> Unit
) {
    var confirmRemove by remember { mutableStateOf<PairedAccount?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(AlabasterBg)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text("DomainGate", fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = GraphiteInk)
                Text("Hardware-backed Active Directory 2FA", fontSize = 13.sp, color = GraphiteMuted)
            }
            Button(onClick = onAddAccount, shape = RoundedCornerShape(8.dp)) {
                Text("Add account")
            }
        }

        if (statusMessage != null) {
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = Color(0xFFEFF6FF),
                border = BorderStroke(1.dp, Color(0xFFBFDBFE)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(statusMessage, color = SteelCobalt, fontSize = 13.sp, modifier = Modifier.padding(12.dp))
            }
        }

        if (accounts.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = CardWhite,
                border = BorderStroke(1.dp, HairlineBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("No accounts paired yet", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = GraphiteInk)
                    Text(
                        "Tap \"Add account\" and scan the pairing QR code from your IT Admin Console or Self-Service Portal.",
                        fontSize = 14.sp,
                        color = GraphiteMuted
                    )
                }
            }
        } else {
            OutlinedButton(
                onClick = onRefreshNow,
                enabled = !isRefreshing,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (isRefreshing) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                }
                Text(if (isRefreshing) "Checking for sign-in requests…" else "Check for pending sign-in requests")
            }

            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(accounts, key = { it.id }) { acct ->
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = CardWhite,
                        border = BorderStroke(1.dp, HairlineBorder),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(acct.userDisplay, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, fontFamily = FontFamily.Monospace, color = GraphiteInk)
                                Surface(
                                    shape = RoundedCornerShape(6.dp),
                                    color = if (acct.strongBoxBacked) Color(0xFFECFDF5) else Color(0xFFEFF6FF)
                                ) {
                                    Text(
                                        if (acct.strongBoxBacked) "StrongBox" else "Keystore TEE",
                                        fontSize = 11.sp,
                                        color = if (acct.strongBoxBacked) ApproveGreen else SteelCobalt,
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                                    )
                                }
                            }
                            Text("Relay: ${acct.relayUrl} (${acct.tenantId})", fontSize = 12.sp, color = GraphiteMuted)
                            Text("Pinned key: ${acct.serverKeyFingerprint}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = GraphiteMuted)
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                                TextButton(onClick = { confirmRemove = acct }) {
                                    Text("Remove", color = DenyRed)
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
                }) { Text("Remove", color = DenyRed) }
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
    healthByRelay: Map<String, Result<RelayHealthResponse>>,
    isChecking: Boolean,
    onRunDiagnostics: () -> Unit
) {
    val context = LocalContext.current
    val notifGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    } else true
    val pm = context.getSystemService(PowerManager::class.java)
    val batteryUnrestricted = pm?.isIgnoringBatteryOptimizations(context.packageName) ?: true

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(AlabasterBg)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("Status & diagnostics", fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = GraphiteInk)

        Surface(
            shape = RoundedCornerShape(12.dp),
            color = CardWhite,
            border = BorderStroke(1.dp, HairlineBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Device readiness", fontWeight = FontWeight.SemiBold, fontSize = 15.sp, color = GraphiteInk)
                DetailRow("Notifications permission", if (notifGranted) "Granted" else "Disabled (enable in Android Settings)")
                DetailRow(
                    "Battery optimization",
                    if (batteryUnrestricted) "Unrestricted (recommended)" else "Optimized — may delay background push notifications"
                )
            }
        }

        Button(onClick = onRunDiagnostics, enabled = !isChecking, modifier = Modifier.fillMaxWidth()) {
            Text(if (isChecking) "Testing relay reachability…" else "Test Relay reachability")
        }

        val uniqueRelays = accounts.map { it.relayUrl }.distinct()
        uniqueRelays.forEach { url ->
            val res = healthByRelay[url]
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = CardWhite,
                border = BorderStroke(1.dp, HairlineBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(url, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, fontFamily = FontFamily.Monospace)
                    when {
                        res == null -> Text("Not tested yet", fontSize = 13.sp, color = GraphiteMuted)
                        res.isSuccess -> {
                            val h = res.getOrThrow()
                            Text(
                                "Reachable · ${h.connectedServers} auth server(s) connected · Push: ${h.pushProvider}",
                                fontSize = 13.sp,
                                color = if (h.connectedServers > 0) ApproveGreen else WarnAmber
                            )
                        }
                        else -> Text("Unreachable: ${res.exceptionOrNull()?.message}", fontSize = 13.sp, color = DenyRed)
                    }
                }
            }
        }
    }
}
