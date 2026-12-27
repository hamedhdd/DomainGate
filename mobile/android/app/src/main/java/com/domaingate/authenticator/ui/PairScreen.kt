package com.domaingate.authenticator.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.domaingate.authenticator.crypto.RelayCrypto
import com.domaingate.authenticator.data.PairingQrPayload
import com.google.zxing.*
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors

@Composable
fun PairScreen(
    initialQrUri: String?,
    isBusy: Boolean,
    errorMessage: String?,
    onConfirmPair: (PairingQrPayload, String) -> Unit,
    onCancel: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val denyColor = if (isSystemInDarkTheme()) DenyRedDark else DenyRed
    val context = LocalContext.current
    var hasCameraPerm by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        )
    }
    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        hasCameraPerm = it
    }

    var manualMode by remember { mutableStateOf(!initialQrUri.isNullOrBlank()) }
    var rawUri by remember { mutableStateOf(initialQrUri ?: "") }
    var deviceName by remember { mutableStateOf(android.os.Build.MODEL ?: "Android Phone") }
    var parsedQr by remember { mutableStateOf(initialQrUri?.let { RelayCrypto.decodePairingQrUri(it) }) }
    var parseError by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(cs.background)
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text("Pair organization account", fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = cs.onBackground)
        Text(
            "Scan the QR code from your DomainGate Admin Console or Self-Service Portal. Your phone will generate non-exportable hardware keys and pin the server's cryptographic fingerprint.",
            fontSize = 14.sp,
            color = cs.onSurfaceVariant
        )

        if (parsedQr == null) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = !manualMode, onClick = { manualMode = false }, label = { Text("Scan QR") })
                FilterChip(selected = manualMode, onClick = { manualMode = true }, label = { Text("Paste URI") })
            }

            if (!manualMode) {
                if (!hasCameraPerm) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = cs.surface,
                        border = BorderStroke(1.dp, cs.outline)
                    ) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Text("Camera permission is needed to scan your pairing QR code.", color = cs.onSurface, fontSize = 14.sp)
                            Button(onClick = { permLauncher.launch(Manifest.permission.CAMERA) }) {
                                Text("Grant camera access")
                            }
                        }
                    }
                } else {
                    QrCameraPreview(
                        onQrDetected = { text ->
                            val decoded = RelayCrypto.decodePairingQrUri(text)
                            if (decoded != null) {
                                parsedQr = decoded
                                parseError = null
                            } else {
                                parseError = "Unrecognized QR code (expected domaingate://pair?d=...)."
                            }
                        }
                    )
                }
            } else {
                OutlinedTextField(
                    value = rawUri,
                    onValueChange = { rawUri = it; parseError = null },
                    label = { Text("Pairing URI (domaingate://pair?d=...)") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 3
                )
                Button(
                    onClick = {
                        val decoded = RelayCrypto.decodePairingQrUri(rawUri)
                        if (decoded != null) {
                            parsedQr = decoded
                            parseError = null
                        } else {
                            parseError = "Invalid pairing URI format."
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Decode pairing payload")
                }
            }

            if (parseError != null) {
                Text(parseError!!, color = denyColor, fontSize = 13.sp)
            }
        } else {
            val qr = parsedQr!!
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = cs.surface,
                border = BorderStroke(1.dp, cs.outline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Verify organization & pinned server key", fontWeight = FontWeight.SemiBold, fontSize = 16.sp, color = cs.onSurface)
                    DetailRow("Account", "${qr.domain}\\${qr.username}")
                    DetailRow("Tenant", qr.tenantId)
                    DetailRow("Relay", qr.relayUrl)
                    DetailRow("Server fingerprint", qr.serverKeyFingerprint, mono = true)
                    OutlinedTextField(
                        value = deviceName,
                        onValueChange = { deviceName = it },
                        label = { Text("Device label") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                }
            }

            if (errorMessage != null) {
                Text(errorMessage, color = denyColor, fontSize = 13.sp)
            }

            Button(
                onClick = { onConfirmPair(qr, deviceName.ifBlank { "Android Phone" }) },
                enabled = !isBusy,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().height(48.dp)
            ) {
                if (isBusy) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = cs.onPrimary, strokeWidth = 2.dp)
                    Spacer(Modifier.width(10.dp))
                }
                Text("Generate hardware keys & pair")
            }

            OutlinedButton(
                onClick = { parsedQr = null },
                enabled = !isBusy,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Scan a different code")
            }
        }

        TextButton(onClick = onCancel, modifier = Modifier.align(Alignment.CenterHorizontally)) {
            Text("Back")
        }
    }
}

@Composable
private fun QrCameraPreview(onQrDetected: (String) -> Unit) {
    val lifecycleOwner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    val reader = remember {
        MultiFormatReader().apply {
            setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)))
        }
    }
    var found by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose { executor.shutdown() }
    }

    AndroidView(
        modifier = Modifier
            .fillMaxWidth()
            .height(300.dp)
            .clip(RoundedCornerShape(12.dp)),
        factory = { ctx ->
            val previewView = PreviewView(ctx)
            val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)
            cameraProviderFuture.addListener({
                val provider = cameraProviderFuture.get()
                val preview = Preview.Builder().build().also {
                    it.surfaceProvider = previewView.surfaceProvider
                }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(executor) { imageProxy ->
                    try {
                        if (!found) {
                            val plane = imageProxy.planes[0]
                            val buf = plane.buffer
                            val bytes = ByteArray(buf.remaining())
                            buf.get(bytes)
                            val source = PlanarYUVLuminanceSource(
                                bytes, imageProxy.width, imageProxy.height,
                                0, 0, imageProxy.width, imageProxy.height, false
                            )
                            val bitmap = BinaryBitmap(HybridBinarizer(source))
                            val res = runCatching { reader.decodeWithState(bitmap) }.getOrNull()
                            if (res != null && res.text.isNotBlank()) {
                                found = true
                                previewView.post { onQrDetected(res.text) }
                            }
                        }
                    } finally {
                        reader.reset()
                        imageProxy.close()
                    }
                }
                runCatching {
                    provider.unbindAll()
                    provider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                }
            }, ContextCompat.getMainExecutor(ctx))
            previewView
        }
    )
}

@Composable
fun DetailRow(label: String, value: String, mono: Boolean = false) {
    val cs = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, fontSize = 12.sp, color = cs.onSurfaceVariant)
        Text(
            value,
            fontSize = 14.sp,
            fontWeight = FontWeight.Medium,
            color = cs.onSurface,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default
        )
    }
}
