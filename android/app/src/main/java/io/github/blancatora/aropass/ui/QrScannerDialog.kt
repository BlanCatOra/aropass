package io.github.blancatora.aropass.ui

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.OptIn
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

sealed interface ScannedOtpPayload {
    data class GoogleMigration(val uri: String) : ScannedOtpPayload
    data class SingleOtp(val uri: String, val title: String, val username: String) : ScannedOtpPayload
}

fun parseScannedOtpPayload(rawValue: String): ScannedOtpPayload? {
    val trimmed = rawValue.trim()
    if (trimmed.isEmpty()) return null
    val lower = trimmed.lowercase()
    if (lower.startsWith("otpauth-migration://")) {
        return ScannedOtpPayload.GoogleMigration(trimmed)
    }
    if (lower.startsWith("otpauth://")) {
        val parsed = runCatching { Uri.parse(trimmed) }.getOrNull() ?: return null
        val label = parsed.path?.trimStart('/').orEmpty().trim()
        val hasColon = label.contains(':')
        val labelIssuer = if (hasColon) label.substringBefore(':').trim() else ""
        val account = if (hasColon) label.substringAfter(':').trim() else label
        val queryIssuer = runCatching { parsed.getQueryParameter("issuer") }.getOrNull()?.trim().orEmpty()
        val title = queryIssuer.ifBlank { labelIssuer }.ifBlank { account }.ifBlank { "Scanned 2FA" }
        return ScannedOtpPayload.SingleOtp(
            uri = trimmed,
            title = title,
            username = account,
        )
    }
    return null
}

@OptIn(ExperimentalGetImage::class)
@Composable
fun QrScannerDialog(
    onScanned: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val mainExecutor = remember(context) { ContextCompat.getMainExecutor(context) }

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var cameraError by remember { mutableStateOf<String?>(null) }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Scan Authenticator QR") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Supports standard otpauth:// codes and Google Authenticator otpauth-migration:// QR exports.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (hasCameraPermission) {
                    val previewView = remember { PreviewView(context) }
                    val delivered = remember { AtomicBoolean(false) }

                    DisposableEffect(hasCameraPermission, lifecycleOwner) {
                        val analysisExecutor = Executors.newSingleThreadExecutor()
                        val scannerOptions = BarcodeScannerOptions.Builder()
                            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
                            .build()
                        val scanner = BarcodeScanning.getClient(scannerOptions)
                        val providerFuture = ProcessCameraProvider.getInstance(context)
                        var boundProvider: ProcessCameraProvider? = null

                        providerFuture.addListener(
                            {
                                runCatching {
                                    val provider = providerFuture.get()
                                    boundProvider = provider

                                    val preview = Preview.Builder().build().also { p ->
                                        p.surfaceProvider = previewView.surfaceProvider
                                    }

                                    val imageAnalysis = ImageAnalysis.Builder()
                                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                        .build()
                                    imageAnalysis.setAnalyzer(analysisExecutor) { imageProxy ->
                                        val mediaImage = imageProxy.image
                                        if (mediaImage == null) {
                                            imageProxy.close()
                                            return@setAnalyzer
                                        }
                                        val input = InputImage.fromMediaImage(
                                            mediaImage,
                                            imageProxy.imageInfo.rotationDegrees,
                                        )
                                        scanner.process(input)
                                            .addOnSuccessListener { barcodes ->
                                                for (barcode in barcodes) {
                                                    val raw = barcode.rawValue ?: continue
                                                    if (parseScannedOtpPayload(raw) != null &&
                                                        delivered.compareAndSet(false, true)
                                                    ) {
                                                        mainExecutor.execute { onScanned(raw.trim()) }
                                                        break
                                                    }
                                                }
                                            }
                                            .addOnCompleteListener {
                                                imageProxy.close()
                                            }
                                    }

                                    provider.unbindAll()
                                    provider.bindToLifecycle(
                                        lifecycleOwner,
                                        CameraSelector.DEFAULT_BACK_CAMERA,
                                        preview,
                                        imageAnalysis,
                                    )
                                }.onFailure { err ->
                                    cameraError = err.message ?: "Unable to start camera preview"
                                }
                            },
                            mainExecutor,
                        )

                        onDispose {
                            runCatching { boundProvider?.unbindAll() }
                            runCatching { scanner.close() }
                            analysisExecutor.shutdown()
                        }
                    }

                    AndroidView(
                        factory = { previewView },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(260.dp),
                    )
                } else {
                    Text(
                        text = "Camera permission is required to scan 2FA QR codes offline.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Button(
                        onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Grant Camera Permission")
                    }
                }

                cameraError?.let { err ->
                    Text(
                        text = err,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}
