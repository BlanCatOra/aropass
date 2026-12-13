package io.github.blancatora.aropass.ui

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLocaleManager
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

sealed interface ScannedOtpPayload {
    data class GoogleMigration(val uri: String) : ScannedOtpPayload
    data class SingleOtp(val uri: String, val title: String, val username: String) : ScannedOtpPayload
}

fun parseScannedOtpPayload(
    rawValue: String,
    fallbackTitle: String = "Scanned 2FA",
): ScannedOtpPayload? {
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
        val title = queryIssuer.ifBlank { labelIssuer }.ifBlank { account }.ifBlank { fallbackTitle }
        return ScannedOtpPayload.SingleOtp(
            uri = trimmed,
            title = title,
            username = account,
        )
    }
    return null
}

private fun extractLumaBytes(imageProxy: ImageProxy): ByteArray? {
    val plane = imageProxy.planes.firstOrNull() ?: return null
    val width = imageProxy.width
    val height = imageProxy.height
    if (width <= 0 || height <= 0) return null

    val buffer = plane.buffer
    val rowStride = plane.rowStride
    val pixelStride = plane.pixelStride
    val out = ByteArray(width * height)

    if (pixelStride == 1 && rowStride == width) {
        val remaining = buffer.remaining()
        if (remaining < out.size) return null
        buffer.get(out, 0, out.size)
        return out
    }

    val rowBuffer = ByteArray(rowStride)
    for (row in 0 until height) {
        val rowStart = row * rowStride
        if (rowStart >= buffer.limit()) return null
        buffer.position(rowStart)
        val toRead = minOf(rowStride, buffer.remaining())
        buffer.get(rowBuffer, 0, toRead)
        if (pixelStride == 1) {
            System.arraycopy(rowBuffer, 0, out, row * width, minOf(width, toRead))
        } else {
            val destOffset = row * width
            for (col in 0 until width) {
                val srcIdx = col * pixelStride
                if (srcIdx < toRead) {
                    out[destOffset + col] = rowBuffer[srcIdx]
                }
            }
        }
    }
    return out
}

private fun decodeQrFromImageProxy(
    imageProxy: ImageProxy,
    reader: MultiFormatReader,
): String? {
    val luma = extractLumaBytes(imageProxy) ?: return null
    val source = PlanarYUVLuminanceSource(
        luma,
        imageProxy.width,
        imageProxy.height,
        0,
        0,
        imageProxy.width,
        imageProxy.height,
        false,
    )
    return try {
        reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
    } catch (_: NotFoundException) {
        try {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source.invert()))).text
        } catch (_: Exception) {
            null
        }
    } catch (_: Exception) {
        null
    } finally {
        reader.reset()
    }
}

@Composable
fun QrScannerDialog(
    onScanned: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val resContext = AppLocaleManager.localizedContext(context)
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
        title = { Text(stringResource(R.string.qr_dialog_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = stringResource(R.string.qr_dialog_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (hasCameraPermission) {
                    val previewView = remember { PreviewView(context) }
                    val delivered = remember { AtomicBoolean(false) }

                    DisposableEffect(hasCameraPermission, lifecycleOwner) {
                        val analysisExecutor = Executors.newSingleThreadExecutor()
                        val reader = MultiFormatReader().apply {
                            setHints(
                                mapOf(
                                    DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                                    DecodeHintType.TRY_HARDER to true,
                                ),
                            )
                        }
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
                                        try {
                                            if (!delivered.get()) {
                                                val raw = decodeQrFromImageProxy(imageProxy, reader)
                                                if (raw != null &&
                                                    parseScannedOtpPayload(raw) != null &&
                                                    delivered.compareAndSet(false, true)
                                                ) {
                                                    mainExecutor.execute { onScanned(raw.trim()) }
                                                }
                                            }
                                        } finally {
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
                                    cameraError = err.message ?: resContext.getString(R.string.err_camera_preview)
                                }
                            },
                            mainExecutor,
                        )

                        onDispose {
                            runCatching { boundProvider?.unbindAll() }
                            analysisExecutor.shutdown()
                        }
                    }

                    AndroidView(
                        factory = { previewView },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(260.dp)
                            .clip(RoundedCornerShape(16.dp)),
                    )
                } else {
                    Text(
                        text = stringResource(R.string.qr_permission_hint),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Button(
                        onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.btn_grant_camera))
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
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}
