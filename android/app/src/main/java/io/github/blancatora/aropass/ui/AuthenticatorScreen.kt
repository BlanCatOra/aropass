package io.github.blancatora.aropass.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.theme.OtpCodeTextStyle
import uniffi.aropass_ffi.FfiOtpCodeView

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AuthenticatorScreen(
    otpCards: List<FfiOtpCodeView>,
    onScanQrClick: () -> Unit,
    onImportGoogleClick: () -> Unit,
    onImportMsCsvClick: () -> Unit,
    onShowCopied: () -> Unit = {},
) {
    val clipboard = LocalClipboardManager.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp),
    ) {
        FlowRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilledTonalButton(
                onClick = onScanQrClick,
            ) {
                Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.btn_scan_qr), maxLines = 1)
            }
            FilledTonalButton(
                onClick = onImportGoogleClick,
            ) {
                Text(stringResource(R.string.btn_import_google_short), maxLines = 1)
            }
            FilledTonalButton(
                onClick = onImportMsCsvClick,
            ) {
                Text(stringResource(R.string.btn_import_ms_csv_short), maxLines = 1)
            }
        }

        if (otpCards.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Text(
                    stringResource(R.string.auth_empty_title),
                    style = MaterialTheme.typography.titleMedium,
                )
            }
        } else {
            LazyColumn(
                contentPadding = PaddingValues(top = 4.dp, bottom = 120.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                items(otpCards, key = { it.entryId }) { card ->
                    val period = card.periodSeconds.toFloat().coerceAtLeast(1f)
                    val targetProgress = (card.remainingSeconds.toFloat() / period).coerceIn(0f, 1f)
                    var animatedProgress by remember(card.entryId) { mutableFloatStateOf(targetProgress) }
                    LaunchedEffect(card.entryId, card.remainingSeconds) {
                        val startedAt = withFrameMillis { it }
                        while (true) {
                            withFrameMillis { now ->
                                val elapsedSeconds = (now - startedAt) / 1000f
                                animatedProgress = (targetProgress - elapsedSeconds / period).coerceAtLeast(0f)
                            }
                        }
                    }
                    val expiringSoon = card.remainingSeconds <= 5uL
                    val ringColor = if (expiringSoon) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.primary
                    }
                    val formattedCode = formatOtpCodeDisplay(card.code, card.isSteam)
                    val formattedPrevious = card.previousCode?.let { formatOtpCodeDisplay(it, card.isSteam) }
                    val formattedNext = card.nextCode?.let { formatOtpCodeDisplay(it, card.isSteam) }

                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = MaterialTheme.shapes.large,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                clipboard.setText(AnnotatedString(card.code))
                                onShowCopied()
                            },
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            CircularProgressIndicator(
                                progress = { animatedProgress },
                                color = ringColor,
                                trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                modifier = Modifier.padding(end = 14.dp),
                            )
                            BrandIcon(
                                name = card.issuer,
                                badgeSize = 34.dp,
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = card.issuer,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                if (card.accountName.isNotEmpty()) {
                                    Text(
                                        text = card.accountName,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Text(
                                    text = formattedCode,
                                    style = OtpCodeTextStyle,
                                    color = ringColor,
                                )
                                formattedPrevious?.let { previous ->
                                    Text(
                                        text = stringResource(
                                            R.string.auth_previous_code,
                                            previous,
                                        ),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                formattedNext?.let { next ->
                                    Text(
                                        text = stringResource(
                                            R.string.auth_next_countdown,
                                            next,
                                            card.remainingSeconds.toInt(),
                                        ),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            IconButton(
                                onClick = {
                                    clipboard.setText(AnnotatedString(card.code))
                                    onShowCopied()
                                },
                            ) {
                                Icon(
                                    Icons.Rounded.ContentCopy,
                                    contentDescription = stringResource(R.string.cd_copy_otp_code),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
