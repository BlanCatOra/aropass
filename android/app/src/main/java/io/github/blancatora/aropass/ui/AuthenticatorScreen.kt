package io.github.blancatora.aropass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.theme.OtpCodeTextStyle
import io.github.blancatora.aropass.theme.segmentedGroupShape
import uniffi.aropass_ffi.FfiOtpCodeView

@Composable
fun AuthenticatorScreen(
    otpCards: List<FfiOtpCodeView>,
    onScanQrClick: () -> Unit,
    onImportGoogleClick: () -> Unit,
    onImportMsCsvClick: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilledTonalButton(
                onClick = onScanQrClick,
                modifier = Modifier.weight(1.2f),
            ) {
                Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.btn_scan_qr), maxLines = 1)
            }
            FilledTonalButton(
                onClick = onImportGoogleClick,
                modifier = Modifier.weight(0.9f),
            ) {
                Text(stringResource(R.string.btn_import_google_short), maxLines = 1)
            }
            FilledTonalButton(
                onClick = onImportMsCsvClick,
                modifier = Modifier.weight(0.9f),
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
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = stringResource(R.string.auth_empty_hint),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        } else {
            LazyColumn(
                contentPadding = PaddingValues(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                itemsIndexed(otpCards, key = { _, it -> it.entryId }) { index, card ->
                    val period = card.periodSeconds.toFloat().coerceAtLeast(1f)
                    val progress = (card.remainingSeconds.toFloat() / period).coerceIn(0f, 1f)

                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = segmentedGroupShape(index, otpCards.size),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            CircularProgressIndicator(
                                progress = { progress },
                                trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                modifier = Modifier.padding(end = 14.dp),
                            )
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
                                    text = card.code,
                                    style = OtpCodeTextStyle,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                                card.nextCode?.let { next ->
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
