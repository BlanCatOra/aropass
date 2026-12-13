package io.github.blancatora.aropass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.theme.OtpCodeTextStyle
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
            OutlinedButton(
                onClick = onScanQrClick,
                modifier = Modifier.weight(1f),
            ) {
                Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                Text(" Scan QR")
            }
            OutlinedButton(
                onClick = onImportGoogleClick,
                modifier = Modifier.weight(1f),
            ) {
                Text("Google")
            }
            OutlinedButton(
                onClick = onImportMsCsvClick,
                modifier = Modifier.weight(1f),
            ) {
                Text("MS CSV")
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
                Text("No authenticator accounts", style = MaterialTheme.typography.titleMedium)
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Add a vault entry with an otpauth:// URI or import from Google/Microsoft Authenticator.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                items(otpCards, key = { it.entryId }) { card ->
                    val period = card.periodSeconds.toFloat().coerceAtLeast(1f)
                    val progress = (card.remainingSeconds.toFloat() / period).coerceIn(0f, 1f)

                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            CircularProgressIndicator(
                                progress = { progress },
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
                                        text = "Next: $next · ${card.remainingSeconds}s",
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
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy OTP code")
                            }
                        }
                    }
                }
            }
        }
    }
}
