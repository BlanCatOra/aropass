package io.github.blancatora.aropass.ui

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.autofill.AccessibilityFillBridge
import io.github.blancatora.aropass.autofill.CachedOtpSnapshot
import io.github.blancatora.aropass.autofill.OtpCaptureBridge
import io.github.blancatora.aropass.theme.SecretMonoTextStyle
import io.github.blancatora.aropass.theme.TonalSectionCard
import io.github.blancatora.aropass.theme.segmentedGroupShape
import kotlinx.coroutines.delay

private const val ADB_SENSITIVE_NOTIF_CMD =
    "adb shell appops set io.github.blancatora.aropass RECEIVE_SENSITIVE_NOTIFICATIONS allow"

@Composable
fun OtpAutofillSettingsScreen(
    onBack: () -> Unit,
    onBanner: (String) -> Unit,
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current

    fun checkAutofillEnabled(): Boolean {
        val mgr = context.getSystemService(AutofillManager::class.java) ?: return false
        return runCatching { mgr.hasEnabledAutofillServices() }.getOrDefault(false)
    }

    var autofillEnabled by remember { mutableStateOf(checkAutofillEnabled()) }
    var notifAccessGranted by remember {
        mutableStateOf(OtpCaptureBridge.isNotificationAccessGranted(context))
    }
    var notifOptIn by remember { mutableStateOf(OtpCaptureBridge.isEnabled(context)) }
    var autoCopyOptIn by remember { mutableStateOf(OtpCaptureBridge.isAutoCopyEnabled(context)) }
    var cachedOtp by remember { mutableStateOf<CachedOtpSnapshot?>(OtpCaptureBridge.currentSnapshot()) }
    var redactedRecently by remember { mutableStateOf(OtpCaptureBridge.wasRedactedRecently()) }
    var a11ySystemEnabled by remember {
        mutableStateOf(AccessibilityFillBridge.isSystemServiceEnabled(context))
    }
    var a11yOptIn by remember { mutableStateOf(AccessibilityFillBridge.isOptInEnabled(context)) }

    LaunchedEffect(Unit) {
        while (true) {
            autofillEnabled = checkAutofillEnabled()
            notifAccessGranted = OtpCaptureBridge.isNotificationAccessGranted(context)
            cachedOtp = OtpCaptureBridge.currentSnapshot()
            redactedRecently = OtpCaptureBridge.wasRedactedRecently()
            a11ySystemEnabled = AccessibilityFillBridge.isSystemServiceEnabled(context)
            delay(1000L)
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 6.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back")
                }
                Spacer(modifier = Modifier.width(4.dp))
                Column {
                    Text(
                        text = "Autofill & Verification Codes",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "TOTP inline suggestions and local OTP tools",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        item {
            TonalSectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "System Autofill Service",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    StatusPill(
                        label = if (autofillEnabled) "Active" else "Not Default",
                        active = autofillEnabled,
                    )
                }
                Text(
                    text = "Fills usernames, passwords, live 2FA codes, and Chinese/multi-box OTP inputs using Android Autofill and keyboard inline suggestions.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                FilledTonalButton(
                    onClick = {
                        val intent = Intent(
                            Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                            Uri.parse("package:${context.packageName}"),
                        )
                        runCatching { context.startActivity(intent) }
                            .onFailure {
                                runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
                            }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Open Autofill Settings")
                }
            }
        }

        if (OtpCaptureBridge.supported) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        text = "Local Notification OTP (Opt-In)",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                    )
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = segmentedGroupShape(0, 3),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "Extract Codes from Notifications",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = "Strictly RAM-only (120s TTL). Never stored on disk or uploaded.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Switch(
                                    checked = notifOptIn,
                                    onCheckedChange = { enabled ->
                                        notifOptIn = enabled
                                        OtpCaptureBridge.setEnabled(context, enabled)
                                        cachedOtp = OtpCaptureBridge.currentSnapshot()
                                    },
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "Notification Access Permission",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                StatusPill(
                                    label = if (notifAccessGranted) "Granted" else "Off",
                                    active = notifAccessGranted,
                                )
                            }
                            FilledTonalButton(
                                onClick = {
                                    runCatching {
                                        context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Open Notification Access")
                            }
                        }
                    }

                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = segmentedGroupShape(1, 3),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Auto-Copy Extracted Code",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = "Marks clipboard items sensitive on Android 13+.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Switch(
                                checked = autoCopyOptIn,
                                enabled = notifOptIn,
                                onCheckedChange = { enabled ->
                                    autoCopyOptIn = enabled
                                    OtpCaptureBridge.setAutoCopyEnabled(context, enabled)
                                },
                            )
                        }
                    }

                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = segmentedGroupShape(2, 3),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "In-Memory OTP Buffer",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = cachedOtp?.let { "${it.code} · ${it.remainingSeconds}s" } ?: "Empty",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (cachedOtp != null) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                )
                            }
                            if (cachedOtp != null) {
                                Text(
                                    text = "Source: ${cachedOtp?.sourceLabel ?: ""}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            FilledTonalButton(
                                enabled = cachedOtp != null || redactedRecently,
                                onClick = {
                                    OtpCaptureBridge.clearCache()
                                    cachedOtp = null
                                    redactedRecently = false
                                    onBanner("Cleared in-memory OTP buffer")
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Clear Memory Cache")
                            }
                        }
                    }
                }
            }

            item {
                TonalSectionCard {
                    Text(
                        text = "Android 13+ & Android 15+ Notes",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        Text(
                            text = "If Android disables Notification or Accessibility toggles for sideloaded builds: open App Info -> menu (top right) -> Allow restricted settings.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        FilledTonalButton(
                            onClick = {
                                val intent = Intent(
                                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.fromParts("package", context.packageName, null),
                                )
                                runCatching { context.startActivity(intent) }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("Open App Info")
                        }
                    }

                    if (redactedRecently) {
                        Surface(
                            color = MaterialTheme.colorScheme.errorContainer,
                            shape = MaterialTheme.shapes.small,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = "System masked an incoming sensitive OTP notification.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(10.dp),
                            )
                        }
                    }

                    Text(
                        text = "Android 15+ hides sensitive SMS OTP notifications from third-party listeners (email and app notifications continue to work). Power users can grant sensitive notification access via ADB:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = ADB_SENSITIVE_NOTIF_CMD,
                                style = SecretMonoTextStyle,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(
                                onClick = {
                                    clipboard.setText(AnnotatedString(ADB_SENSITIVE_NOTIF_CMD))
                                    onBanner("Copied ADB command")
                                },
                            ) {
                                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy ADB command")
                            }
                        }
                    }
                }
            }
        }

        if (AccessibilityFillBridge.supported) {
            item {
                TonalSectionCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Accessibility OTP Fallback (Opt-In)",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        StatusPill(
                            label = if (a11ySystemEnabled) "Enabled" else "Off",
                            active = a11ySystemEnabled,
                        )
                    }
                    Text(
                        text = "Only active when an unconsumed code is waiting in RAM and a verification-code input receives focus. Fills once and immediately clears the buffer.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Allow one-shot OTP fallback",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Switch(
                            checked = a11yOptIn,
                            onCheckedChange = { enabled ->
                                a11yOptIn = enabled
                                AccessibilityFillBridge.setOptInEnabled(context, enabled)
                            },
                        )
                    }
                    FilledTonalButton(
                        onClick = {
                            runCatching {
                                context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Open Accessibility Settings")
                    }
                }
            }
        }
    }
}

@Composable
private fun StatusPill(label: String, active: Boolean) {
    Surface(
        color = if (active) {
            MaterialTheme.colorScheme.secondaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceContainerHighest
        },
        shape = MaterialTheme.shapes.extraLarge,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = if (active) {
                MaterialTheme.colorScheme.onSecondaryContainer
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}
