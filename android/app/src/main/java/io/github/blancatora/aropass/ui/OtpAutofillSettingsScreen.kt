package io.github.blancatora.aropass.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.autofill.AccessibilityFillBridge
import io.github.blancatora.aropass.autofill.CachedOtpSnapshot
import io.github.blancatora.aropass.autofill.OtpCaptureBridge
import io.github.blancatora.aropass.i18n.AppLocaleManager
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
    val resContext = AppLocaleManager.localizedContext(context)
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
            .padding(horizontal = 20.dp),
        contentPadding = PaddingValues(top = 8.dp, bottom = 108.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack) {
                    Icon(
                        Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = stringResource(R.string.action_back),
                    )
                }
                Spacer(modifier = Modifier.width(4.dp))
                Column {
                    Text(
                        text = stringResource(R.string.otp_settings_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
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
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.otp_autofill_card_title),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f),
                        )
                        HelpIconButton(
                            title = stringResource(R.string.help_autofill_title),
                            body = stringResource(R.string.help_autofill_body),
                        )
                    }
                    StatusPill(
                        label = stringResource(
                            if (autofillEnabled) R.string.pill_active else R.string.pill_not_default,
                        ),
                        active = autofillEnabled,
                    )
                }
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
                    Text(stringResource(R.string.btn_open_autofill_settings))
                }
            }
        }

        if (OtpCaptureBridge.supported) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        text = stringResource(R.string.otp_notif_section),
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
                                Row(
                                    modifier = Modifier.weight(1f),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = stringResource(R.string.otp_notif_extract_title),
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        modifier = Modifier.weight(1f),
                                    )
                                    HelpIconButton(
                                        title = stringResource(R.string.help_notif_otp_title),
                                        body = stringResource(R.string.help_notif_otp_body),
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
                                    text = stringResource(R.string.otp_notif_permission_label),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                StatusPill(
                                    label = stringResource(
                                        if (notifAccessGranted) R.string.pill_granted else R.string.pill_off,
                                    ),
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
                                Text(stringResource(R.string.btn_open_notif_access))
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
                            Row(
                                modifier = Modifier.weight(1f),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = stringResource(R.string.otp_auto_copy_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.weight(1f),
                                )
                                HelpIconButton(
                                    title = stringResource(R.string.help_notif_otp_title),
                                    body = stringResource(R.string.help_notif_otp_body),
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
                                    text = stringResource(R.string.otp_buffer_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = cachedOtp?.let {
                                        stringResource(R.string.otp_buffer_value, it.code, it.remainingSeconds)
                                    } ?: stringResource(R.string.otp_buffer_empty),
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
                                    text = stringResource(
                                        R.string.otp_buffer_source,
                                        cachedOtp?.sourceLabel ?: "",
                                    ),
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
                                    onBanner(resContext.getString(R.string.banner_otp_buffer_cleared))
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(stringResource(R.string.btn_clear_memory_cache))
                            }
                        }
                    }
                }
            }

            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (redactedRecently) {
                        Surface(
                            color = MaterialTheme.colorScheme.errorContainer,
                            shape = MaterialTheme.shapes.small,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = stringResource(R.string.otp_masked_sensitive_warning),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(10.dp),
                            )
                        }
                    }

                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = MaterialTheme.shapes.large,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 16.dp, end = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(R.string.help_android15_adb_title),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f),
                            )
                            HelpIconButton(
                                title = stringResource(R.string.help_android15_adb_title),
                                body = stringResource(R.string.help_android15_adb_body),
                            ) {
                                Surface(
                                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    shape = MaterialTheme.shapes.small,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        text = ADB_SENSITIVE_NOTIF_CMD,
                                        style = SecretMonoTextStyle,
                                        modifier = Modifier.padding(12.dp),
                                    )
                                }
                                FilledTonalButton(
                                    onClick = {
                                        clipboard.setText(AnnotatedString(ADB_SENSITIVE_NOTIF_CMD))
                                        onBanner(resContext.getString(R.string.banner_copied_adb_cmd))
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Icon(
                                        Icons.Rounded.ContentCopy,
                                        contentDescription = null,
                                    )
                                    Spacer(modifier = Modifier.width(8.dp))
                                    Text(stringResource(R.string.cd_copy_adb_cmd))
                                }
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
                                    Text(stringResource(R.string.btn_open_app_info))
                                }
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
                        Row(
                            modifier = Modifier.weight(1f),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(R.string.otp_a11y_title),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f),
                            )
                            HelpIconButton(
                                title = stringResource(R.string.help_a11y_otp_title),
                                body = stringResource(R.string.help_a11y_otp_body),
                            )
                        }
                        StatusPill(
                            label = stringResource(
                                if (a11ySystemEnabled) R.string.pill_enabled else R.string.pill_off,
                            ),
                            active = a11ySystemEnabled,
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.otp_a11y_allow_label),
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
                        Text(stringResource(R.string.btn_open_a11y_settings))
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
