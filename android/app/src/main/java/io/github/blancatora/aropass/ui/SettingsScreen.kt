package io.github.blancatora.aropass.ui

import android.net.Uri
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.BuildConfig
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLanguage
import io.github.blancatora.aropass.state.SharkMode
import io.github.blancatora.aropass.state.SharkStyle
import io.github.blancatora.aropass.theme.segmentedGroupShape
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.aropass_ffi.FfiCloudIdentityStatus
import java.nio.charset.StandardCharsets

private enum class VaultImportFormat(val labelRes: Int) {
    BITWARDEN_JSON(R.string.import_fmt_bw_json),
    KEEPASS_XML(R.string.import_fmt_keepass_xml),
    KEEPASS_KDBX(R.string.import_fmt_keepass_kdbx),
    ONEPASSWORD_1PUX(R.string.import_fmt_1p_1pux),
    ONEPASSWORD_CSV(R.string.import_fmt_1p_csv),
    BROWSER_CSV(R.string.import_fmt_browser_csv),
}

@Composable
fun SettingsScreen(
    syncBackendLabel: String,
    cloudIdentity: FfiCloudIdentityStatus,
    biometricAvailable: Boolean,
    biometricEnrolled: Boolean,
    dynamicColorEnabled: Boolean,
    liquidGlassEnabled: Boolean,
    sharkMode: SharkMode,
    sharkStyle: SharkStyle,
    selectedLanguage: AppLanguage,
    onSelectLanguage: (AppLanguage) -> Unit,
    onToggleDynamicColor: (Boolean) -> Unit,
    onToggleLiquidGlass: (Boolean) -> Unit,
    onSelectSharkMode: (SharkMode) -> Unit,
    onSelectSharkStyle: (SharkStyle) -> Unit,
    onToggleCloudSync: (Boolean) -> Unit,
    onEnableBiometric: (String) -> Unit,
    onDisableBiometric: () -> Unit,
    onImportBitwardenJson: (String) -> Unit = {},
    onImportKeepassXml: (String) -> Unit = {},
    onImportKeepassKdbx: (ByteArray, String) -> Unit = { _, _ -> },
    onImport1password1pux: (ByteArray) -> Unit = {},
    onImport1passwordCsv: (String) -> Unit = {},
    onImportBrowserCsv: (String) -> Unit = {},
    onExportBitwardenJson: ((String) -> Unit) -> Unit = {},
    onExportKeepassXml: ((String) -> Unit) -> Unit = {},
    onShowBanner: (String) -> Unit = {},
    onOpenAutofillSettings: () -> Unit,
    onRotateMasterPassword: (String, String) -> Unit,
    onLockVault: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var showRekeyDialog by remember { mutableStateOf(false) }
    var showBiometricEnrollDialog by remember { mutableStateOf(false) }
    var showImportFormatDialog by remember { mutableStateOf(false) }
    var pendingImportFormat by remember { mutableStateOf<VaultImportFormat?>(null) }
    var pendingKdbxBytes by remember { mutableStateOf<ByteArray?>(null) }
    var pendingExportText by remember { mutableStateOf<String?>(null) }

    val exportedBanner = stringResource(R.string.banner_exported_vault)

    val importDocLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        val format = pendingImportFormat
        pendingImportFormat = null
        if (uri == null || format == null) return@rememberLauncherForActivityResult
        scope.launch {
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                }.getOrNull()
            } ?: return@launch
            when (format) {
                VaultImportFormat.BITWARDEN_JSON -> onImportBitwardenJson(bytes.toString(StandardCharsets.UTF_8))
                VaultImportFormat.KEEPASS_XML -> onImportKeepassXml(bytes.toString(StandardCharsets.UTF_8))
                VaultImportFormat.KEEPASS_KDBX -> pendingKdbxBytes = bytes
                VaultImportFormat.ONEPASSWORD_1PUX -> onImport1password1pux(bytes)
                VaultImportFormat.ONEPASSWORD_CSV -> onImport1passwordCsv(bytes.toString(StandardCharsets.UTF_8))
                VaultImportFormat.BROWSER_CSV -> onImportBrowserCsv(bytes.toString(StandardCharsets.UTF_8))
            }
        }
    }

    val exportJsonLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri: Uri? ->
        val payload = pendingExportText
        pendingExportText = null
        if (uri == null || payload == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(payload.toByteArray(StandardCharsets.UTF_8))
                    }
                }.isSuccess
            }
            if (ok) onShowBanner(exportedBanner)
        }
    }

    val exportXmlLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/xml"),
    ) { uri: Uri? ->
        val payload = pendingExportText
        pendingExportText = null
        if (uri == null || payload == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(payload.toByteArray(StandardCharsets.UTF_8))
                    }
                }.isSuccess
            }
            if (ok) onShowBanner(exportedBanner)
        }
    }

    val editionLabel = when (BuildConfig.DISTRIBUTION_CHANNEL) {
        "play" -> stringResource(R.string.edition_play)
        "fdroid" -> stringResource(R.string.edition_fdroid)
        "github" -> stringResource(R.string.edition_github)
        else -> BuildConfig.DISTRIBUTION_CHANNEL
    }
    val resolvedBackendLabel = syncBackendLabel.ifBlank {
        stringResource(
            if (cloudIdentity.enabled) R.string.sync_backend_cloud else R.string.sync_backend_offline,
        )
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp),
        contentPadding = PaddingValues(top = 8.dp, bottom = 120.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = stringResource(R.string.settings_section_sync_privacy),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                )
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = segmentedGroupShape(0, 2),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = stringResource(R.string.settings_active_backend, resolvedBackendLabel),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Surface(
                                color = MaterialTheme.colorScheme.secondaryContainer,
                                shape = MaterialTheme.shapes.extraLarge,
                            ) {
                                Text(
                                    text = editionLabel,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                )
                            }
                        }
                    }
                }

                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = segmentedGroupShape(1, 2),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                modifier = Modifier.weight(1f),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = stringResource(R.string.settings_cloud_optin_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.weight(1f),
                                )
                                HelpIconButton(
                                    title = stringResource(R.string.help_cloud_sync_title),
                                    body = stringResource(R.string.help_cloud_sync_body),
                                )
                            }
                            Switch(
                                checked = cloudIdentity.enabled,
                                onCheckedChange = onToggleCloudSync,
                            )
                        }

                        if (cloudIdentity.enabled) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = stringResource(
                                    R.string.settings_account_uuid,
                                    cloudIdentity.accountUuid ?: "-",
                                ),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                }
            }
        }

        item {
            val securityRowCount = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) 5 else 4
            val liquidGlassIndex = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) 2 else 1
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = stringResource(R.string.settings_section_appearance_security),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                )

                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = segmentedGroupShape(0, securityRowCount),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.lang_section_title),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        LanguageSelectorPills(
                            selectedLanguage = selectedLanguage,
                            onSelectLanguage = onSelectLanguage,
                        )
                    }
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = segmentedGroupShape(1, securityRowCount),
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
                                    text = stringResource(R.string.settings_dynamic_color_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.weight(1f),
                                )
                                HelpIconButton(
                                    title = stringResource(R.string.help_dynamic_color_title),
                                    body = stringResource(R.string.help_dynamic_color_body),
                                )
                            }
                            Switch(
                                checked = dynamicColorEnabled,
                                onCheckedChange = onToggleDynamicColor,
                            )
                        }
                    }
                }

                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = segmentedGroupShape(liquidGlassIndex, securityRowCount),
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
                                text = stringResource(R.string.settings_liquid_glass_title),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f),
                            )
                            HelpIconButton(
                                title = stringResource(R.string.help_liquid_glass_title),
                                body = stringResource(R.string.help_liquid_glass_body),
                            )
                        }
                        Switch(
                            checked = liquidGlassEnabled,
                            onCheckedChange = onToggleLiquidGlass,
                        )
                    }
                }

                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = segmentedGroupShape(liquidGlassIndex + 1, securityRowCount),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = stringResource(R.string.settings_shark_title),
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f),
                            )
                            HelpIconButton(
                                title = stringResource(R.string.help_shark_title),
                                body = stringResource(R.string.help_shark_body),
                            )
                        }
                        SharkModePills(selected = sharkMode, onSelect = onSelectSharkMode)
                        if (sharkMode.isActive) {
                            Text(
                                text = stringResource(R.string.shark_style_label),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            SharkStylePills(selected = sharkStyle, onSelect = onSelectSharkStyle)
                        }
                    }
                }

                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = segmentedGroupShape(securityRowCount - 1, securityRowCount),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = stringResource(R.string.settings_biometric_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.weight(1f),
                                )
                                HelpIconButton(
                                    title = stringResource(R.string.help_biometric_title),
                                    body = stringResource(R.string.help_biometric_body),
                                )
                            }
                            if (!biometricAvailable) {
                                Text(
                                    text = stringResource(R.string.settings_biometric_desc_unavailable),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        Switch(
                            checked = biometricEnrolled,
                            enabled = biometricAvailable || biometricEnrolled,
                            onCheckedChange = { wantEnable ->
                                if (wantEnable) {
                                    showBiometricEnrollDialog = true
                                } else {
                                    onDisableBiometric()
                                }
                            },
                        )
                    }
                }
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = stringResource(R.string.settings_section_portability),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                )
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        FilledTonalButton(
                            onClick = { showImportFormatDialog = true },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.btn_import_vault))
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FilledTonalButton(
                                onClick = {
                                    onExportBitwardenJson { json ->
                                        pendingExportText = json
                                        exportJsonLauncher.launch("aropass-bitwarden.json")
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(stringResource(R.string.btn_export_bw_json), maxLines = 1)
                            }
                            FilledTonalButton(
                                onClick = {
                                    onExportKeepassXml { xml ->
                                        pendingExportText = xml
                                        exportXmlLauncher.launch("aropass-keepass.xml")
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Text(stringResource(R.string.btn_export_keepass_xml), maxLines = 1)
                            }
                        }
                    }
                }
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                FilledTonalButton(
                    onClick = onOpenAutofillSettings,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.btn_autofill_and_otp_settings))
                }

                FilledTonalButton(
                    onClick = { showRekeyDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.btn_rotate_master_password))
                }

                Button(
                    onClick = onLockVault,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.btn_lock_vault_now))
                }
            }
        }
    }

    if (showImportFormatDialog) {
        AlertDialog(
            onDismissRequest = { showImportFormatDialog = false },
            title = { Text(stringResource(R.string.dialog_import_format_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    VaultImportFormat.entries.forEach { fmt ->
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            shape = MaterialTheme.shapes.small,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    showImportFormatDialog = false
                                    pendingImportFormat = fmt
                                    importDocLauncher.launch(arrayOf("*/*"))
                                },
                        ) {
                            Text(
                                text = stringResource(fmt.labelRes),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showImportFormatDialog = false }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }

    pendingKdbxBytes?.let { kdbxBytes ->
        var kdbxPassword by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { pendingKdbxBytes = null },
            title = { Text(stringResource(R.string.dialog_kdbx_password_title)) },
            text = {
                OutlinedTextField(
                    value = kdbxPassword,
                    onValueChange = { kdbxPassword = it },
                    label = { Text(stringResource(R.string.field_kdbx_password)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        val pw = kdbxPassword
                        pendingKdbxBytes = null
                        onImportKeepassKdbx(kdbxBytes, pw)
                    },
                ) {
                    Text(stringResource(R.string.action_import))
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingKdbxBytes = null }) {
                    Text(stringResource(R.string.action_cancel))
                }
            },
        )
    }

    if (showRekeyDialog) {
        RotatePasswordDialog(
            onDismiss = { showRekeyDialog = false },
            onConfirm = { oldPw, newPw ->
                onRotateMasterPassword(oldPw, newPw)
                showRekeyDialog = false
            },
        )
    }

    if (showBiometricEnrollDialog) {
        ConfirmBiometricPasswordDialog(
            onDismiss = { showBiometricEnrollDialog = false },
            onConfirm = { pw ->
                onEnableBiometric(pw)
                showBiometricEnrollDialog = false
            },
        )
    }
}

@Composable
private fun ConfirmBiometricPasswordDialog(
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var masterPassword by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.dialog_enable_biometric_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = stringResource(R.string.dialog_enable_biometric_desc),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    label = { Text(stringResource(R.string.master_password_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = masterPassword.isNotEmpty(),
                onClick = { onConfirm(masterPassword) },
            ) {
                Text(stringResource(R.string.action_continue))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

@Composable
private fun RotatePasswordDialog(
    onDismiss: () -> Unit,
    onConfirm: (String, String) -> Unit,
) {
    var oldPassword by remember { mutableStateOf("") }
    var newPassword by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.dialog_rotate_password_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = oldPassword,
                    onValueChange = { oldPassword = it },
                    label = { Text(stringResource(R.string.field_current_master_password)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
                OutlinedTextField(
                    value = newPassword,
                    onValueChange = { newPassword = it },
                    label = { Text(stringResource(R.string.field_new_master_password)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
                OutlinedTextField(
                    value = confirmPassword,
                    onValueChange = { confirmPassword = it },
                    label = { Text(stringResource(R.string.field_confirm_new_password)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = oldPassword.isNotEmpty() && newPassword.length >= 8 && newPassword == confirmPassword,
                onClick = { onConfirm(oldPassword, newPassword) },
            ) {
                Text(stringResource(R.string.btn_rotate_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

/** `关闭 / Off | Solo | Ocean` pills; Solo and Ocean stay English in every locale. */
@Composable
private fun SharkModePills(selected: SharkMode, onSelect: (SharkMode) -> Unit) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        SharkMode.entries.forEach { mode ->
            val label = stringResource(
                when (mode) {
                    SharkMode.OFF -> R.string.shark_mode_off
                    SharkMode.SOLO -> R.string.shark_mode_solo
                    SharkMode.OCEAN -> R.string.shark_mode_ocean
                },
            )
            SharkPill(label = label, isSelected = selected == mode, onClick = { onSelect(mode) })
        }
    }
}

/** `Mono | Prism` pills, freely combinable with Solo or Ocean. */
@Composable
private fun SharkStylePills(selected: SharkStyle, onSelect: (SharkStyle) -> Unit) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        SharkStyle.entries.forEach { style ->
            val label = stringResource(
                when (style) {
                    SharkStyle.MONO -> R.string.shark_style_mono
                    SharkStyle.PRISM -> R.string.shark_style_prism
                },
            )
            SharkPill(label = label, isSelected = selected == style, onClick = { onSelect(style) })
        }
    }
}

@Composable
private fun SharkPill(label: String, isSelected: Boolean, onClick: () -> Unit) {
    val contentPadding = PaddingValues(horizontal = 14.dp)
    if (isSelected) {
        FilledTonalButton(
            onClick = onClick,
            shape = MaterialTheme.shapes.extraLarge,
            contentPadding = contentPadding,
        ) {
            Text(label, maxLines = 1)
        }
    } else {
        TextButton(
            onClick = onClick,
            shape = MaterialTheme.shapes.extraLarge,
            contentPadding = contentPadding,
        ) {
            Text(label, maxLines = 1)
        }
    }
}
