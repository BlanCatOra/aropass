package io.github.blancatora.aropass.ui

import android.os.Build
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.BuildConfig
import io.github.blancatora.aropass.theme.segmentedGroupShape
import uniffi.aropass_ffi.FfiCloudIdentityStatus

@Composable
fun SettingsScreen(
    syncBackendLabel: String,
    cloudIdentity: FfiCloudIdentityStatus,
    biometricAvailable: Boolean,
    biometricEnrolled: Boolean,
    dynamicColorEnabled: Boolean,
    onToggleDynamicColor: (Boolean) -> Unit,
    onToggleCloudSync: (Boolean) -> Unit,
    onEnableBiometric: (String) -> Unit,
    onDisableBiometric: () -> Unit,
    onOpenAutofillSettings: () -> Unit,
    onRotateMasterPassword: (String, String) -> Unit,
    onLockVault: () -> Unit,
) {
    var showRekeyDialog by remember { mutableStateOf(false) }
    var showBiometricEnrollDialog by remember { mutableStateOf(false) }

    val editionLabel = when (BuildConfig.DISTRIBUTION_CHANNEL) {
        "play" -> "Google Play Edition"
        "fdroid" -> "F-Droid FOSS Edition"
        "github" -> "GitHub Direct Edition"
        else -> BuildConfig.DISTRIBUTION_CHANNEL
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        contentPadding = PaddingValues(top = 6.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = "Sync & Privacy",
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
                                text = "Active Backend: $syncBackendLabel",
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
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = if (BuildConfig.ENABLE_EXTERNAL_PAYMENT_LINKS) {
                                "Offline, WebDAV, and Bitwarden/Vaultwarden modes remain free with zero UUID or device binding."
                            } else {
                                "Offline, WebDAV, and Bitwarden/Vaultwarden modes operate locally with zero UUID or device binding."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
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
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Aropass Cloud Sync (Opt-In)",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = "Default OFF. UUID and one-way device digest are created only when enabled.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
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
                                text = "Account UUID: ${cloudIdentity.accountUuid ?: "-"}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                }
            }
        }

        item {
            val securityRowCount = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) 2 else 1
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = "Appearance & Security",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                )
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = segmentedGroupShape(0, securityRowCount),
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
                                    text = "Material You Dynamic Color",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = "Match your system wallpaper palette on Android 12 and newer.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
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
                            Text(
                                text = "Biometric Unlock (Keystore)",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = if (biometricAvailable) {
                                    "Opt-in only. Wraps your local master credential inside hardware-backed Android Keystore."
                                } else {
                                    "Strong biometric authentication is not enrolled or unavailable on this device."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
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
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                FilledTonalButton(
                    onClick = onOpenAutofillSettings,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Autofill & Verification Codes")
                }

                FilledTonalButton(
                    onClick = { showRekeyDialog = true },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Rotate Master Password")
                }

                Button(
                    onClick = onLockVault,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Lock Vault Now")
                }
            }
        }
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
        title = { Text("Enable Biometric Unlock") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Confirm your current Master Password to bind an opt-in Android Keystore biometric key.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = masterPassword,
                    onValueChange = { masterPassword = it },
                    label = { Text("Master Password") },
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
                Text("Continue")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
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
        title = { Text("Rotate Master Password") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = oldPassword,
                    onValueChange = { oldPassword = it },
                    label = { Text("Current Master Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
                OutlinedTextField(
                    value = newPassword,
                    onValueChange = { newPassword = it },
                    label = { Text("New Master Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
                OutlinedTextField(
                    value = confirmPassword,
                    onValueChange = { confirmPassword = it },
                    label = { Text("Confirm New Password") },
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
                Text("Rotate")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}
