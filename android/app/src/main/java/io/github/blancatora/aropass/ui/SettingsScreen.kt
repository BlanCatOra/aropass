package io.github.blancatora.aropass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import uniffi.aropass_ffi.FfiCloudIdentityStatus

@Composable
fun SettingsScreen(
    syncBackendLabel: String,
    cloudIdentity: FfiCloudIdentityStatus,
    biometricAvailable: Boolean,
    biometricEnrolled: Boolean,
    onToggleCloudSync: (Boolean) -> Unit,
    onEnableBiometric: (String) -> Unit,
    onDisableBiometric: () -> Unit,
    onRotateMasterPassword: (String, String) -> Unit,
    onLockVault: () -> Unit,
) {
    var showRekeyDialog by remember { mutableStateOf(false) }
    var showBiometricEnrollDialog by remember { mutableStateOf(false) }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Text(
                    text = "Sync & Privacy Mode",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Active Backend: $syncBackendLabel",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = "WebDAV, Bitwarden/Vaultwarden, and Offline modes remain 100% free with zero UUID or device binding.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                            text = "Default OFF. UUID & one-way device digest are created only when enabled.",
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
                    )
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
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
                            "Opt-in only. Wraps your local master credential inside Android Keystore hardware-backed AES-GCM."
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

        OutlinedButton(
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
                )
                OutlinedTextField(
                    value = newPassword,
                    onValueChange = { newPassword = it },
                    label = { Text("New Master Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                )
                OutlinedTextField(
                    value = confirmPassword,
                    onValueChange = { confirmPassword = it },
                    label = { Text("Confirm New Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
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
