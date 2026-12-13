package io.github.blancatora.aropass.ui

import android.os.Build
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import io.github.blancatora.aropass.security.BiometricVaultHelper
import io.github.blancatora.aropass.state.AropassTab
import io.github.blancatora.aropass.state.VaultViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AropassApp(viewModel: VaultViewModel) {
    val state by viewModel.uiState.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }
    val activity = LocalContext.current as? FragmentActivity
    var showGoogleImportDialog by remember { mutableStateOf(false) }
    var showMsCsvDialog by remember { mutableStateOf(false) }
    var showQrScannerDialog by remember { mutableStateOf(false) }

    LaunchedEffect(state.statusBanner, state.errorMessage) {
        val msg = state.errorMessage ?: state.statusBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearBanner()
        }
    }

    if (!state.unlocked) {
        UnlockScreen(
            vaultExists = state.vaultExists,
            busy = state.busy,
            biometricReady = state.biometricAvailable && state.biometricEnrolled,
            errorMessage = state.errorMessage,
            onCreateVault = { viewModel.createVault(it) },
            onUnlock = { viewModel.unlock(it) },
            onBiometricUnlock = {
                if (activity != null) {
                    BiometricVaultHelper.unlockWithBiometricPrompt(
                        activity = activity,
                        onPasswordRecovered = { pw -> viewModel.unlock(pw) },
                        onError = { err -> viewModel.reportError(err) },
                    )
                } else {
                    viewModel.reportError("Biometric host activity unavailable")
                }
            },
        )
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Aropass") },
                actions = {
                    IconButton(onClick = { viewModel.lock() }) {
                        Icon(Icons.Rounded.Lock, contentDescription = "Lock Vault")
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = state.selectedTab == AropassTab.VAULT,
                    onClick = { viewModel.selectTab(AropassTab.VAULT) },
                    icon = { Icon(Icons.Rounded.Key, contentDescription = null) },
                    label = { Text("Vault") },
                )
                NavigationBarItem(
                    selected = state.selectedTab == AropassTab.AUTHENTICATOR,
                    onClick = { viewModel.selectTab(AropassTab.AUTHENTICATOR) },
                    icon = { Icon(Icons.Rounded.VerifiedUser, contentDescription = null) },
                    label = { Text("2FA") },
                )
                NavigationBarItem(
                    selected = state.selectedTab == AropassTab.SECURITY,
                    onClick = { viewModel.selectTab(AropassTab.SECURITY) },
                    icon = { Icon(Icons.Rounded.Security, contentDescription = null) },
                    label = { Text("Security") },
                )
                NavigationBarItem(
                    selected = state.selectedTab == AropassTab.SETTINGS,
                    onClick = { viewModel.selectTab(AropassTab.SETTINGS) },
                    icon = { Icon(Icons.Rounded.Settings, contentDescription = null) },
                    label = { Text("Sync") },
                )
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            if (state.selectedTab == AropassTab.VAULT || state.selectedTab == AropassTab.AUTHENTICATOR) {
                OutlinedTextField(
                    value = state.searchQuery,
                    onValueChange = { viewModel.updateSearchQuery(it) },
                    label = { Text("Search vault or authenticator...") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                )
            }

            when (state.selectedTab) {
                AropassTab.VAULT -> VaultScreen(
                    entries = state.entries,
                    onUpsertEntry = { viewModel.upsertEntry(it) },
                    onDeleteEntry = { viewModel.deleteEntry(it) },
                )

                AropassTab.AUTHENTICATOR -> AuthenticatorScreen(
                    otpCards = state.otpCards,
                    onScanQrClick = { showQrScannerDialog = true },
                    onImportGoogleClick = { showGoogleImportDialog = true },
                    onImportMsCsvClick = { showMsCsvDialog = true },
                )

                AropassTab.SECURITY -> SecurityScreen(
                    watchtower = state.watchtowerReport,
                    generatedSecret = state.generatedSecret,
                    onRefreshWatchtower = { viewModel.refreshWatchtower() },
                    onGeneratePassword = { len, u, l, d, s, ex ->
                        viewModel.generatePassword(len, u, l, d, s, ex)
                    },
                    onGeneratePassphrase = { words, cap, num ->
                        viewModel.generatePassphrase(words, cap, num)
                    },
                )

                AropassTab.SETTINGS -> SettingsScreen(
                    syncBackendLabel = state.syncBackendLabel,
                    cloudIdentity = state.cloudIdentity,
                    biometricAvailable = state.biometricAvailable,
                    biometricEnrolled = state.biometricEnrolled,
                    onToggleCloudSync = { enabled ->
                        viewModel.setCloudSyncOptIn(
                            enabled,
                            listOf(Build.MANUFACTURER, Build.MODEL, Build.BRAND),
                        )
                    },
                    onEnableBiometric = { pw ->
                        viewModel.verifyMasterPasswordForBiometric(pw) {
                            if (activity != null) {
                                BiometricVaultHelper.enrollWithBiometricPrompt(
                                    activity = activity,
                                    masterPassword = pw,
                                    onSuccess = {
                                        viewModel.refreshBiometricState()
                                        viewModel.reportBanner("Biometric unlock enabled")
                                    },
                                    onError = { err -> viewModel.reportError(err) },
                                )
                            } else {
                                viewModel.reportError("Biometric host activity unavailable")
                            }
                        }
                    },
                    onDisableBiometric = { viewModel.disableBiometricUnlock() },
                    onRotateMasterPassword = { oldPw, newPw ->
                        viewModel.rotateMasterPassword(oldPw, newPw)
                    },
                    onLockVault = { viewModel.lock() },
                )
            }
        }
    }

    if (showGoogleImportDialog) {
        TextImportDialog(
            title = "Import Google Authenticator Migration URI",
            label = "otpauth-migration://offline?data=...",
            onDismiss = { showGoogleImportDialog = false },
            onConfirm = {
                viewModel.importGoogleMigration(it)
                showGoogleImportDialog = false
            },
        )
    }

    if (showMsCsvDialog) {
        TextImportDialog(
            title = "Import Microsoft Authenticator CSV",
            label = "Paste CSV content...",
            onDismiss = { showMsCsvDialog = false },
            onConfirm = {
                viewModel.importMicrosoftCsv(it)
                showMsCsvDialog = false
            },
        )
    }

    if (showQrScannerDialog) {
        QrScannerDialog(
            onScanned = { uri ->
                showQrScannerDialog = false
                viewModel.importScannedQr(uri)
            },
            onDismiss = { showQrScannerDialog = false },
        )
    }
}

@Composable
private fun TextImportDialog(
    title: String,
    label: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var text by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text(label) },
                maxLines = 6,
            )
        },
        confirmButton = {
            TextButton(
                enabled = text.isNotBlank(),
                onClick = { onConfirm(text.trim()) },
            ) {
                Text("Import")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}
