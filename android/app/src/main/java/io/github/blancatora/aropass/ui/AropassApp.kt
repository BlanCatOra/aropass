package io.github.blancatora.aropass.ui

import android.os.Build
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLocaleManager
import io.github.blancatora.aropass.security.BiometricVaultHelper
import io.github.blancatora.aropass.state.AropassTab
import io.github.blancatora.aropass.state.VaultViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AropassApp(viewModel: VaultViewModel) {
    val state by viewModel.uiState.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current
    val resContext = AppLocaleManager.localizedContext(context)
    val activity = context as? FragmentActivity
    var showGoogleImportDialog by remember { mutableStateOf(false) }
    var showMsCsvDialog by remember { mutableStateOf(false) }
    var showQrScannerDialog by remember { mutableStateOf(false) }
    var showAutofillSettings by remember { mutableStateOf(false) }

    LaunchedEffect(state.selectedTab) {
        if (state.selectedTab != AropassTab.SETTINGS) {
            showAutofillSettings = false
        }
    }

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
            selectedLanguage = state.appLanguage,
            onSelectLanguage = { lang -> viewModel.selectLanguage(activity, lang) },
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
                    viewModel.reportError(resContext.getString(R.string.err_biometric_host_unavailable))
                }
            },
        )
        return
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
                title = {
                    val titleRes = when (state.selectedTab) {
                        AropassTab.VAULT -> R.string.tab_vault_title
                        AropassTab.AUTHENTICATOR -> R.string.tab_authenticator_title
                        AropassTab.SECURITY -> R.string.tab_security_title
                        AropassTab.SETTINGS -> R.string.tab_settings_title
                    }
                    Text(stringResource(titleRes), fontWeight = FontWeight.SemiBold)
                },
                actions = {
                    IconButton(onClick = { viewModel.lock() }) {
                        Icon(
                            Icons.Rounded.Lock,
                            contentDescription = stringResource(R.string.cd_lock_vault),
                        )
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainerLow) {
                NavigationBarItem(
                    selected = state.selectedTab == AropassTab.VAULT,
                    onClick = { viewModel.selectTab(AropassTab.VAULT) },
                    icon = { Icon(Icons.Rounded.Key, contentDescription = null) },
                    label = { Text(stringResource(R.string.nav_vault)) },
                )
                NavigationBarItem(
                    selected = state.selectedTab == AropassTab.AUTHENTICATOR,
                    onClick = { viewModel.selectTab(AropassTab.AUTHENTICATOR) },
                    icon = { Icon(Icons.Rounded.VerifiedUser, contentDescription = null) },
                    label = { Text(stringResource(R.string.nav_authenticator)) },
                )
                NavigationBarItem(
                    selected = state.selectedTab == AropassTab.SECURITY,
                    onClick = { viewModel.selectTab(AropassTab.SECURITY) },
                    icon = { Icon(Icons.Rounded.Security, contentDescription = null) },
                    label = { Text(stringResource(R.string.nav_security)) },
                )
                NavigationBarItem(
                    selected = state.selectedTab == AropassTab.SETTINGS,
                    onClick = { viewModel.selectTab(AropassTab.SETTINGS) },
                    icon = { Icon(Icons.Rounded.Settings, contentDescription = null) },
                    label = { Text(stringResource(R.string.nav_settings)) },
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
                    placeholder = { Text(stringResource(R.string.search_placeholder)) },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    trailingIcon = {
                        if (state.searchQuery.isNotEmpty()) {
                            IconButton(onClick = { viewModel.updateSearchQuery("") }) {
                                Icon(
                                    Icons.Rounded.Close,
                                    contentDescription = stringResource(R.string.cd_clear_search),
                                )
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(28.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = Color.Transparent,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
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

                AropassTab.SETTINGS -> if (showAutofillSettings) {
                    OtpAutofillSettingsScreen(
                        onBack = { showAutofillSettings = false },
                        onBanner = { viewModel.reportBanner(it) },
                    )
                } else {
                    SettingsScreen(
                        syncBackendLabel = state.syncBackendLabel,
                        cloudIdentity = state.cloudIdentity,
                        biometricAvailable = state.biometricAvailable,
                        biometricEnrolled = state.biometricEnrolled,
                        dynamicColorEnabled = state.dynamicColorEnabled,
                        selectedLanguage = state.appLanguage,
                        onSelectLanguage = { lang -> viewModel.selectLanguage(activity, lang) },
                        onToggleDynamicColor = { viewModel.setDynamicColorEnabled(it) },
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
                                            viewModel.reportBanner(
                                                resContext.getString(R.string.banner_biometric_enabled),
                                            )
                                        },
                                        onError = { err -> viewModel.reportError(err) },
                                    )
                                } else {
                                    viewModel.reportError(
                                        resContext.getString(R.string.err_biometric_host_unavailable),
                                    )
                                }
                            }
                        },
                        onDisableBiometric = { viewModel.disableBiometricUnlock() },
                        onOpenAutofillSettings = { showAutofillSettings = true },
                        onRotateMasterPassword = { oldPw, newPw ->
                            viewModel.rotateMasterPassword(oldPw, newPw)
                        },
                        onLockVault = { viewModel.lock() },
                    )
                }
            }
        }
    }

    if (showGoogleImportDialog) {
        TextImportDialog(
            title = stringResource(R.string.dialog_import_google_title),
            label = stringResource(R.string.dialog_import_google_label),
            onDismiss = { showGoogleImportDialog = false },
            onConfirm = {
                viewModel.importGoogleMigration(it)
                showGoogleImportDialog = false
            },
        )
    }

    if (showMsCsvDialog) {
        TextImportDialog(
            title = stringResource(R.string.dialog_import_ms_csv_title),
            label = stringResource(R.string.dialog_import_ms_csv_label),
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
                shape = MaterialTheme.shapes.small,
            )
        },
        confirmButton = {
            TextButton(
                enabled = text.isNotBlank(),
                onClick = { onConfirm(text.trim()) },
            ) {
                Text(stringResource(R.string.action_import))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}
