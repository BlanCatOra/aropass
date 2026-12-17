package io.github.blancatora.aropass.ui

import android.os.Build
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.Crossfade
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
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
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.core.view.WindowCompat
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLocaleManager
import io.github.blancatora.aropass.security.BiometricVaultHelper
import io.github.blancatora.aropass.state.AropassTab
import io.github.blancatora.aropass.state.SharkMode
import io.github.blancatora.aropass.state.VaultViewModel

@Composable
fun AropassApp(viewModel: VaultViewModel) {
    val state by viewModel.uiState.collectAsState()
    val saveableStateHolder = rememberSaveableStateHolder()
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current
    val resContext = AppLocaleManager.localizedContext(context)
    val activity = context as? FragmentActivity
    val view = LocalView.current
    val darkBars = MaterialTheme.colorScheme.background.luminance() < 0.5f
    SideEffect {
        val window = activity?.window ?: return@SideEffect
        val controller = WindowCompat.getInsetsController(window, view)
        controller.isAppearanceLightStatusBars = !darkBars
        controller.isAppearanceLightNavigationBars = !darkBars
    }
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

    AnimatedContent(
        targetState = state.unlocked,
        transitionSpec = {
            fadeIn(animationSpec = tween(durationMillis = MotionTokens.ENTER_MS)) togetherWith
                fadeOut(animationSpec = tween(durationMillis = MotionTokens.EXIT_MS))
        },
        label = "unlockTransition",
    ) { unlocked ->
        if (!unlocked) {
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
        } else {
            val titleRes = when (state.selectedTab) {
                AropassTab.VAULT -> R.string.tab_vault_title
                AropassTab.AUTHENTICATOR -> R.string.tab_authenticator_title
                AropassTab.SECURITY -> R.string.tab_security_title
                AropassTab.SETTINGS -> R.string.tab_settings_title
            }

            val oceanMode = state.selectedTab == AropassTab.VAULT && state.sharkMode == SharkMode.OCEAN

            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(MaterialTheme.colorScheme.background),
            ) {
                if (oceanMode) {
                    AsciiSharkBackdrop(
                        verifySeq = state.vaultVerifySeq,
                        modifier = Modifier.matchParentSize(),
                        style = state.sharkStyle,
                    )
                }
                Scaffold(
                    containerColor = Color.Transparent,
                    contentWindowInsets = WindowInsets(0, 0, 0, 0),
                    snackbarHost = {
                        SnackbarHost(
                            hostState = snackbarHostState,
                            modifier = Modifier
                                .navigationBarsPadding()
                                .padding(bottom = 96.dp),
                        )
                    },
                ) { _ ->
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top))
                            .padding(top = 72.dp),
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
                                    focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh.copy(
                                        alpha = if (oceanMode) 0.90f else 1f,
                                    ),
                                    unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow.copy(
                                        alpha = if (oceanMode) 0.88f else 1f,
                                    ),
                                    focusedBorderColor = MaterialTheme.colorScheme.primary,
                                    unfocusedBorderColor = Color.Transparent,
                                ),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 20.dp, vertical = 8.dp),
                            )
                        }

                        Box(modifier = Modifier.weight(1f)) {
                            val copiedMsg = resContext.getString(R.string.banner_copied_value)
                            Crossfade(
                                targetState = state.selectedTab,
                                // Compose scales this automatically via MotionDurationScale,
                                // which follows the system animator-duration-scale.
                                animationSpec = tween(durationMillis = MotionTokens.SWITCH_MS),
                                label = "tabCrossfade",
                            ) { tab ->
                                saveableStateHolder.SaveableStateProvider(tab.name) {
                                    when (tab) {
                                        AropassTab.VAULT -> VaultScreen(
                                            allEntries = state.allEntries,
                                            entries = state.entries,
                                            folders = state.folders,
                                            selectedFolder = state.selectedFolder,
                                            unfiledExists = state.unfiledExists,
                                            selectedEntryId = state.selectedEntryId,
                                            selectedEntryAttachments = state.selectedEntryAttachments,
                                            selectedEntryPasskeys = state.selectedEntryPasskeys,
                                            watchtower = state.watchtowerReport,
                                            cloudEnabled = state.cloudIdentity.enabled,
                                            verifySeq = state.vaultVerifySeq,
                                            verifiedRecently = state.vaultVerifiedRecently,
                                            showHero = state.searchQuery.isBlank(),
                                            sharkMode = state.sharkMode,
                                            sharkStyle = state.sharkStyle,
                                            onVerifyVault = { viewModel.verifyVaultStatus() },
                                            onOpenSecurity = { viewModel.selectTab(AropassTab.SECURITY) },
                                            onSelectFolder = { viewModel.selectFolder(it) },
                                            onOpenEntryDetail = { viewModel.openEntryDetail(it) },
                                            onUpsertEntry = { viewModel.upsertEntry(it) },
                                            onToggleFavorite = { viewModel.toggleFavorite(it) },
                                            onDeleteEntry = { viewModel.deleteEntry(it) },
                                            onGenerateInlinePassword = { cb -> viewModel.generateInlinePassword(cb) },
                                            onAddAttachment = { id, name, mime, bytes -> viewModel.addAttachment(id, name, mime, bytes) },
                                            onExportAttachment = { id, attId, cb -> viewModel.exportAttachment(id, attId, cb) },
                                            onDeleteAttachment = { id, attId -> viewModel.deleteAttachment(id, attId) },
                                            onAddPasskey = { id, rpId, rpName, userName, credId ->
                                                viewModel.addPasskey(id, rpId, rpName, userName, credId)
                                            },
                                            onDeletePasskey = { id, pkId -> viewModel.deletePasskey(id, pkId) },
                                            onShowCopied = { viewModel.reportBanner(copiedMsg) },
                                            onShowBanner = { viewModel.reportBanner(it) },
                                        )

                                        AropassTab.AUTHENTICATOR -> AuthenticatorScreen(
                                            otpCards = state.otpCards,
                                            onScanQrClick = { showQrScannerDialog = true },
                                            onImportGoogleClick = { showGoogleImportDialog = true },
                                            onImportMsCsvClick = { showMsCsvDialog = true },
                                            onShowCopied = { viewModel.reportBanner(copiedMsg) },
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
                                            onShowCopied = { viewModel.reportBanner(copiedMsg) },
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
                                                liquidGlassEnabled = state.liquidGlassEnabled,
                                                sharkMode = state.sharkMode,
                                                sharkStyle = state.sharkStyle,
                                                selectedLanguage = state.appLanguage,
                                                onSelectLanguage = { lang -> viewModel.selectLanguage(activity, lang) },
                                                onToggleDynamicColor = { viewModel.setDynamicColorEnabled(it) },
                                                onToggleLiquidGlass = { viewModel.setLiquidGlassEnabled(it) },
                                                onSelectSharkMode = { viewModel.setSharkMode(it) },
                                                onSelectSharkStyle = { viewModel.setSharkStyle(it) },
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
                                                onImportBitwardenJson = { viewModel.importBitwardenJson(it) },
                                                onImportKeepassXml = { viewModel.importKeepassXml(it) },
                                                onImportKeepassKdbx = { bytes, pw -> viewModel.importKeepassKdbx(bytes, pw) },
                                                onImport1password1pux = { viewModel.import1password1pux(it) },
                                                onImport1passwordCsv = { viewModel.import1passwordCsv(it) },
                                                onImportBrowserCsv = { viewModel.importBrowserCsv(it) },
                                                onExportBitwardenJson = { cb -> viewModel.exportBitwardenJson(cb) },
                                                onExportKeepassXml = { cb -> viewModel.exportKeepassXml(cb) },
                                                onShowBanner = { viewModel.reportBanner(it) },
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
                        }
                    }
                }

                FloatingGlassPill(
                    modifier = Modifier
                        .align(Alignment.TopCenter)
                        .statusBarsPadding()
                        .padding(start = 16.dp, top = 8.dp, end = 16.dp)
                        .fillMaxWidth()
                        .height(56.dp),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(start = 16.dp, end = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        // Aropass shield artwork on the warm vermilion brand tile.
                        Box(
                            modifier = Modifier
                                .size(24.dp)
                                .background(MaterialTheme.colorScheme.tertiary, RoundedCornerShape(7.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                painter = painterResource(R.drawable.ic_brand_shield_mono),
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onTertiary,
                                modifier = Modifier.size(16.dp),
                            )
                        }
                        Text(
                            text = stringResource(titleRes),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .weight(1f)
                                .padding(start = 10.dp),
                        )
                        IconButton(onClick = { viewModel.lock() }) {
                            Icon(
                                Icons.Rounded.Lock,
                                contentDescription = stringResource(R.string.cd_lock_vault),
                            )
                        }
                    }
                }

                // Keep scrolled content and the primary action from peeking around the
                // floating bottom navigation; the gradient is tall enough to hide the
                // pill's surroundings but leaves snackbars above it readable.
                Box(
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .fillMaxWidth()
                        .fillMaxHeight(0.12f)
                        .background(
                            Brush.verticalGradient(
                                0f to Color.Transparent,
                                0.5f to MaterialTheme.colorScheme.background,
                                1f to MaterialTheme.colorScheme.background,
                            ),
                        ),
                )

                FloatingGlassPill(
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .navigationBarsPadding()
                        .padding(start = 16.dp, end = 16.dp, bottom = 12.dp)
                        .fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        FloatingNavItem(
                            selected = state.selectedTab == AropassTab.VAULT,
                            label = stringResource(R.string.nav_vault),
                            icon = Icons.Rounded.Key,
                            onClick = { viewModel.selectTab(AropassTab.VAULT) },
                            modifier = Modifier.weight(1f),
                        )
                        FloatingNavItem(
                            selected = state.selectedTab == AropassTab.AUTHENTICATOR,
                            label = stringResource(R.string.nav_authenticator),
                            icon = Icons.Rounded.VerifiedUser,
                            onClick = { viewModel.selectTab(AropassTab.AUTHENTICATOR) },
                            modifier = Modifier.weight(1f),
                        )
                        FloatingNavItem(
                            selected = state.selectedTab == AropassTab.SECURITY,
                            label = stringResource(R.string.nav_security),
                            icon = Icons.Rounded.Security,
                            onClick = { viewModel.selectTab(AropassTab.SECURITY) },
                            modifier = Modifier.weight(1f),
                        )
                        FloatingNavItem(
                            selected = state.selectedTab == AropassTab.SETTINGS,
                            label = stringResource(R.string.nav_settings),
                            icon = Icons.Rounded.Settings,
                            onClick = { viewModel.selectTab(AropassTab.SETTINGS) },
                            modifier = Modifier.weight(1f),
                        )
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
    }
}

@Composable
private fun FloatingNavItem(
    selected: Boolean,
    label: String,
    icon: ImageVector,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val shape = RoundedCornerShape(24.dp)
    val contentColor = if (selected) {
        MaterialTheme.colorScheme.onSecondaryContainer
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }
    Surface(
        modifier = modifier
            .height(56.dp)
            .clip(shape)
            .clickable(onClick = onClick),
        shape = shape,
        color = if (selected) MaterialTheme.colorScheme.secondaryContainer else Color.Transparent,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 2.dp, vertical = 5.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = contentColor,
                modifier = Modifier.size(22.dp),
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = contentColor,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Ellipsis,
            )
        }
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
