package io.github.blancatora.aropass.state

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.blancatora.aropass.autofill.OtpCaptureBridge
import io.github.blancatora.aropass.security.BiometricVaultHelper
import io.github.blancatora.aropass.ui.ScannedOtpPayload
import io.github.blancatora.aropass.ui.parseScannedOtpPayload
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.aropass_ffi.AropassVaultHandle
import uniffi.aropass_ffi.FfiCloudIdentityStatus
import uniffi.aropass_ffi.FfiGeneratedSecret
import uniffi.aropass_ffi.FfiOtpCodeView
import uniffi.aropass_ffi.FfiPassphraseOptions
import uniffi.aropass_ffi.FfiPasswordGenOptions
import uniffi.aropass_ffi.FfiVaultEntry
import uniffi.aropass_ffi.FfiVaultEntryInput
import uniffi.aropass_ffi.FfiWatchtowerReport
import uniffi.aropass_ffi.generateStrongPassphrase
import uniffi.aropass_ffi.generateStrongPassword
import java.io.File
import java.util.UUID

object AropassSessionHolder {
    val handle: AropassVaultHandle by lazy { AropassVaultHandle() }

    fun vaultFile(context: Context): File = File(context.filesDir, "aropass_vault.aropass")
}

enum class AropassTab {
    VAULT,
    AUTHENTICATOR,
    SECURITY,
    SETTINGS,
}

data class VaultUiState(
    val unlocked: Boolean = false,
    val vaultExists: Boolean = false,
    val busy: Boolean = false,
    val errorMessage: String? = null,
    val statusBanner: String? = null,
    val searchQuery: String = "",
    val selectedTab: AropassTab = AropassTab.VAULT,
    val entries: List<FfiVaultEntry> = emptyList(),
    val otpCards: List<FfiOtpCodeView> = emptyList(),
    val watchtowerReport: FfiWatchtowerReport? = null,
    val generatedSecret: FfiGeneratedSecret? = null,
    val cloudIdentity: FfiCloudIdentityStatus = FfiCloudIdentityStatus(
        enabled = false,
        accountUuid = null,
        optInDeviceDigestHex = null,
    ),
    val syncBackendLabel: String = "Offline Only",
    val biometricAvailable: Boolean = false,
    val biometricEnrolled: Boolean = false,
    val dynamicColorEnabled: Boolean = true,
)

class VaultViewModel : ViewModel() {
    companion object {
        private const val UI_PREFS_NAME = "aropass_ui_prefs"
        private const val KEY_DYNAMIC_COLOR = "dynamic_color_enabled"
    }

    private val handle = AropassSessionHolder.handle
    private val _uiState = MutableStateFlow(VaultUiState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    private var vaultPath: String = ""
    private var appContext: Context? = null

    init {
        viewModelScope.launch {
            while (true) {
                delay(1000L)
                if (_uiState.value.unlocked) {
                    refreshUnlockedData()
                }
            }
        }
    }

    fun initialize(context: Context) {
        val appCtx = context.applicationContext
        appContext = appCtx
        val file = AropassSessionHolder.vaultFile(appCtx)
        vaultPath = file.absolutePath
        val exists = file.exists()
        val isOpen = runCatching { handle.isUnlocked() }.getOrDefault(false)
        val dynamicColor = appCtx
            .getSharedPreferences(UI_PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_DYNAMIC_COLOR, true)
        _uiState.update {
            it.copy(
                vaultExists = exists,
                unlocked = isOpen,
                biometricAvailable = BiometricVaultHelper.canUseBiometrics(appCtx),
                biometricEnrolled = BiometricVaultHelper.isEnrolled(appCtx),
                dynamicColorEnabled = dynamicColor,
            )
        }
        if (isOpen) {
            refreshUnlockedData()
        }
    }

    fun setDynamicColorEnabled(enabled: Boolean) {
        appContext
            ?.getSharedPreferences(UI_PREFS_NAME, Context.MODE_PRIVATE)
            ?.edit()
            ?.putBoolean(KEY_DYNAMIC_COLOR, enabled)
            ?.apply()
        _uiState.update { it.copy(dynamicColorEnabled = enabled) }
    }

    fun refreshBiometricState() {
        val ctx = appContext ?: return
        _uiState.update {
            it.copy(
                biometricAvailable = BiometricVaultHelper.canUseBiometrics(ctx),
                biometricEnrolled = BiometricVaultHelper.isEnrolled(ctx),
            )
        }
    }

    fun disableBiometricUnlock() {
        val ctx = appContext ?: return
        BiometricVaultHelper.clearEnrollment(ctx)
        _uiState.update {
            it.copy(
                biometricEnrolled = false,
                statusBanner = "Biometric unlock disabled",
            )
        }
    }

    fun verifyMasterPasswordForBiometric(masterPassword: String, onVerified: () -> Unit) {
        if (vaultPath.isEmpty()) {
            reportError("Vault path not initialized")
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val verified = runCatching {
                AropassVaultHandle().use { probe ->
                    probe.unlock(vaultPath, masterPassword)
                    probe.lock()
                }
            }
            withContext(Dispatchers.Main) {
                verified
                    .onSuccess { onVerified() }
                    .onFailure { reportError("Incorrect master password") }
            }
        }
    }

    fun importScannedQr(rawUri: String) {
        when (val payload = parseScannedOtpPayload(rawUri)) {
            null -> reportError("Unsupported QR code; expected otpauth:// or otpauth-migration://")
            is ScannedOtpPayload.GoogleMigration -> importGoogleMigration(payload.uri)
            is ScannedOtpPayload.SingleOtp -> upsertEntry(
                FfiVaultEntryInput(
                    id = null,
                    title = payload.title,
                    username = payload.username,
                    password = "",
                    url = null,
                    notes = "Imported via QR scanner",
                    otpauthUri = payload.uri,
                    folder = "Authenticator",
                    favorite = false,
                ),
            )
        }
    }

    fun reportError(message: String) {
        _uiState.update { it.copy(errorMessage = message) }
    }

    fun reportBanner(message: String) {
        _uiState.update { it.copy(statusBanner = message) }
    }

    fun createVault(masterPassword: String) {
        if (vaultPath.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(busy = true, errorMessage = null) }
            runCatching {
                handle.createNewVault(vaultPath, masterPassword)
            }.onSuccess {
                _uiState.update { it.copy(unlocked = true, vaultExists = true, busy = false) }
                refreshUnlockedData()
            }.onFailure { err ->
                _uiState.update { it.copy(busy = false, errorMessage = err.message ?: "Failed to create vault") }
            }
        }
    }

    fun unlock(masterPassword: String) {
        if (vaultPath.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(busy = true, errorMessage = null) }
            runCatching {
                handle.unlock(vaultPath, masterPassword)
            }.onSuccess {
                _uiState.update { it.copy(unlocked = true, busy = false) }
                refreshUnlockedData()
            }.onFailure { err ->
                _uiState.update { it.copy(busy = false, errorMessage = err.message ?: "Unlock failed") }
            }
        }
    }

    fun lock() {
        runCatching { handle.lock() }
        OtpCaptureBridge.clearCache()
        _uiState.update {
            it.copy(
                unlocked = false,
                entries = emptyList(),
                otpCards = emptyList(),
                watchtowerReport = null,
                generatedSecret = null,
                cloudIdentity = FfiCloudIdentityStatus(false, null, null),
            )
        }
    }

    fun selectTab(tab: AropassTab) {
        _uiState.update { it.copy(selectedTab = tab) }
    }

    fun updateSearchQuery(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
        refreshUnlockedData()
    }

    fun upsertEntry(input: FfiVaultEntryInput) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                handle.upsertEntry(input)
            }.onSuccess {
                refreshUnlockedData()
                _uiState.update { it.copy(statusBanner = "Saved item") }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun deleteEntry(entryId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                handle.deleteEntry(entryId)
            }.onSuccess {
                refreshUnlockedData()
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun importGoogleMigration(uri: String) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                handle.importGoogleMigrationUri(uri)
            }.onSuccess { imported ->
                refreshUnlockedData()
                _uiState.update { it.copy(statusBanner = "Imported $imported account(s) from Google Migration") }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun importMicrosoftCsv(csvText: String) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                handle.importMicrosoftCsv(csvText)
            }.onSuccess { imported ->
                refreshUnlockedData()
                _uiState.update { it.copy(statusBanner = "Imported $imported account(s) from Microsoft CSV") }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun setCloudSyncOptIn(enabled: Boolean, deviceSignals: List<String>) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                if (enabled) {
                    val existingUuid = handle.cloudIdentityStatus().accountUuid ?: UUID.randomUUID().toString()
                    handle.optInCloudIdentity(existingUuid, deviceSignals)
                } else {
                    handle.disableCloudIdentity()
                }
            }.onSuccess { status ->
                _uiState.update {
                    it.copy(
                        cloudIdentity = status,
                        syncBackendLabel = if (status.enabled) "Aropass Cloud Sync (Opt-In)" else "Offline Only",
                    )
                }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun refreshWatchtower() {
        viewModelScope.launch(Dispatchers.Default) {
            runCatching {
                handle.runWatchtower()
            }.onSuccess { report ->
                _uiState.update { it.copy(watchtowerReport = report) }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message) }
            }
        }
    }

    fun generatePassword(
        length: Int,
        uppercase: Boolean,
        lowercase: Boolean,
        digits: Boolean,
        symbols: Boolean,
        excludeAmbiguous: Boolean,
    ) {
        viewModelScope.launch(Dispatchers.Default) {
            runCatching {
                generateStrongPassword(
                    FfiPasswordGenOptions(
                        length = length.coerceAtLeast(1).toUInt(),
                        uppercase = uppercase,
                        lowercase = lowercase,
                        digits = digits,
                        symbols = symbols,
                        excludeAmbiguous = excludeAmbiguous,
                    ),
                )
            }.onSuccess { generated ->
                _uiState.update { it.copy(generatedSecret = generated) }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "Password generation failed") }
            }
        }
    }

    fun generatePassphrase(
        wordCount: Int,
        capitalize: Boolean,
        includeNumber: Boolean,
    ) {
        viewModelScope.launch(Dispatchers.Default) {
            runCatching {
                generateStrongPassphrase(
                    FfiPassphraseOptions(
                        wordCount = wordCount.coerceAtLeast(1).toUInt(),
                        separator = "-",
                        capitalize = capitalize,
                        includeNumber = includeNumber,
                    ),
                )
            }.onSuccess { generated ->
                _uiState.update { it.copy(generatedSecret = generated) }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "Passphrase generation failed") }
            }
        }
    }

    fun rotateMasterPassword(oldPassword: String, newPassword: String) {
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(busy = true, errorMessage = null) }
            runCatching {
                handle.rotateMasterPassword(oldPassword, newPassword)
            }.onSuccess {
                appContext?.let { ctx -> BiometricVaultHelper.clearEnrollment(ctx) }
                _uiState.update {
                    it.copy(
                        busy = false,
                        biometricEnrolled = false,
                        statusBanner = "Master password rotated and local vault re-sealed",
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        busy = false,
                        errorMessage = err.message ?: "Failed to rotate master password",
                    )
                }
            }
        }
    }

    fun clearBanner() {
        _uiState.update { it.copy(statusBanner = null, errorMessage = null) }
    }

    private fun refreshUnlockedData() {
        val q = _uiState.value.searchQuery
        val nowSec = (System.currentTimeMillis() / 1000L).toULong()
        runCatching {
            val entries = handle.listEntries(q)
            val otps = handle.authenticatorCards(nowSec, q)
            val cloud = handle.cloudIdentityStatus()
            val watchtower = handle.runWatchtower()
            listOf(entries, otps, cloud, watchtower)
        }.onSuccess { bundle ->
            @Suppress("UNCHECKED_CAST")
            _uiState.update {
                it.copy(
                    entries = bundle[0] as List<FfiVaultEntry>,
                    otpCards = bundle[1] as List<FfiOtpCodeView>,
                    cloudIdentity = bundle[2] as FfiCloudIdentityStatus,
                    watchtowerReport = bundle[3] as FfiWatchtowerReport,
                )
            }
        }
    }
}
