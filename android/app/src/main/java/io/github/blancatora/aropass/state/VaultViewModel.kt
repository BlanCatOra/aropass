package io.github.blancatora.aropass.state

import android.app.Activity
import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.autofill.OtpCaptureBridge
import io.github.blancatora.aropass.i18n.AppLanguage
import io.github.blancatora.aropass.i18n.AppLocaleManager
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

/** ASCII shark placement. [SOLO] and [OCEAN] stay English tokens in every locale. */
enum class SharkMode(val prefValue: String) {
    OFF("off"),
    SOLO("solo"),
    OCEAN("ocean"),
    ;

    val isActive: Boolean get() = this != OFF

    companion object {
        /** Accepts new values, legacy strings and legacy booleans without type casts. */
        fun fromPreferences(primary: Any?, legacy: Any? = null): SharkMode {
            fun parse(value: Any?): SharkMode? = when (value) {
                is Boolean -> if (value) OCEAN else OFF
                is String -> when (value.lowercase()) {
                    "off" -> OFF
                    "solo", "single" -> SOLO
                    "ocean", "school" -> OCEAN
                    else -> null
                }
                else -> null
            }
            return parse(primary) ?: parse(legacy) ?: OCEAN
        }
    }
}

/** ASCII shark look; freely combinable with [SharkMode.SOLO] and [SharkMode.OCEAN]. */
enum class SharkStyle(val prefValue: String) {
    MONO("mono"),
    PRISM("prism"),
    ;

    /** Prism paints the subtle 1px grid; Mono never does. */
    val showGrid: Boolean get() = this == PRISM

    /** Prism fills shaded cell blocks; Mono paints pure glyphs only. */
    val fillsCells: Boolean get() = this == PRISM

    companion object {
        fun fromPreferences(primary: Any?, legacy: Any? = null): SharkStyle {
            fun parse(value: Any?): SharkStyle? = when (value) {
                is String -> when (value.lowercase()) {
                    "mono", "monochrome" -> MONO
                    "prism", "color", "colour" -> PRISM
                    else -> null
                }
                else -> null
            }
            return parse(primary) ?: parse(legacy) ?: PRISM
        }
    }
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
    val syncBackendLabel: String = "",
    val biometricAvailable: Boolean = false,
    val biometricEnrolled: Boolean = false,
    val dynamicColorEnabled: Boolean = true,
    val liquidGlassEnabled: Boolean = true,
    val sharkMode: SharkMode = SharkMode.OCEAN,
    val sharkStyle: SharkStyle = SharkStyle.PRISM,
    val vaultVerifySeq: Long = 0L,
    val vaultVerifiedRecently: Boolean = false,
    val appLanguage: AppLanguage = AppLanguage.SYSTEM,
)

class VaultViewModel : ViewModel() {
    companion object {
        private const val UI_PREFS_NAME = "aropass_ui_prefs"
        private const val KEY_DYNAMIC_COLOR = "dynamic_color_enabled"
        private const val KEY_LIQUID_GLASS = "liquid_glass_enabled"
        private const val KEY_SHARK_MODE = "shark_mode"
        private const val KEY_SHARK_STYLE = "shark_style"
        private const val KEY_SHARK_LEGACY = "ascii_shark_enabled"
        private const val KEY_SHARK_LEGACY_ALT = "shark_enabled"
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

    private fun localizedCtx(): Context? = appContext?.let { AppLocaleManager.localizedContext(it) }

    private fun str(resId: Int, vararg args: Any): String {
        val ctx = localizedCtx() ?: return ""
        return if (args.isEmpty()) ctx.getString(resId) else ctx.getString(resId, *args)
    }

    fun initialize(context: Context) {
        val appCtx = context.applicationContext
        appContext = appCtx
        val file = AropassSessionHolder.vaultFile(appCtx)
        vaultPath = file.absolutePath
        val exists = file.exists()
        val isOpen = runCatching { handle.isUnlocked() }.getOrDefault(false)
        val prefs = appCtx.getSharedPreferences(UI_PREFS_NAME, Context.MODE_PRIVATE)
        val dynamicColor = prefs.getBoolean(KEY_DYNAMIC_COLOR, true)
        val liquidGlass = prefs.getBoolean(KEY_LIQUID_GLASS, true)
        val sharkMode = SharkMode.fromPreferences(
            primary = prefs.all[KEY_SHARK_MODE],
            legacy = prefs.all[KEY_SHARK_LEGACY] ?: prefs.all[KEY_SHARK_LEGACY_ALT],
        )
        val sharkStyle = SharkStyle.fromPreferences(primary = prefs.all[KEY_SHARK_STYLE])
        val lang = AppLocaleManager.currentLanguage(context)
        val lctx = AppLocaleManager.localizedContext(context)
        _uiState.update { state ->
            state.copy(
                vaultExists = exists,
                unlocked = isOpen,
                biometricAvailable = BiometricVaultHelper.canUseBiometrics(appCtx),
                biometricEnrolled = BiometricVaultHelper.isEnrolled(appCtx),
                dynamicColorEnabled = dynamicColor,
                liquidGlassEnabled = liquidGlass,
                sharkMode = sharkMode,
                sharkStyle = sharkStyle,
                appLanguage = lang,
                syncBackendLabel = lctx.getString(
                    if (state.cloudIdentity.enabled) R.string.sync_backend_cloud else R.string.sync_backend_offline,
                ),
            )
        }
        if (isOpen) {
            refreshUnlockedData()
        }
    }

    fun refreshLanguage(context: Context) {
        val lang = AppLocaleManager.currentLanguage(context)
        val lctx = AppLocaleManager.localizedContext(context)
        _uiState.update { state ->
            state.copy(
                appLanguage = lang,
                syncBackendLabel = lctx.getString(
                    if (state.cloudIdentity.enabled) R.string.sync_backend_cloud else R.string.sync_backend_offline,
                ),
            )
        }
    }

    fun selectLanguage(activity: Activity?, language: AppLanguage) {
        if (activity != null) {
            AppLocaleManager.applyLanguage(activity, language)
        }
        val lctx = (activity ?: appContext)?.let { AppLocaleManager.localizedContext(it) }
        _uiState.update { state ->
            state.copy(
                appLanguage = language,
                syncBackendLabel = lctx?.getString(
                    if (state.cloudIdentity.enabled) R.string.sync_backend_cloud else R.string.sync_backend_offline,
                ) ?: state.syncBackendLabel,
            )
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

    fun setLiquidGlassEnabled(enabled: Boolean) {
        appContext
            ?.getSharedPreferences(UI_PREFS_NAME, Context.MODE_PRIVATE)
            ?.edit()
            ?.putBoolean(KEY_LIQUID_GLASS, enabled)
            ?.apply()
        _uiState.update { it.copy(liquidGlassEnabled = enabled) }
    }

    fun setSharkMode(mode: SharkMode) {
        appContext
            ?.getSharedPreferences(UI_PREFS_NAME, Context.MODE_PRIVATE)
            ?.edit()
            ?.putString(KEY_SHARK_MODE, mode.prefValue)
            ?.apply()
        _uiState.update { it.copy(sharkMode = mode) }
    }

    fun setSharkStyle(style: SharkStyle) {
        appContext
            ?.getSharedPreferences(UI_PREFS_NAME, Context.MODE_PRIVATE)
            ?.edit()
            ?.putString(KEY_SHARK_STYLE, style.prefValue)
            ?.apply()
        _uiState.update { it.copy(sharkStyle = style) }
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
                statusBanner = str(R.string.banner_biometric_disabled),
            )
        }
    }

    fun verifyMasterPasswordForBiometric(masterPassword: String, onVerified: () -> Unit) {
        if (vaultPath.isEmpty()) {
            reportError(str(R.string.err_vault_not_initialized))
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
                    .onFailure { reportError(str(R.string.err_incorrect_master_password)) }
            }
        }
    }

    fun importScannedQr(rawUri: String) {
        val fallback = str(R.string.qr_fallback_title).ifEmpty { "Scanned 2FA" }
        when (val payload = parseScannedOtpPayload(rawUri, fallback)) {
            null -> reportError(str(R.string.err_unsupported_qr))
            is ScannedOtpPayload.GoogleMigration -> importGoogleMigration(payload.uri)
            is ScannedOtpPayload.SingleOtp -> upsertEntry(
                FfiVaultEntryInput(
                    id = null,
                    title = payload.title,
                    username = payload.username,
                    password = "",
                    url = null,
                    notes = str(R.string.note_imported_via_qr),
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
                _uiState.update {
                    it.copy(
                        busy = false,
                        errorMessage = err.message ?: str(R.string.err_create_vault_failed),
                    )
                }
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
                _uiState.update {
                    it.copy(
                        busy = false,
                        errorMessage = err.message ?: str(R.string.err_unlock_failed),
                    )
                }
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
                _uiState.update { it.copy(statusBanner = str(R.string.banner_saved_item)) }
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
                _uiState.update {
                    it.copy(statusBanner = str(R.string.banner_imported_google, imported.toInt()))
                }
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
                _uiState.update {
                    it.copy(statusBanner = str(R.string.banner_imported_ms_csv, imported.toInt()))
                }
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
                        syncBackendLabel = str(
                            if (status.enabled) R.string.sync_backend_cloud else R.string.sync_backend_offline,
                        ),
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

    fun verifyVaultStatus() {
        val query = _uiState.value.searchQuery
        viewModelScope.launch(Dispatchers.IO) {
            val nowSec = (System.currentTimeMillis() / 1000L).toULong()
            runCatching {
                val entries = handle.listEntries(query)
                val otps = handle.authenticatorCards(nowSec, query)
                val cloud = handle.cloudIdentityStatus()
                val watchtower = handle.runWatchtower()
                _uiState.update {
                    it.copy(
                        entries = entries,
                        otpCards = otps,
                        cloudIdentity = cloud,
                        syncBackendLabel = str(
                            if (cloud.enabled) R.string.sync_backend_cloud else R.string.sync_backend_offline,
                        ),
                        watchtowerReport = watchtower,
                    )
                }
            }.onSuccess {
                _uiState.update { state ->
                    state.copy(
                        vaultVerifySeq = state.vaultVerifySeq + 1L,
                        vaultVerifiedRecently = true,
                        statusBanner = str(R.string.banner_vault_verified),
                    )
                }
                delay(2400L)
                _uiState.update { it.copy(vaultVerifiedRecently = false) }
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
                _uiState.update {
                    it.copy(errorMessage = err.message ?: str(R.string.err_password_gen_failed))
                }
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
                _uiState.update {
                    it.copy(errorMessage = err.message ?: str(R.string.err_passphrase_gen_failed))
                }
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
                        statusBanner = str(R.string.banner_password_rotated),
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        busy = false,
                        errorMessage = err.message ?: str(R.string.err_rotate_password_failed),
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
            _uiState.update {
                it.copy(
                    entries = entries,
                    otpCards = otps,
                    cloudIdentity = cloud,
                    syncBackendLabel = str(
                        if (cloud.enabled) R.string.sync_backend_cloud else R.string.sync_backend_offline,
                    ),
                    watchtowerReport = watchtower,
                )
            }
        }
    }
}
