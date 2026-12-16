package io.github.blancatora.aropass.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import java.util.concurrent.Executors
import io.github.blancatora.aropass.MainActivity
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLocaleManager
import io.github.blancatora.aropass.state.AropassSessionHolder

class AropassAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = AutofillFieldHeuristics.extractForm(structure)
        val userId = parsed.usernameId
        val passId = parsed.passwordId
        val otpIds = parsed.otpIds
        if (userId == null && passId == null && otpIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val handle = AropassSessionHolder.handle
        val unlocked = runCatching { handle.isUnlocked() }.getOrDefault(false)
        val queryTarget = parsed.webDomain ?: parsed.packageName ?: ""
        val candidates = if (unlocked) {
            runCatching { handle.matchAutofillCandidates(queryTarget) }.getOrDefault(emptyList())
        } else {
            emptyList()
        }

        val capturedOtp = if (otpIds.isNotEmpty() && OtpCaptureBridge.isEnabled(this)) {
            OtpCaptureBridge.currentSnapshot()
        } else {
            null
        }

        if (passId != null && candidates.isNotEmpty()) {
            LiveIslandNotifier.showPassword(this, candidates.first().title, candidates.first().password)
        } else if (passId != null) {
            LiveIslandNotifier.cancel(this)
        }

        if (candidates.isEmpty() && capturedOtp == null) {
            callback.onSuccess(null)
            return
        }

        val responseBuilder = FillResponse.Builder()
        var datasetCount = 0
        var inlineIndex = 0
        val inlineSpecs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest?.inlinePresentationSpecs.orEmpty()
        } else {
            emptyList()
        }
        val maxInlineCount = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest?.maxSuggestionCount ?: 0
        } else {
            0
        }

        val resCtx = AppLocaleManager.localizedContext(this)
        if (capturedOtp != null && otpIds.isNotEmpty()) {
            val inlinePres = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                inlineIndex < maxInlineCount &&
                inlineIndex < inlineSpecs.size
            ) {
                buildInlinePresentation(
                    title = resCtx.getString(R.string.autofill_otp_inline_title, capturedOtp.code),
                    subtitle = capturedOtp.sourceLabel,
                    spec = inlineSpecs[inlineIndex],
                    requestCode = 1000 + inlineIndex,
                ).also { inlineIndex++ }
            } else {
                null
            }

            val otpDataset = buildOtpDataset(
                otpIds = otpIds,
                code = capturedOtp.code,
                menuTitle = resCtx.getString(
                    R.string.autofill_otp_menu_title,
                    capturedOtp.code,
                    capturedOtp.sourceLabel,
                ),
                inlinePresentation = inlinePres,
            )
            if (otpDataset != null) {
                responseBuilder.addDataset(otpDataset)
                datasetCount++
            }
        }

        for (candidate in candidates) {
            val subtitle = candidate.username.ifEmpty {
                candidate.currentTotp?.let { resCtx.getString(R.string.autofill_2fa_label, it) }
                    ?: resCtx.getString(R.string.app_name)
            }
            val menuTitle = buildString {
                append(candidate.title)
                if (candidate.username.isNotEmpty()) {
                    append(" (").append(candidate.username).append(')')
                }
                if (!candidate.currentTotp.isNullOrEmpty() && otpIds.isNotEmpty()) {
                    append(" · ").append(resCtx.getString(R.string.autofill_2fa_label, candidate.currentTotp))
                }
            }

            val inlinePres = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                inlineIndex < maxInlineCount &&
                inlineIndex < inlineSpecs.size
            ) {
                buildInlinePresentation(
                    title = candidate.title,
                    subtitle = subtitle,
                    spec = inlineSpecs[inlineIndex],
                    requestCode = 1000 + inlineIndex,
                ).also { inlineIndex++ }
            } else {
                null
            }

            val dataset = buildCredentialDataset(
                userId = userId,
                passId = passId,
                otpIds = otpIds,
                username = candidate.username,
                password = candidate.password,
                totp = candidate.currentTotp,
                menuTitle = menuTitle,
                inlinePresentation = inlinePres,
            )
            if (dataset != null) {
                responseBuilder.addDataset(dataset)
                datasetCount++
            }
        }

        if (datasetCount == 0) {
            callback.onSuccess(null)
            return
        }

        if (userId != null && passId != null) {
            responseBuilder.setSaveInfo(
                SaveInfo.Builder(
                    SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD,
                    arrayOf(userId, passId),
                ).build(),
            )
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val parsed = structure?.let(AutofillFieldHeuristics::extractForm)
        val values = structure?.let(::collectAutofillValues).orEmpty()
        val password = parsed?.passwordId?.let { values[it] }.orEmpty()
        if (password.isEmpty()) {
            callback.onFailure(getString(R.string.autofill_save_no_password))
            return
        }
        val username = parsed?.usernameId?.let { values[it] }.orEmpty()
        val webDomain = parsed?.webDomain
        val packageName = parsed?.packageName

        saveExecutor.execute {
            val result = runCatching {
                val handle = AropassSessionHolder.handle
                check(handle.isUnlocked()) { getString(R.string.autofill_save_locked) }
                val plan = AutofillSavePlanner.plan(
                    webDomain = webDomain,
                    packageName = packageName,
                    existing = handle.listEntries(""),
                    username = username,
                    password = password,
                ) ?: error(getString(R.string.autofill_save_no_password))
                handle.upsertEntry(plan.input)
            }
            mainHandler.post {
                result.fold(
                    onSuccess = { callback.onSuccess() },
                    onFailure = { callback.onFailure(it.message ?: getString(R.string.autofill_save_failed)) },
                )
            }
        }
    }

    private fun collectAutofillValues(structure: AssistStructure): Map<AutofillId, String> {
        val out = mutableMapOf<AutofillId, String>()
        fun visit(node: AssistStructure.ViewNode) {
            val id = node.autofillId
            val value = node.autofillValue?.textValue?.toString()
            if (id != null && !value.isNullOrEmpty()) out[id] = value
            for (index in 0 until node.childCount) {
                visit(node.getChildAt(index))
            }
        }
        for (index in 0 until structure.windowNodeCount) {
            visit(structure.getWindowNodeAt(index).rootViewNode)
        }
        return out
    }

    companion object {
        private val saveExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "aropass-autofill-save").apply { isDaemon = true }
        }
        private val mainHandler = Handler(Looper.getMainLooper())
    }

    private fun buildMenuView(label: String): RemoteViews =
        RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, label)
        }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun buildInlinePresentation(
        title: String,
        subtitle: String,
        spec: android.widget.inline.InlinePresentationSpec,
        requestCode: Int,
    ): InlinePresentation? {
        if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) {
            return null
        }
        val attribution = PendingIntent.getActivity(
            this,
            requestCode,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val content = InlineSuggestionUi.newContentBuilder(attribution)
            .setTitle(title)
            .setSubtitle(subtitle)
            .build()
        return InlinePresentation(content.slice, spec, false)
    }

    private fun buildOtpDataset(
        otpIds: List<AutofillId>,
        code: String,
        menuTitle: String,
        inlinePresentation: InlinePresentation?,
    ): Dataset? {
        val pairs = mapOtpFields(otpIds, code)
        if (pairs.isEmpty()) return null
        return buildDatasetFromPairs(pairs, menuTitle, inlinePresentation)
    }

    private fun buildCredentialDataset(
        userId: AutofillId?,
        passId: AutofillId?,
        otpIds: List<AutofillId>,
        username: String,
        password: String,
        totp: String?,
        menuTitle: String,
        inlinePresentation: InlinePresentation?,
    ): Dataset? {
        val pairs = mutableListOf<Pair<AutofillId, String>>()
        if (userId != null && username.isNotEmpty()) {
            pairs.add(userId to username)
        }
        if (passId != null && password.isNotEmpty()) {
            pairs.add(passId to password)
        }
        if (!totp.isNullOrEmpty() && otpIds.isNotEmpty()) {
            pairs.addAll(mapOtpFields(otpIds, totp))
        }
        if (pairs.isEmpty()) return null
        return buildDatasetFromPairs(pairs, menuTitle, inlinePresentation)
    }

    private fun mapOtpFields(
        otpIds: List<AutofillId>,
        code: String,
    ): List<Pair<AutofillId, String>> {
        if (otpIds.isEmpty() || code.isEmpty()) return emptyList()
        if (otpIds.size == 1) {
            return listOf(otpIds[0] to code)
        }
        if (code.length != otpIds.size) {
            return emptyList()
        }
        return otpIds.mapIndexed { idx, id -> id to code[idx].toString() }
    }

    @Suppress("DEPRECATION")
    private fun buildDatasetFromPairs(
        pairs: List<Pair<AutofillId, String>>,
        menuTitle: String,
        inlinePresentation: InlinePresentation?,
    ): Dataset {
        val menuView = buildMenuView(menuTitle)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val presBuilder = Presentations.Builder().setMenuPresentation(menuView)
            inlinePresentation?.let { presBuilder.setInlinePresentation(it) }
            val builder = Dataset.Builder(presBuilder.build())
            for ((id, value) in pairs) {
                builder.setField(
                    id,
                    Field.Builder().setValue(AutofillValue.forText(value)).build(),
                )
            }
            return builder.build()
        }

        val builder = Dataset.Builder()
        for ((id, value) in pairs) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
                builder.setValue(id, AutofillValue.forText(value), menuView, inlinePresentation)
            } else {
                builder.setValue(id, AutofillValue.forText(value), menuView)
            }
        }
        return builder.build()
    }
}
