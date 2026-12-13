package io.github.blancatora.aropass.autofill

import android.app.assist.AssistStructure
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import io.github.blancatora.aropass.state.AropassSessionHolder

class AropassAutofillService : AutofillService() {

    private data class ParsedFields(
        var usernameId: AutofillId? = null,
        var passwordId: AutofillId? = null,
        var webDomain: String? = null,
        var packageName: String? = null,
    )

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val handle = AropassSessionHolder.handle
        val unlocked = runCatching { handle.isUnlocked() }.getOrDefault(false)
        if (!unlocked) {
            callback.onSuccess(null)
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }

        val parsed = ParsedFields(packageName = structure.activityComponent?.packageName)
        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode
            traverseNode(root, parsed)
        }

        val userId = parsed.usernameId
        val passId = parsed.passwordId
        if (userId == null && passId == null) {
            callback.onSuccess(null)
            return
        }

        val queryTarget = parsed.webDomain ?: parsed.packageName ?: ""
        val candidates = runCatching {
            handle.matchAutofillCandidates(queryTarget)
        }.getOrDefault(emptyList())

        if (candidates.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val responseBuilder = FillResponse.Builder()
        var datasetCount = 0

        for (candidate in candidates) {
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, "${candidate.title} (${candidate.username})")
            }
            val datasetBuilder = Dataset.Builder()
            var hasField = false
            if (userId != null && candidate.username.isNotEmpty()) {
                datasetBuilder.setValue(userId, AutofillValue.forText(candidate.username), presentation)
                hasField = true
            }
            if (passId != null && candidate.password.isNotEmpty()) {
                datasetBuilder.setValue(passId, AutofillValue.forText(candidate.password), presentation)
                hasField = true
            }
            if (hasField) {
                responseBuilder.addDataset(datasetBuilder.build())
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
        callback.onSuccess()
    }

    private fun traverseNode(node: AssistStructure.ViewNode, parsed: ParsedFields) {
        if (parsed.webDomain == null && !node.webDomain.isNullOrBlank()) {
            parsed.webDomain = node.webDomain
        }
        val hints = node.autofillHints
        val aid = node.autofillId
        if (aid != null && hints != null) {
            for (hint in hints) {
                when {
                    hint.equals(View.AUTOFILL_HINT_USERNAME, ignoreCase = true) ||
                        hint.equals(View.AUTOFILL_HINT_EMAIL_ADDRESS, ignoreCase = true) -> {
                        if (parsed.usernameId == null) parsed.usernameId = aid
                    }

                    hint.equals(View.AUTOFILL_HINT_PASSWORD, ignoreCase = true) -> {
                        if (parsed.passwordId == null) parsed.passwordId = aid
                    }
                }
            }
        }
        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), parsed)
        }
    }
}
