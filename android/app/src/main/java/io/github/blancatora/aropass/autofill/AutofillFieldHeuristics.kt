package io.github.blancatora.aropass.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

enum class FieldRole {
    USERNAME,
    PASSWORD,
    OTP,
    NONE,
}

data class NodeSignal(
    val idKey: String,
    val parentKey: String,
    val hints: List<String> = emptyList(),
    val webDomain: String? = null,
    val idEntry: String? = null,
    val hintText: String? = null,
    val contentDesc: String? = null,
    val isPasswordVariation: Boolean = false,
    val isNumericInput: Boolean = false,
    val maxLength: Int = -1,
    val isEditable: Boolean = true,
)

data class ParsedAutofillForm(
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val otpIds: List<AutofillId>,
    val webDomain: String?,
    val packageName: String?,
)

object AutofillFieldHeuristics {
    private val indexedSmsOtpRegex = Regex("^smsotpcode([1-8])$", RegexOption.IGNORE_CASE)

    private val otpHintTokens = listOf(
        "smsotpcode",
        "onetimecode",
        "one-time-code",
        "one_time_code",
    )

    private val englishOtpRegex = Regex(
        "\\b(otp|totp|2fa|mfa|vcode|smscode|verify_?code|auth_?code|passcode|pin_?code|verification_?code)\\b",
        RegexOption.IGNORE_CASE,
    )

    private val chineseOtpKeywords = listOf(
        "验证码",
        "校验码",
        "动态码",
        "短信码",
        "安全码",
        "口令码",
        "动态密码",
        "短信验证",
    )

    private val chineseUserKeywords = listOf(
        "手机号",
        "手机号码",
        "账号",
        "用户名",
        "邮箱",
        "登录名",
    )

    private val englishUserRegex = Regex(
        "\\b(user(name)?|email|account|login|phone|mobile)\\b",
        RegexOption.IGNORE_CASE,
    )

    fun classifyField(signal: NodeSignal): FieldRole {
        for (rawHint in signal.hints) {
            val h = rawHint.trim()
            val lower = h.lowercase()
            if (indexedSmsOtpRegex.matches(lower) || otpHintTokens.any { lower == it }) {
                return FieldRole.OTP
            }
            if (h.equals(View.AUTOFILL_HINT_PASSWORD, ignoreCase = true) ||
                lower == "newpassword"
            ) {
                return FieldRole.PASSWORD
            }
            if (h.equals(View.AUTOFILL_HINT_USERNAME, ignoreCase = true) ||
                h.equals(View.AUTOFILL_HINT_EMAIL_ADDRESS, ignoreCase = true) ||
                h.equals(View.AUTOFILL_HINT_PHONE, ignoreCase = true) ||
                lower == "phonenumber" ||
                lower == "phonenational"
            ) {
                return FieldRole.USERNAME
            }
        }

        if (!signal.isEditable) return FieldRole.NONE

        val combined = buildString {
            signal.hints.forEach { append(it).append(' ') }
            signal.idEntry?.let { append(it).append(' ') }
            signal.hintText?.let { append(it).append(' ') }
            signal.contentDesc?.let { append(it).append(' ') }
        }
        val lowerCombined = combined.lowercase()

        if (chineseOtpKeywords.any { combined.contains(it) } ||
            englishOtpRegex.containsMatchIn(lowerCombined)
        ) {
            return FieldRole.OTP
        }

        if (signal.isPasswordVariation) {
            return FieldRole.PASSWORD
        }

        if (combined.contains("密码")) {
            return FieldRole.PASSWORD
        }

        if (chineseUserKeywords.any { combined.contains(it) } ||
            englishUserRegex.containsMatchIn(lowerCombined)
        ) {
            return FieldRole.USERNAME
        }

        return FieldRole.NONE
    }

    fun detectMultiBoxOtpGroup(nodes: List<NodeSignal>): List<String> {
        val indexed = nodes.mapNotNull { node ->
            val idx = node.hints.firstNotNullOfOrNull { hint ->
                indexedSmsOtpRegex.matchEntire(hint.trim())?.groupValues?.get(1)?.toIntOrNull()
            }
            if (idx != null) idx to node.idKey else null
        }
        if (indexed.size in 4..8) {
            return indexed.sortedBy { it.first }.map { it.second }
        }

        val siblingGroups = nodes
            .filter { it.isEditable && !it.isPasswordVariation && it.maxLength == 1 }
            .groupBy { it.parentKey }
        for ((_, group) in siblingGroups) {
            if (group.size in 4..8) {
                return group.map { it.idKey }
            }
        }
        return emptyList()
    }

    fun extractForm(structure: AssistStructure): ParsedAutofillForm {
        val idToAutofillId = LinkedHashMap<String, AutofillId>()
        val collected = mutableListOf<NodeSignal>()
        var foundDomain: String? = null
        var seq = 0

        fun visit(node: AssistStructure.ViewNode, parentKey: String) {
            if (foundDomain == null && !node.webDomain.isNullOrBlank()) {
                foundDomain = node.webDomain
            }
            val currentGroupKey = "node_${seq++}"
            val aid = node.autofillId
            if (aid != null && node.isEnabled) {
                val inputType = node.inputType
                val cls = inputType and InputType.TYPE_MASK_CLASS
                val variation = inputType and InputType.TYPE_MASK_VARIATION
                val isPasswordVar = cls == InputType.TYPE_CLASS_TEXT && (
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                    )
                val isNumeric = cls == InputType.TYPE_CLASS_NUMBER
                val className = node.className.orEmpty()
                val looksEditable = node.autofillType == View.AUTOFILL_TYPE_TEXT ||
                    className.contains("EditText", ignoreCase = true) ||
                    inputType != InputType.TYPE_NULL

                val key = aid.toString() + "#" + currentGroupKey
                idToAutofillId[key] = aid
                collected.add(
                    NodeSignal(
                        idKey = key,
                        parentKey = parentKey,
                        hints = node.autofillHints?.toList().orEmpty(),
                        webDomain = node.webDomain,
                        idEntry = node.idEntry,
                        hintText = node.hint,
                        contentDesc = node.contentDescription?.toString(),
                        isPasswordVariation = isPasswordVar,
                        isNumericInput = isNumeric,
                        maxLength = node.maxTextLength,
                        isEditable = looksEditable,
                    ),
                )
            }
            for (i in 0 until node.childCount) {
                visit(node.getChildAt(i), currentGroupKey)
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            visit(structure.getWindowNodeAt(i).rootViewNode, "win_$i")
        }

        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var singleOtpId: AutofillId? = null

        val multiOtpKeys = detectMultiBoxOtpGroup(collected)
        val multiOtpSet = multiOtpKeys.toSet()

        for (signal in collected) {
            if (signal.idKey in multiOtpSet) continue
            when (classifyField(signal)) {
                FieldRole.USERNAME -> if (usernameId == null) usernameId = idToAutofillId[signal.idKey]
                FieldRole.PASSWORD -> if (passwordId == null) passwordId = idToAutofillId[signal.idKey]
                FieldRole.OTP -> if (singleOtpId == null) singleOtpId = idToAutofillId[signal.idKey]
                FieldRole.NONE -> Unit
            }
        }

        val otpIds = if (multiOtpKeys.isNotEmpty()) {
            multiOtpKeys.mapNotNull { idToAutofillId[it] }
        } else {
            listOfNotNull(singleOtpId)
        }

        return ParsedAutofillForm(
            usernameId = usernameId,
            passwordId = passwordId,
            otpIds = otpIds,
            webDomain = foundDomain,
            packageName = structure.activityComponent?.packageName,
        )
    }
}
