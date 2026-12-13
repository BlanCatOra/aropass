package io.github.blancatora.aropass.autofill

object OtpCodeParser {
    private val redactedMarkers = listOf(
        "sensitive notification content hidden",
        "敏感通知内容已隐藏",
        "隐藏了敏感通知内容",
        "sensitive content hidden",
    )

    private val contextKeywords = listOf(
        "验证码",
        "校验码",
        "动态码",
        "短信码",
        "安全码",
        "口令",
        "动态密码",
        "verification code",
        "security code",
        "login code",
        "one-time",
        "passcode",
        "auth code",
        "otp",
        "2fa",
    )

    private val pickupTrapKeywords = listOf(
        "取件码",
        "菜鸟",
        "丰巢",
        "快递",
        "驿站",
    )

    private val explicitLoginOtpKeywords = listOf(
        "登录",
        "安全验证",
        "动态口令",
        "验证码",
    )

    private val dateRegex = Regex("\\d{4}[-/年]\\d{1,2}(?:[-/月]\\d{1,2}日?)?")
    private val timeRegex = Regex("\\b\\d{1,2}:\\d{2}(?::\\d{2})?\\b")
    private val currencyRegex = Regex("[¥￥$]\\s*\\d+(?:\\.\\d+)?|\\d+(?:\\.\\d+)?\\s*(?:元|RMB|USD|CNY)", RegexOption.IGNORE_CASE)
    private val durationRegex = Regex("\\d+\\s*(?:分钟|秒钟?|小时|minutes?|mins?|seconds?|secs?|hours?)", RegexOption.IGNORE_CASE)
    private val longNumberRegex = Regex("(?<!\\d)\\d{9,}(?!\\d)")
    private val orderNumberRegex = Regex("(?:订单号|运单号|单号|流水号|order\\s*(?:id|no|#))\\s*[:：]?\\s*\\d+", RegexOption.IGNORE_CASE)

    private val anchoredOtpRegex = Regex(
        "(?:验证码|校验码|动态码|短信码|安全码|动态密码|口令|verification\\s+code|security\\s+code|login\\s+code|passcode|auth\\s+code|otp|pin|code)" +
            "(?:\\s*(?:是|为|is|[:：]))?\\s*[【\\[\\(「]?(\\d{4,8})[】\\]\\)）」]?",
        RegexOption.IGNORE_CASE,
    )

    private val standaloneDigitsRegex = Regex("(?<!\\d)(\\d{4,8})(?!\\d)")

    fun isRedactedSensitiveNotification(
        title: String?,
        text: String?,
        bigText: String?,
    ): Boolean {
        val combined = listOfNotNull(title, text, bigText)
            .joinToString(" ")
            .trim()
            .lowercase()
        if (combined.isEmpty()) return false
        return redactedMarkers.any { combined.contains(it) }
    }

    fun extractCode(
        title: String?,
        text: String?,
        bigText: String?,
    ): String? {
        val raw = listOfNotNull(title, text, bigText)
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .joinToString(" ")
        if (raw.isEmpty()) return null

        val lower = raw.lowercase()
        if (pickupTrapKeywords.any { raw.contains(it) } &&
            !raw.contains("登录") &&
            !raw.contains("动态口令") &&
            !raw.contains("安全验证")
        ) {
            return null
        }

        val hasPinWord = Regex("\\bpin\\b", RegexOption.IGNORE_CASE).containsMatchIn(lower)
        val hasContext = contextKeywords.any { lower.contains(it) } ||
            (hasPinWord && explicitLoginOtpKeywords.any { raw.contains(it) || lower.contains("code") })
        if (!hasContext) {
            return null
        }

        var cleaned = raw
        cleaned = dateRegex.replace(cleaned, " ")
        cleaned = timeRegex.replace(cleaned, " ")
        cleaned = currencyRegex.replace(cleaned, " ")
        cleaned = durationRegex.replace(cleaned, " ")
        cleaned = orderNumberRegex.replace(cleaned, " ")
        cleaned = longNumberRegex.replace(cleaned, " ")

        anchoredOtpRegex.find(cleaned)?.let { match ->
            return match.groupValues[1]
        }

        val candidates = standaloneDigitsRegex
            .findAll(cleaned)
            .map { it.groupValues[1] }
            .toList()
        if (candidates.isEmpty()) return null

        return candidates.firstOrNull { it.length == 6 }
            ?: candidates.firstOrNull { it.length == 4 }
            ?: candidates.first()
    }
}
