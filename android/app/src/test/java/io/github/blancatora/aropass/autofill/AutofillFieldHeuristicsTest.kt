package io.github.blancatora.aropass.autofill

import android.view.View
import org.junit.Assert.assertEquals
import org.junit.Test

class AutofillFieldHeuristicsTest {

    @Test
    fun classifiesStandardAndroidHints() {
        assertEquals(
            FieldRole.USERNAME,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("u", "p", hints = listOf(View.AUTOFILL_HINT_USERNAME)),
            ),
        )
        assertEquals(
            FieldRole.USERNAME,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("e", "p", hints = listOf(View.AUTOFILL_HINT_EMAIL_ADDRESS)),
            ),
        )
        assertEquals(
            FieldRole.PASSWORD,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("pw", "p", hints = listOf(View.AUTOFILL_HINT_PASSWORD)),
            ),
        )
        assertEquals(
            FieldRole.OTP,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("o", "p", hints = listOf("smsOTPCode")),
            ),
        )
    }

    @Test
    fun classifiesChineseAndEnglishFormHints() {
        assertEquals(
            FieldRole.USERNAME,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("phone", "form", hintText = "请输入手机号"),
            ),
        )
        assertEquals(
            FieldRole.PASSWORD,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("pwd", "form", hintText = "请输入登录密码", isPasswordVariation = true),
            ),
        )
        assertEquals(
            FieldRole.OTP,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("code", "form", hintText = "请输入6位短信验证码"),
            ),
        )
        assertEquals(
            FieldRole.OTP,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("dyn", "form", idEntry = "et_verify_code", hintText = "动态口令校验码"),
            ),
        )
        assertEquals(
            FieldRole.NONE,
            AutofillFieldHeuristics.classifyField(
                NodeSignal("search", "bar", hintText = "搜索商品"),
            ),
        )
    }

    @Test
    fun detectsIndexedAndSiblingMultiBoxOtpGroups() {
        val indexed = listOf(
            NodeSignal("b3", "row", hints = listOf("smsOTPCode3"), maxLength = 1),
            NodeSignal("b1", "row", hints = listOf("smsOTPCode1"), maxLength = 1),
            NodeSignal("b4", "row", hints = listOf("smsOTPCode4"), maxLength = 1),
            NodeSignal("b2", "row", hints = listOf("smsOTPCode2"), maxLength = 1),
        )
        assertEquals(listOf("b1", "b2", "b3", "b4"), AutofillFieldHeuristics.detectMultiBoxOtpGroup(indexed))

        val siblings = (1..6).map { i ->
            NodeSignal("cell_$i", "otp_row", maxLength = 1, isNumericInput = true)
        } + listOf(
            NodeSignal("other", "header", maxLength = 1),
        )
        assertEquals(
            listOf("cell_1", "cell_2", "cell_3", "cell_4", "cell_5", "cell_6"),
            AutofillFieldHeuristics.detectMultiBoxOtpGroup(siblings),
        )
    }
}
