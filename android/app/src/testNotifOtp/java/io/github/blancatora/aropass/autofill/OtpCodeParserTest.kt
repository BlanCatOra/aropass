package io.github.blancatora.aropass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OtpCodeParserTest {

    @Test
    fun extractsChineseAndEnglishVerificationCodes() {
        assertEquals(
            "482910",
            OtpCodeParser.extractCode("短信", "【阿里云】您的验证码为：482910，请勿泄露给他人。", null),
        )
        assertEquals(
            "839201",
            OtpCodeParser.extractCode("微信", "登录验证码 839201，5分钟内有效", null),
        )
        assertEquals(
            "1234",
            OtpCodeParser.extractCode(null, "您的短信验证码是 1234，请在页面输入", null),
        )
        assertEquals(
            "952718",
            OtpCodeParser.extractCode("银行提醒", null, "动态口令：952718（有效期2分钟）"),
        )
        assertEquals(
            "519204",
            OtpCodeParser.extractCode("GitHub", "Your GitHub verification code is 519204.", null),
        )
        assertEquals(
            "684210",
            OtpCodeParser.extractCode("Auth", "Use OTP 684210 to sign in. Valid for 10 minutes.", null),
        )
    }

    @Test
    fun rejectsNonOtpNumbersAndParcelPickupCodes() {
        assertNull(OtpCodeParser.extractCode("日程提醒", "明天上午10:30在2026会议室开会", null))
        assertNull(OtpCodeParser.extractCode("消费提醒", "您尾号8821卡消费 ¥199.00 元", null))
        assertNull(OtpCodeParser.extractCode("菜鸟驿站", "您的取件码为 12-3-4058，请凭取件码取件", null))
        assertNull(OtpCodeParser.extractCode("订单通知", "您的订单号 202612140019283 已发货", null))
        assertNull(OtpCodeParser.extractCode("客服", "如有疑问请联系 13800138000", null))
    }

    @Test
    fun detectsAndroidSensitiveRedactionMarkers() {
        assertTrue(
            OtpCodeParser.isRedactedSensitiveNotification(
                "Messages",
                "Sensitive notification content hidden",
                null,
            ),
        )
        assertTrue(
            OtpCodeParser.isRedactedSensitiveNotification(
                "信息",
                "敏感通知内容已隐藏",
                null,
            ),
        )
        assertFalse(
            OtpCodeParser.isRedactedSensitiveNotification(
                "GitHub",
                "Your verification code is 519204",
                null,
            ),
        )
    }
}
