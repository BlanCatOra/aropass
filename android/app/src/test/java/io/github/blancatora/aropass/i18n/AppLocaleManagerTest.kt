package io.github.blancatora.aropass.i18n

import org.junit.Assert.assertEquals
import org.junit.Test

class AppLocaleManagerTest {
    @Test
    fun resolvesLanguageTagsConsistently() {
        assertEquals(AppLanguage.ZH_CN, AppLocaleManager.resolveTag("zh-CN"))
        assertEquals(AppLanguage.ZH_CN, AppLocaleManager.resolveTag("zh_Hans_CN"))
        assertEquals(AppLanguage.ZH_CN, AppLocaleManager.resolveTag("zh"))
        assertEquals(AppLanguage.EN, AppLocaleManager.resolveTag("en"))
        assertEquals(AppLanguage.EN, AppLocaleManager.resolveTag("en-US"))
        assertEquals(AppLanguage.EN, AppLocaleManager.resolveTag("en_GB"))
        assertEquals(AppLanguage.SYSTEM, AppLocaleManager.resolveTag("system"))
        assertEquals(AppLanguage.SYSTEM, AppLocaleManager.resolveTag(""))
        assertEquals(AppLanguage.SYSTEM, AppLocaleManager.resolveTag(null))
    }

    @Test
    fun resolvesJapaneseKoreanSpanishAndFrenchTags() {
        assertEquals(AppLanguage.JA, AppLocaleManager.resolveTag("ja"))
        assertEquals(AppLanguage.JA, AppLocaleManager.resolveTag("ja-JP"))
        assertEquals(AppLanguage.JA, AppLocaleManager.resolveTag("ja_JP"))
        assertEquals(AppLanguage.KO, AppLocaleManager.resolveTag("ko"))
        assertEquals(AppLanguage.KO, AppLocaleManager.resolveTag("ko-KR"))
        assertEquals(AppLanguage.KO, AppLocaleManager.resolveTag("ko_KR"))
        assertEquals(AppLanguage.ES, AppLocaleManager.resolveTag("es"))
        assertEquals(AppLanguage.ES, AppLocaleManager.resolveTag("es-MX"))
        assertEquals(AppLanguage.ES, AppLocaleManager.resolveTag("es_419"))
        assertEquals(AppLanguage.FR, AppLocaleManager.resolveTag("fr"))
        assertEquals(AppLanguage.FR, AppLocaleManager.resolveTag("fr-FR"))
        assertEquals(AppLanguage.FR, AppLocaleManager.resolveTag("fr-CA"))
        assertEquals(AppLanguage.FR, AppLocaleManager.resolveTag("fr_CA"))
    }

    @Test
    fun unknownTagsFallBackToSystem() {
        assertEquals(AppLanguage.SYSTEM, AppLocaleManager.resolveTag("de-DE"))
        assertEquals(AppLanguage.SYSTEM, AppLocaleManager.resolveTag("it"))
        assertEquals(AppLanguage.SYSTEM, AppLocaleManager.resolveTag("ru-RU"))
        assertEquals(AppLanguage.SYSTEM, AppLocaleManager.resolveTag("??"))
    }

    @Test
    fun tagValuesRoundTripThroughResolver() {
        for (lang in AppLanguage.entries) {
            assertEquals(lang, AppLocaleManager.resolveTag(lang.tag))
        }
    }
}