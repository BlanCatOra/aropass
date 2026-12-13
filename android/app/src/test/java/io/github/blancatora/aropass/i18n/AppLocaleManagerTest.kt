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
        assertEquals(AppLanguage.SYSTEM, AppLocaleManager.resolveTag("fr-FR"))
    }

    @Test
    fun tagValuesRoundTripThroughResolver() {
        for (lang in AppLanguage.entries) {
            assertEquals(lang, AppLocaleManager.resolveTag(lang.tag))
        }
    }
}
