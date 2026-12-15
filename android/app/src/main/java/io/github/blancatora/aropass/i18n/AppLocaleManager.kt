package io.github.blancatora.aropass.i18n

import android.app.Activity
import android.app.LocaleManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import java.util.Locale

enum class AppLanguage(val tag: String) {
    SYSTEM("system"),
    ZH_CN("zh-CN"),
    EN("en"),
    JA("ja"),
    KO("ko"),
    ES("es"),
    FR("fr"),
    ;
}

object AppLocaleManager {
    private const val PREFS_NAME = "aropass_ui_prefs"
    private const val KEY_APP_LANGUAGE = "app_language"

    fun resolveTag(raw: String?): AppLanguage {
        val normalized = raw?.trim()?.lowercase(Locale.ROOT).orEmpty()
        return when {
            normalized.startsWith("zh") -> AppLanguage.ZH_CN
            normalized == "en" || normalized.startsWith("en-") || normalized.startsWith("en_") -> AppLanguage.EN
            normalized == "ja" || normalized.startsWith("ja-") || normalized.startsWith("ja_") -> AppLanguage.JA
            normalized == "ko" || normalized.startsWith("ko-") || normalized.startsWith("ko_") -> AppLanguage.KO
            normalized == "es" || normalized.startsWith("es-") || normalized.startsWith("es_") -> AppLanguage.ES
            normalized == "fr" || normalized.startsWith("fr-") || normalized.startsWith("fr_") -> AppLanguage.FR
            else -> AppLanguage.SYSTEM
        }
    }

    fun currentLanguage(context: Context): AppLanguage {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val locales = context.getSystemService(LocaleManager::class.java)?.applicationLocales
            if (locales != null && !locales.isEmpty) {
                return resolveTag(locales[0]?.toLanguageTag())
            }
            return AppLanguage.SYSTEM
        }
        val stored = context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_APP_LANGUAGE, AppLanguage.SYSTEM.tag)
        return resolveTag(stored)
    }

    fun applyLanguage(activity: Activity, language: AppLanguage) {
        activity.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_APP_LANGUAGE, language.tag)
            .commit()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val localeList = when (language) {
                AppLanguage.SYSTEM -> LocaleList.getEmptyLocaleList()
                AppLanguage.ZH_CN,
                AppLanguage.EN,
                AppLanguage.JA,
                AppLanguage.KO,
                AppLanguage.ES,
                AppLanguage.FR,
                -> LocaleList.forLanguageTags(language.tag)
            }
            activity.getSystemService(LocaleManager::class.java)?.applicationLocales = localeList
        } else {
            activity.recreate()
        }
    }

    fun wrapContext(base: Context): Context {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return base
        }
        return applyLegacyLocaleConfig(base, currentLanguage(base))
    }

    fun localizedContext(context: Context): Context {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return context
        }
        return applyLegacyLocaleConfig(context, currentLanguage(context))
    }

    private fun applyLegacyLocaleConfig(context: Context, language: AppLanguage): Context {
        val locale = when (language) {
            AppLanguage.SYSTEM -> return context
            AppLanguage.ZH_CN -> Locale.SIMPLIFIED_CHINESE
            AppLanguage.EN -> Locale.ENGLISH
            AppLanguage.JA -> Locale.JAPANESE
            AppLanguage.KO -> Locale.KOREAN
            AppLanguage.ES -> Locale.forLanguageTag("es")
            AppLanguage.FR -> Locale.FRENCH
        }
        Locale.setDefault(locale)
        val config = Configuration(context.resources.configuration)
        config.setLocale(locale)
        return context.createConfigurationContext(config)
    }
}