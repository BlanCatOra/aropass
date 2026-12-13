package io.github.blancatora.aropass.autofill

import android.content.ComponentName
import android.content.Context
import android.provider.Settings

object AccessibilityFillBridge : AccessibilityFillBridgeApi {
    private const val PREFS_NAME = "aropass_accessibility_prefs"
    private const val KEY_OPT_IN = "accessibility_otp_fallback_enabled"

    override val supported: Boolean = true

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun isSystemServiceEnabled(context: Context): Boolean {
        val enabled = Settings.Secure.getInt(
            context.contentResolver,
            Settings.Secure.ACCESSIBILITY_ENABLED,
            0,
        ) == 1
        if (!enabled) return false
        val services = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        ).orEmpty()
        val cn = ComponentName(context, AropassAccessibilityFillService::class.java)
        return services.split(':').any { token ->
            token.equals(cn.flattenToString(), ignoreCase = true) ||
                token.equals(cn.flattenToShortString(), ignoreCase = true)
        }
    }

    override fun isOptInEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_OPT_IN, false)

    override fun setOptInEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_OPT_IN, enabled).apply()
    }
}
