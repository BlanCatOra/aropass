package io.github.blancatora.aropass.autofill

import android.content.ComponentName
import android.content.Context
import android.provider.Settings

object OtpCaptureBridge : OtpCaptureBridgeApi {
    private const val PREFS_NAME = "aropass_otp_capture_prefs"
    private const val KEY_ENABLED = "notif_otp_enabled"
    private const val KEY_AUTO_COPY = "notif_otp_auto_copy"

    private val memoryCache = OtpMemoryCache()

    override val supported: Boolean = true

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun isNotificationAccessGranted(context: Context): Boolean {
        val enabled = Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners",
        ).orEmpty()
        val cn = ComponentName(context, AropassNotificationListenerService::class.java)
        return enabled.split(':').any { token ->
            token.equals(cn.flattenToString(), ignoreCase = true) ||
                token.equals(cn.flattenToShortString(), ignoreCase = true)
        }
    }

    override fun isEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_ENABLED, false)

    override fun setEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_ENABLED, enabled).apply()
        if (!enabled) {
            clearCache()
        }
    }

    override fun isAutoCopyEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_AUTO_COPY, false)

    override fun setAutoCopyEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_AUTO_COPY, enabled).apply()
    }

    fun recordExtractedOtp(code: String, sourceLabel: String) {
        memoryCache.put(code, sourceLabel)
    }

    fun recordSensitiveRedaction() {
        memoryCache.markRedacted()
    }

    override fun currentSnapshot(): CachedOtpSnapshot? = memoryCache.peek()

    override fun consumeCurrentSnapshot(): CachedOtpSnapshot? = memoryCache.consume()

    override fun wasRedactedRecently(): Boolean = memoryCache.wasRedactedRecently()

    override fun clearCache() {
        memoryCache.clear()
    }
}
