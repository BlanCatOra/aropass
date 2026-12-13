package io.github.blancatora.aropass.autofill

import android.content.Context

data class CachedOtpSnapshot(
    val code: String,
    val sourceLabel: String,
    val remainingSeconds: Long,
)

interface OtpCaptureBridgeApi {
    val supported: Boolean
    fun isNotificationAccessGranted(context: Context): Boolean
    fun isEnabled(context: Context): Boolean
    fun setEnabled(context: Context, enabled: Boolean)
    fun isAutoCopyEnabled(context: Context): Boolean
    fun setAutoCopyEnabled(context: Context, enabled: Boolean)
    fun currentSnapshot(): CachedOtpSnapshot?
    fun consumeCurrentSnapshot(): CachedOtpSnapshot?
    fun wasRedactedRecently(): Boolean
    fun clearCache()
}

interface AccessibilityFillBridgeApi {
    val supported: Boolean
    fun isSystemServiceEnabled(context: Context): Boolean
    fun isOptInEnabled(context: Context): Boolean
    fun setOptInEnabled(context: Context, enabled: Boolean)
}
