package io.github.blancatora.aropass.autofill

import android.content.Context

object OtpCaptureBridge : OtpCaptureBridgeApi {
    override val supported: Boolean = false

    override fun isNotificationAccessGranted(context: Context): Boolean = false

    override fun isEnabled(context: Context): Boolean = false

    override fun setEnabled(context: Context, enabled: Boolean) = Unit

    override fun isAutoCopyEnabled(context: Context): Boolean = false

    override fun setAutoCopyEnabled(context: Context, enabled: Boolean) = Unit

    override fun currentSnapshot(): CachedOtpSnapshot? = null

    override fun consumeCurrentSnapshot(): CachedOtpSnapshot? = null

    override fun wasRedactedRecently(): Boolean = false

    override fun clearCache() = Unit
}

object AccessibilityFillBridge : AccessibilityFillBridgeApi {
    override val supported: Boolean = false

    override fun isSystemServiceEnabled(context: Context): Boolean = false

    override fun isOptInEnabled(context: Context): Boolean = false

    override fun setOptInEnabled(context: Context, enabled: Boolean) = Unit
}
