package io.github.blancatora.aropass.autofill

import android.content.Context

object AccessibilityFillBridge : AccessibilityFillBridgeApi {
    override val supported: Boolean = false

    override fun isSystemServiceEnabled(context: Context): Boolean = false

    override fun isOptInEnabled(context: Context): Boolean = false

    override fun setOptInEnabled(context: Context, enabled: Boolean) = Unit
}
