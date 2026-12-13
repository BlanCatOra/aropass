package io.github.blancatora.aropass.autofill

import android.accessibilityservice.AccessibilityService
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo

class AropassAccessibilityFillService : AccessibilityService() {

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val eventType = event?.eventType ?: return
        if (eventType != AccessibilityEvent.TYPE_VIEW_FOCUSED &&
            eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED
        ) {
            return
        }
        if (!AccessibilityFillBridge.isOptInEnabled(applicationContext)) return
        if (!OtpCaptureBridge.isEnabled(applicationContext)) return
        if (OtpCaptureBridge.currentSnapshot() == null) return

        val root = rootInActiveWindow ?: return
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return
        if (!isEligibleOtpInput(focused)) return

        val snapshot = OtpCaptureBridge.consumeCurrentSnapshot() ?: return
        val args = Bundle().apply {
            putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, snapshot.code)
        }
        focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }

    override fun onInterrupt() = Unit

    private fun isEligibleOtpInput(node: AccessibilityNodeInfo): Boolean {
        if (!node.isEditable || !node.isEnabled || node.isPassword) return false
        val currentText = node.text?.toString().orEmpty()
        val hintText = node.hintText?.toString().orEmpty()
        if (currentText.isNotEmpty() && currentText != hintText) return false

        val combined = buildString {
            append(hintText).append(' ')
            node.contentDescription?.let { append(it).append(' ') }
            node.viewIdResourceName?.let { append(it).append(' ') }
        }
        val signal = NodeSignal(
            idKey = "focused",
            parentKey = "root",
            idEntry = node.viewIdResourceName,
            hintText = hintText,
            contentDesc = node.contentDescription?.toString(),
            isEditable = true,
        )
        return AutofillFieldHeuristics.classifyField(signal) == FieldRole.OTP ||
            combined.contains("验证码") ||
            combined.contains("校验码")
    }
}
