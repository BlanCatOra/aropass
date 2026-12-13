package io.github.blancatora.aropass.autofill

import android.app.Notification
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.os.Build
import android.os.PersistableBundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLocaleManager

class AropassNotificationListenerService : NotificationListenerService() {
    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val notification = sbn?.notification ?: return
        if (sbn.packageName == packageName) return
        if (!OtpCaptureBridge.isEnabled(applicationContext)) return

        val extras = notification.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()

        if (OtpCodeParser.isRedactedSensitiveNotification(title, text, bigText)) {
            OtpCaptureBridge.recordSensitiveRedaction()
            return
        }

        val code = OtpCodeParser.extractCode(title, text, bigText) ?: return
        val sourceLabel = resolveSourceLabel(sbn.packageName, title)
        OtpCaptureBridge.recordExtractedOtp(code, sourceLabel)

        if (OtpCaptureBridge.isAutoCopyEnabled(applicationContext)) {
            copyOtpSensitively(code)
        }
    }

    private fun resolveSourceLabel(pkg: String, title: String?): String {
        val appLabel = runCatching {
            val info = packageManager.getApplicationInfo(pkg, 0)
            packageManager.getApplicationLabel(info).toString()
        }.getOrNull()
        val defaultSource = AppLocaleManager.localizedContext(applicationContext)
            .getString(R.string.notif_source_default)
        return appLabel?.ifBlank { null } ?: title?.take(24) ?: defaultSource
    }

    private fun copyOtpSensitively(code: String) {
        val clipboard = getSystemService(ClipboardManager::class.java) ?: return
        val label = AppLocaleManager.localizedContext(applicationContext)
            .getString(R.string.notif_clip_label)
        val clip = ClipData.newPlainText(label, code)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
    }
}
