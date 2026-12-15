package io.github.blancatora.aropass.autofill

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import io.github.blancatora.aropass.R

/**
 * Best-effort "live" surface for supported Android 15+ / vendor capsules.
 * Uses the platform promoted-ongoing notification path when available; vendors
 * that expose their own island APIs may surface this as a status chip/capsule.
 */
object LiveIslandNotifier {
    private const val CHANNEL_ID = "aropass_live_password"
    private const val NOTIFICATION_ID = 0x41524F50
    private val handler = Handler(Looper.getMainLooper())

    private fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Aropass",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Password context"
            setShowBadge(false)
            lockscreenVisibility = Notification.VISIBILITY_SECRET
        }
        manager.createNotificationChannel(channel)
    }

    fun showPassword(context: Context, entryTitle: String, password: String) {
        if (password.isEmpty()) return
        ensureChannel(context)
        val builder = Notification.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_brand_shield_mono)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(password)
            .setSubText(entryTitle)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setCategory(Notification.CATEGORY_SERVICE)
        // Android 15 promoted ongoing notifications are the public "live" path
        // used by status-bar chips and some OEM capsules. Reflection keeps the
        // build compatible with older compile SDKs.
        if (Build.VERSION.SDK_INT >= 35) {
            val builderClass = (builder as Any).javaClass
            runCatching {
                builderClass
                    .getMethod("setRequestPromotedOngoing", Boolean::class.javaPrimitiveType)
                    .invoke(builder, true)
            }
            runCatching {
                builderClass
                    .getMethod("setShortCriticalText", CharSequence::class.java)
                    .invoke(builder, "Aropass")
            }
        }
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, builder.build())
        handler.removeCallbacksAndMessages(null)
        handler.postDelayed({ cancel(context) }, 30_000L)
    }

    fun cancel(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.cancel(NOTIFICATION_ID)
    }
}
