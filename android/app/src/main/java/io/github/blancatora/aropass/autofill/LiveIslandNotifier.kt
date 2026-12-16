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
 * Best-effort "live" surface for Android 16+ Live Updates and supported vendor
 * capsules (HyperOS Super Island, ColorOS Fluid Cloud, and other OEMs that
 * surface Android Live Updates).
 *
 * The standard path follows Android's public requirements: ongoing standard
 * notification, content title, `android.requestPromotedOngoing` extra,
 * `POST_PROMOTED_NOTIFICATIONS` manifest permission, and no custom view.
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
            .addExtras(
                android.os.Bundle().apply {
                    putBoolean(PROMOTED_ONGOING_EXTRA, true)
                },
            )
        if (Build.VERSION.SDK_INT >= 36) {
            // The public API is setShortCriticalText(String); reflection keeps
            // compileSdk 35 while still using it on Android 16+.
            runCatching {
                builder.javaClass
                    .getMethod("setShortCriticalText", String::class.java)
                    .invoke(builder, compactChipText(password))
            }
        }
        runCatching {
            XiaomiLiveIsland.attachIfAvailable(context, builder, entryTitle, password)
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

    private const val PROMOTED_ONGOING_EXTRA = "android.requestPromotedOngoing"
}

/**
 * Android 16 documents a suggested maximum of 7 characters for the compact
 * status-bar chip. Show the full password there when it fits, otherwise a
 * clear truncated hint; the expanded notification always carries the full
 * password.
 */
internal fun compactChipText(password: String): String {
    val clean = password.trim()
    return when {
        clean.isEmpty() -> "Aropass"
        clean.length <= 7 -> clean
        else -> clean.take(6) + "…"
    }
}
