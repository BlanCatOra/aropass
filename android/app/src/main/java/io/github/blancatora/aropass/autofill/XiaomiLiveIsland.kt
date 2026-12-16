package io.github.blancatora.aropass.autofill

import android.app.Notification
import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import org.json.JSONObject

/**
 * Best-effort HyperOS Super Island / focus-notification bridge.
 *
 * HyperOS exposes this as a controlled capability: the app must be registered
 * and allow-listed by Xiaomi, after which the system advertises protocol 3 and
 * answers the `canShowFocus` provider call. Without that allow-list this
 * adapter stays completely inactive. Android 16+ devices use the public Live
 * Updates path in [LiveIslandNotifier] instead.
 */
object XiaomiLiveIsland {
    fun focusProtocol(context: Context): Int = runCatching {
        Settings.System.getInt(context.contentResolver, "notification_focus_protocol", 0)
    }.getOrDefault(0)

    fun canShowFocus(context: Context): Boolean = runCatching {
        val extras = Bundle().apply { putString("package", context.packageName) }
        val reply = context.contentResolver.call(
            Uri.parse("content://miui.statusbar.notification.public"),
            "canShowFocus",
            null,
            extras,
        )
        reply?.getBoolean("canShowFocus", false) ?: false
    }.getOrDefault(false)

    fun isAvailable(context: Context): Boolean = focusProtocol(context) >= 3 && canShowFocus(context)

    fun attachIfAvailable(
        context: Context,
        builder: Notification.Builder,
        entryTitle: String,
        password: String,
    ): Boolean {
        if (!isAvailable(context)) return false
        val payload = buildPayload(entryTitle, password) ?: return false
        builder.addExtras(Bundle().apply { putString("miui.focus.param", payload) })
        return true
    }

    internal fun buildPayload(entryTitle: String, password: String): String? = runCatching {
        val textInfo = JSONObject()
            .put("title", password)
            .put("content", entryTitle)
        val island = JSONObject()
            .put("islandProperty", 1)
            .put(
                "smallIslandArea",
                JSONObject()
                    .put("type", 1)
                    .put("textInfo", JSONObject().put("title", password).put("content", entryTitle)),
            )
            .put(
                "bigIslandArea",
                JSONObject().put(
                    "imageTextInfoLeft",
                    JSONObject()
                        .put("type", 1)
                        .put(
                            "textInfo",
                            textInfo
                                .put("frontTitle", "Aropass")
                                .put("useHighLight", true),
                        ),
                ),
            )
        val paramV2 = JSONObject()
            .put("protocol", 1)
            .put("business", "aropass")
            .put("enableFloat", false)
            .put("updatable", true)
            .put("ticker", "Aropass · $entryTitle")
            .put("aodTitle", "Aropass")
            .put("param_island", island)
            .put(
                "baseInfo",
                JSONObject()
                    .put("title", "Aropass")
                    .put("content", entryTitle)
                    .put("colorTitle", "#D6B36A")
                    .put("type", 2),
            )
        JSONObject().put("param_v2", paramV2).toString()
    }.getOrNull()
}
