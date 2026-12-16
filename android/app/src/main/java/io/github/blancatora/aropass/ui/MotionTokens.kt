package io.github.blancatora.aropass.ui

import android.content.Context
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext

/** Cross-platform motion tokens -- mirrors motion-spec.md and the CSS/Rust token modules. */
object MotionTokens {
    const val ENTER_MS = 167
    const val SWITCH_MS = 180
    const val EXIT_MS = 120
    const val EMPH_MS = 333

    // Hero verification timeline (VaultHeroCard). Kept next to the shared
    // tokens so no screen hard-codes animation durations.
    const val VERIFY_SWEEP_MS = 180
    const val VERIFY_LIFT_MS = 440
    const val VERIFY_CONFIRM_MS = 360
    const val VERIFY_RETURN_MS = 280
    const val VERIFY_HOLD_MS = 900L
    const val VERIFY_REDUCED_DELAY_MS = 400L
}

/**
 * Observe the system animator-duration-scale at runtime instead of reading it
 * once. Compose already scales its own animations via MotionDurationScale; this
 * helper is for the places where we branch on the preference ourselves
 * (e.g. the hero verification timeline).
 */
@Composable
fun rememberReducedMotion(): Boolean {
    val context = LocalContext.current
    var reduced by remember {
        mutableStateOf(isReducedMotion(context))
    }
    DisposableEffect(context) {
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                reduced = isReducedMotion(context)
            }
        }
        context.contentResolver.registerContentObserver(
            Settings.Global.getUriFor(Settings.Global.ANIMATOR_DURATION_SCALE),
            false,
            observer,
        )
        onDispose {
            context.contentResolver.unregisterContentObserver(observer)
        }
    }
    return reduced
}

private fun isReducedMotion(context: Context): Boolean = runCatching {
    Settings.Global.getFloat(
        context.contentResolver,
        Settings.Global.ANIMATOR_DURATION_SCALE,
        1f,
    ) == 0f
}.getOrDefault(false)
