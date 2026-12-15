package io.github.blancatora.aropass

import android.content.Context
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.fragment.app.FragmentActivity
import io.github.blancatora.aropass.i18n.AppLocaleManager
import io.github.blancatora.aropass.state.VaultViewModel
import io.github.blancatora.aropass.theme.AropassTheme
import io.github.blancatora.aropass.ui.AropassApp

class MainActivity : FragmentActivity() {
    private val viewModel: VaultViewModel by viewModels()

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLocaleManager.wrapContext(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!BuildConfig.DEBUG) {
            window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE,
            )
        }
        enableEdgeToEdge()
        @Suppress("DEPRECATION")
        window.statusBarColor = Color.TRANSPARENT
        @Suppress("DEPRECATION")
        window.navigationBarColor = Color.TRANSPARENT
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            window.attributes = window.attributes.apply {
                layoutInDisplayCutoutMode =
                    WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            window.isNavigationBarContrastEnforced = false
            window.isStatusBarContrastEnforced = false
        }
        viewModel.initialize(applicationContext)
        viewModel.refreshLanguage(this)
        setContent {
            val state by viewModel.uiState.collectAsState()
            AropassTheme(
                dynamicColor = state.dynamicColorEnabled,
                liquidGlassEnabled = state.liquidGlassEnabled,
            ) {
                AropassApp(viewModel = viewModel)
            }
        }
    }
}
