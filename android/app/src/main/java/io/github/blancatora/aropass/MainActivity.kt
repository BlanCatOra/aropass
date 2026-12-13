package io.github.blancatora.aropass

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.fragment.app.FragmentActivity
import io.github.blancatora.aropass.state.VaultViewModel
import io.github.blancatora.aropass.theme.AropassTheme
import io.github.blancatora.aropass.ui.AropassApp

class MainActivity : FragmentActivity() {
    private val viewModel: VaultViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        enableEdgeToEdge()
        viewModel.initialize(applicationContext)
        setContent {
            val state by viewModel.uiState.collectAsState()
            AropassTheme(dynamicColor = state.dynamicColorEnabled) {
                AropassApp(viewModel = viewModel)
            }
        }
    }
}
