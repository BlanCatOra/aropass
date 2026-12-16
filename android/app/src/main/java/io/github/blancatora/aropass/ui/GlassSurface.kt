package io.github.blancatora.aropass.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.LocalContentColor
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.theme.LocalLiquidGlassEnabled

@Composable
fun FloatingGlassPill(
    modifier: Modifier = Modifier,
    shape: Shape = CircleShape,
    content: @Composable BoxScope.() -> Unit,
) {
    val liquidGlassEnabled = LocalLiquidGlassEnabled.current
    val colors = MaterialTheme.colorScheme
    val isDark = colors.surface.luminance() < 0.5f
    val containerColor = colors.surfaceContainerHigh.copy(
        alpha = if (liquidGlassEnabled) {
            if (isDark) 0.78f else 0.84f
        } else {
            1f
        },
    )
    val borderBrush = if (liquidGlassEnabled) {
        Brush.verticalGradient(
            colors = listOf(
                Color.White.copy(alpha = if (isDark) 0.22f else 0.72f),
                colors.outlineVariant.copy(alpha = 0.18f),
            ),
        )
    } else {
        Brush.verticalGradient(
            colors = listOf(
                colors.outlineVariant.copy(alpha = 0.42f),
                colors.outlineVariant.copy(alpha = 0.42f),
            ),
        )
    }
    val highlightModifier = if (liquidGlassEnabled) {
        Modifier.background(
            Brush.verticalGradient(
                colors = listOf(
                    Color.White.copy(alpha = if (isDark) 0.08f else 0.18f),
                    Color.Transparent,
                ),
            ),
        )
    } else {
        Modifier
    }

    CompositionLocalProvider(LocalContentColor provides colors.onSurface) {
        Box(
            modifier = modifier
                .shadow(
                    elevation = if (liquidGlassEnabled) 7.dp else 3.dp,
                    shape = shape,
                    clip = false,
                )
                .clip(shape)
                .background(containerColor)
                .then(highlightModifier)
                .border(1.dp, borderBrush, shape),
            content = content,
        )
    }
}
