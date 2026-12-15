package io.github.blancatora.aropass.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Surface
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val AropassDarkColors = darkColorScheme(
    primary = Color(0xFFD8A657),
    onPrimary = Color(0xFF2A1C08),
    primaryContainer = Color(0xFF4A3820),
    onPrimaryContainer = Color(0xFFF3DFC0),
    secondary = Color(0xFFC8BBA5),
    onSecondary = Color(0xFF2A241A),
    secondaryContainer = Color(0xFF3A3328),
    onSecondaryContainer = Color(0xFFEDE4D4),
    tertiary = Color(0xFFA8C7B5),
    onTertiary = Color(0xFF123526),
    tertiaryContainer = Color(0xFF2F4A3D),
    onTertiaryContainer = Color(0xFFC9E8D7),
    background = Color(0xFF12110F),
    onBackground = Color(0xFFECE7DD),
    surface = Color(0xFF12110F),
    onSurface = Color(0xFFECE7DD),
    surfaceVariant = Color(0xFF353029),
    onSurfaceVariant = Color(0xFFB0A898),
    surfaceDim = Color(0xFF12110F),
    surfaceBright = Color(0xFF3A352E),
    surfaceContainerLowest = Color(0xFF0D0C0B),
    surfaceContainerLow = Color(0xFF191815),
    surfaceContainer = Color(0xFF1E1C19),
    surfaceContainerHigh = Color(0xFF282520),
    surfaceContainerHighest = Color(0xFF33302A),
    outline = Color(0xFF8E8575),
    outlineVariant = Color(0xFF353029),
    error = Color(0xFFE58B78),
    onError = Color(0xFF3B0A04),
    errorContainer = Color(0xFF7A2418),
    onErrorContainer = Color(0xFFFFDAD4),
)

private val AropassLightColors = lightColorScheme(
    primary = Color(0xFF7A5314),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFF0DDB8),
    onPrimaryContainer = Color(0xFF2A1C08),
    secondary = Color(0xFF6B6252),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFE8DFCF),
    onSecondaryContainer = Color(0xFF2A241A),
    tertiary = Color(0xFF3E6B55),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFC9E8D7),
    onTertiaryContainer = Color(0xFF123526),
    background = Color(0xFFF6F2EA),
    onBackground = Color(0xFF1E1B16),
    surface = Color(0xFFF6F2EA),
    onSurface = Color(0xFF1E1B16),
    surfaceVariant = Color(0xFFE3DCCF),
    onSurfaceVariant = Color(0xFF5C5448),
    surfaceDim = Color(0xFFDDD5C7),
    surfaceBright = Color(0xFFFFFDF8),
    surfaceContainerLowest = Color(0xFFFFFDF8),
    surfaceContainerLow = Color(0xFFEFEAE0),
    surfaceContainer = Color(0xFFE9E3D7),
    surfaceContainerHigh = Color(0xFFE3DCCF),
    surfaceContainerHighest = Color(0xFFDDD5C7),
    outline = Color(0xFF84796A),
    outlineVariant = Color(0xFFDCD3C5),
    error = Color(0xFFA63D2E),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD4),
    onErrorContainer = Color(0xFF410002),
)

val LocalLiquidGlassEnabled = compositionLocalOf { true }

val AropassShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(20.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

val AropassTypography = Typography(
    headlineMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    titleSmall = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    bodySmall = TextStyle(
        fontSize = 12.sp,
        lineHeight = 17.sp,
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.2.sp,
    ),
    labelSmall = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 15.sp,
        letterSpacing = 0.2.sp,
    ),
)

val OtpCodeTextStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontWeight = FontWeight.Bold,
    fontSize = 26.sp,
    letterSpacing = 2.5.sp,
    fontFeatureSettings = "tnum",
)

val SecretMonoTextStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontWeight = FontWeight.Medium,
    fontSize = 13.sp,
    lineHeight = 18.sp,
    fontFeatureSettings = "tnum",
)

@Composable
fun TonalSectionCard(
    modifier: Modifier = Modifier,
    containerColor: Color = MaterialTheme.colorScheme.surfaceContainerLow,
    shape: Shape = MaterialTheme.shapes.large,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = containerColor,
        shape = shape,
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            content = content,
        )
    }
}

fun segmentedGroupShape(index: Int, count: Int): Shape {
    if (count <= 1) return RoundedCornerShape(20.dp)
    return when (index) {
        0 -> RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp, bottomStart = 6.dp, bottomEnd = 6.dp)
        count - 1 -> RoundedCornerShape(topStart = 6.dp, topEnd = 6.dp, bottomStart = 20.dp, bottomEnd = 20.dp)
        else -> RoundedCornerShape(6.dp)
    }
}

@Composable
fun AropassTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = false,
    liquidGlassEnabled: Boolean = true,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> AropassDarkColors
        else -> AropassLightColors
    }

    CompositionLocalProvider(LocalLiquidGlassEnabled provides liquidGlassEnabled) {
        MaterialTheme(
            colorScheme = colorScheme,
            shapes = AropassShapes,
            typography = AropassTypography,
            content = content,
        )
    }
}
