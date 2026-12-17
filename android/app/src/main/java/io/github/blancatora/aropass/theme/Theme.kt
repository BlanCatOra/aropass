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
    // Abyss Atlas: deep-sea ink with bio-luminescent sonar teal and a brass glint.
    primary = Color(0xFF7FE8D6),
    onPrimary = Color(0xFF052622),
    primaryContainer = Color(0xFF123C3A),
    onPrimaryContainer = Color(0xFFC8FFF4),
    secondary = Color(0xFFE0B565),
    onSecondary = Color(0xFF2A1C08),
    secondaryContainer = Color(0xFF3A3328),
    onSecondaryContainer = Color(0xFFF3DFC0),
    tertiary = Color(0xFFF08A6E),
    onTertiary = Color(0xFF3A0B02),
    tertiaryContainer = Color(0xFF5B2418),
    onTertiaryContainer = Color(0xFFFFDAD0),
    background = Color(0xFF0B1216),
    onBackground = Color(0xFFF0EDE5),
    surface = Color(0xFF0B1216),
    onSurface = Color(0xFFF0EDE5),
    surfaceVariant = Color(0xFF1C2B30),
    onSurfaceVariant = Color(0xFFA9C1C2),
    surfaceDim = Color(0xFF081014),
    surfaceBright = Color(0xFF263A40),
    surfaceContainerLowest = Color(0xFF070D11),
    surfaceContainerLow = Color(0xFF0F191E),
    surfaceContainer = Color(0xFF132127),
    surfaceContainerHigh = Color(0xFF1A2B31),
    surfaceContainerHighest = Color(0xFF21353B),
    outline = Color(0xFF6C8A8D),
    outlineVariant = Color(0xFF263B41),
    error = Color(0xFFFFB4A2),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF7A2418),
    onErrorContainer = Color(0xFFFFDAD4),
)

private val AropassLightColors = lightColorScheme(
    // Ink & Seal: warm archival paper, ink-black type, vermilion stamp, sonar-teal status.
    primary = Color(0xFF17161A),
    onPrimary = Color(0xFFFFFAF2),
    primaryContainer = Color(0xFFECE5DA),
    onPrimaryContainer = Color(0xFF17161A),
    secondary = Color(0xFF0D7C73),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFD9EFEB),
    onSecondaryContainer = Color(0xFF0B4A45),
    tertiary = Color(0xFFD94326),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFFBE3DA),
    onTertiaryContainer = Color(0xFF7E2210),
    background = Color(0xFFF3F0EA),
    onBackground = Color(0xFF1B1A1D),
    surface = Color(0xFFF3F0EA),
    onSurface = Color(0xFF1B1A1D),
    surfaceVariant = Color(0xFFE8E1D6),
    onSurfaceVariant = Color(0xFF625E66),
    surfaceDim = Color(0xFFE3DCD0),
    surfaceBright = Color(0xFFFFFDF9),
    surfaceContainerLowest = Color(0xFFFFFDF9),
    surfaceContainerLow = Color(0xFFFBF8F2),
    surfaceContainer = Color(0xFFF6F2EB),
    surfaceContainerHigh = Color(0xFFEFE9E0),
    surfaceContainerHighest = Color(0xFFE8E0D5),
    outline = Color(0xFF8B8173),
    outlineVariant = Color(0xFFDDD5C9),
    error = Color(0xFFB4402D),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD4),
    onErrorContainer = Color(0xFF410002),
)

val LocalLiquidGlassEnabled = compositionLocalOf { true }

val AropassShapes = Shapes(
    extraSmall = RoundedCornerShape(5.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(15.dp),
    extraLarge = RoundedCornerShape(19.dp),
)

val AropassTypography = Typography(
    headlineMedium = TextStyle(
        fontFamily = FontFamily.Serif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.Serif,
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
