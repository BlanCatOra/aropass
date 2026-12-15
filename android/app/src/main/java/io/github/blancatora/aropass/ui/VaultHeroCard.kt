package io.github.blancatora.aropass.ui

import android.os.Build
import android.provider.Settings
import android.view.HapticFeedbackConstants
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathMeasure
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.state.SharkMode
import io.github.blancatora.aropass.state.SharkStyle
import kotlinx.coroutines.delay
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun VaultHeroCard(
    itemCount: Int,
    cloudEnabled: Boolean,
    needsAttention: Boolean,
    verifySeq: Long,
    verifiedRecently: Boolean,
    sharkMode: SharkMode,
    sharkStyle: SharkStyle,
    onVerify: () -> Unit,
    onReview: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val view = LocalView.current
    val haptic = LocalHapticFeedback.current
    val timeline = remember { Animatable(0f) }
    var verificationStage by remember { mutableIntStateOf(0) }

    LaunchedEffect(verifySeq) {
        if (verifySeq == 0L) return@LaunchedEffect
        timeline.snapTo(0f)
        val animationsDisabled = runCatching {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f,
            ) == 0f
        }.getOrDefault(false)

        if (animationsDisabled) {
            verificationStage = 2
            timeline.snapTo(980f)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
            } else {
                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            }
            delay(400L)
            verificationStage = 0
            timeline.snapTo(0f)
            return@LaunchedEffect
        }

        verificationStage = 1
        timeline.animateTo(180f, tween(durationMillis = 180, easing = LinearEasing))
        timeline.animateTo(620f, tween(durationMillis = 440, easing = FastOutSlowInEasing))
        verificationStage = 2
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
        } else {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        }
        timeline.animateTo(980f, tween(durationMillis = 360, easing = FastOutSlowInEasing))
        delay(900L)
        timeline.animateTo(1260f, tween(durationMillis = 280, easing = FastOutSlowInEasing))
        verificationStage = 0
        timeline.snapTo(0f)
    }

    val containerColor = if (needsAttention) {
        MaterialTheme.colorScheme.tertiaryContainer
    } else {
        MaterialTheme.colorScheme.primaryContainer
    }.copy(alpha = if (sharkMode == SharkMode.OCEAN) 0.88f else 1f)
    val contentColor = if (needsAttention) {
        MaterialTheme.colorScheme.onTertiaryContainer
    } else {
        MaterialTheme.colorScheme.onPrimaryContainer
    }
    val titleRes = when {
        verificationStage == 1 -> R.string.hero_status_syncing
        verificationStage == 2 || verifiedRecently -> R.string.hero_status_synced
        needsAttention -> R.string.hero_status_attention
        else -> R.string.hero_status_protected
    }
    val summaryRes = if (cloudEnabled) R.string.hero_summary_cloud else R.string.hero_summary_local
    val time = timeline.value
    val shieldOut = (time / 180f).coerceIn(0f, 1f)
    val returnProgress = ((time - 980f) / 280f).coerceIn(0f, 1f)
    val shieldAlpha = when {
        time <= 0f -> 1f
        time < 180f -> 1f - shieldOut
        time < 980f -> 0f
        else -> returnProgress
    }
    val shieldScale = when {
        time < 180f -> 1f - 0.16f * shieldOut
        time < 980f -> 0.84f
        else -> 0.84f + 0.16f * returnProgress
    }
    val resultAlpha = if (time > 980f) 1f - returnProgress else 1f

    Surface(
        modifier = modifier.fillMaxWidth(),
        color = containerColor,
        shape = MaterialTheme.shapes.extraLarge,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(196.dp)
                .clipToBounds()
                .clickable(onClick = onVerify),
        ) {
            if (sharkMode == SharkMode.SOLO) {
                SoloSharkCanvas(
                    hero = true,
                    verifySeq = verifySeq,
                    modifier = Modifier.matchParentSize(),
                    style = sharkStyle,
                )
            }
            Column(
                modifier = Modifier
                    .align(Alignment.TopStart)
                    .fillMaxWidth()
                    .padding(start = 20.dp, top = 20.dp, end = 84.dp),
            ) {
                Text(
                    text = stringResource(titleRes),
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = contentColor,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = stringResource(summaryRes, itemCount),
                    style = MaterialTheme.typography.bodyMedium,
                    color = contentColor.copy(alpha = 0.96f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Surface(
                modifier = Modifier
                    .align(Alignment.BottomStart)
                    .padding(start = 20.dp, bottom = 20.dp)
                    .clip(CircleShape)
                    .clickable(onClick = if (needsAttention) onReview else onVerify),
                shape = CircleShape,
                color = contentColor.copy(alpha = 0.30f),
            ) {
                Text(
                    text = stringResource(
                        if (needsAttention) R.string.hero_action_check else R.string.hero_action_sync,
                    ),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = contentColor,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 9.dp),
                )
            }

            Box(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(end = 20.dp, bottom = 20.dp)
                    .offset(x = 10.dp, y = 14.dp)
                    .size(116.dp),
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_brand_shield_mono),
                    contentDescription = null,
                    tint = contentColor.copy(alpha = 0.88f),
                    modifier = Modifier
                        .matchParentSize()
                        .graphicsLayer {
                            alpha = shieldAlpha
                            scaleX = shieldScale
                            scaleY = shieldScale
                        },
                )
                Canvas(
                    modifier = Modifier
                        .matchParentSize()
                        .graphicsLayer { alpha = resultAlpha },
                ) {
                    val center = Offset(size.width / 2f, size.height / 2f)
                    val ringRadius = 34.dp.toPx()
                    val ringProgress = ((time - 180f) / 440f).coerceIn(0f, 1f)
                    val checkProgress = ((time - 620f) / 360f).coerceIn(0f, 1f)
                    val sparkProgress = checkProgress
                    val strokeWidth = 7.dp.toPx()

                    if (ringProgress > 0f) {
                        drawArc(
                            color = contentColor,
                            startAngle = -120f,
                            sweepAngle = 300f * ringProgress,
                            useCenter = false,
                            topLeft = Offset(center.x - ringRadius, center.y - ringRadius),
                            size = Size(ringRadius * 2f, ringRadius * 2f),
                            style = Stroke(width = strokeWidth, cap = StrokeCap.Round),
                        )
                    }

                    if (checkProgress > 0f) {
                        val checkPath = Path().apply {
                            moveTo(size.width * 0.34f, size.height * 0.52f)
                            lineTo(size.width * 0.46f, size.height * 0.64f)
                            lineTo(size.width * 0.69f, size.height * 0.37f)
                        }
                        val pathMeasure = PathMeasure()
                        pathMeasure.setPath(checkPath, false)
                        val visiblePath = Path()
                        pathMeasure.getSegment(
                            0f,
                            pathMeasure.length * checkProgress,
                            visiblePath,
                            true,
                        )
                        drawPath(
                            path = visiblePath,
                            color = contentColor,
                            style = Stroke(
                                width = strokeWidth,
                                cap = StrokeCap.Round,
                                join = androidx.compose.ui.graphics.StrokeJoin.Round,
                            ),
                        )

                        val sparkRadius = 26.dp.toPx() + 22.dp.toPx() * sparkProgress
                        val sparkLength = 5.dp.toPx()
                        repeat(5) { index ->
                            val angle = Math.toRadians(-90.0 + index * 72.0)
                            val direction = Offset(cos(angle).toFloat(), sin(angle).toFloat())
                            drawLine(
                                color = contentColor,
                                start = center + direction * sparkRadius,
                                end = center + direction * (sparkRadius + sparkLength),
                                strokeWidth = 2.dp.toPx(),
                                cap = StrokeCap.Round,
                                alpha = 0.55f * (1f - sparkProgress),
                            )
                        }
                    }
                }
            }
        }
    }
}
