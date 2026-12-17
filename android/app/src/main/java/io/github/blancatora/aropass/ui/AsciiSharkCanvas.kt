@file:Suppress("TooManyFunctions", "LongMethod", "LargeClass", "ComplexCondition")

package io.github.blancatora.aropass.ui

import android.graphics.Paint as NativePaint
import android.graphics.Typeface
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.nativeCanvas
import io.github.blancatora.aropass.state.SharkStyle
import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.ceil
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min
import kotlin.math.round
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.math.sin
import kotlin.math.sqrt
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive

/**
 * Clean-room Kotlin port of stackedlol/ascii-sharks (MIT, Copyright (c) 2026 drewdi).
 * Simulation and rasterization stay pure Kotlin; only the final Canvas draw is Compose-specific.
 */

private const val TAU = (PI * 2.0).toFloat()
private const val SHARK_NODES = 20
internal const val FLAG_BODY = 1
internal const val FLAG_EDGE = 2
internal const val FLAG_FIN = 3
internal const val FLAG_RIDGE = 4
internal const val FLAG_EYE = 5
internal const val FLAG_MARK = 6
internal const val FLAG_SPOT = 7
internal const val FLAG_FLECK = 8
internal const val FLAG_MOUTH = 9

private val SKIN_RAMP = charArrayOf(':', ';', 't', '%', 'S', 'X', '8', '#', '@')
private val FIN_GLYPHS = charArrayOf('%', ';', 't', 'S', ':')
private val RIDGE = charArrayOf('@', '8', '%')
private val EDGE_HEAVY = charArrayOf(':', ';')
private val EDGE_LIGHT = charArrayOf('.', '\'', ',', '`')
private val MARK_GLYPHS = charArrayOf('#', '%', '@')
private val SPOT_GLYPHS = charArrayOf('o', 'o', '°')
private val FLECK_GLYPHS = charArrayOf('·', '°', '·')
private val ACCENTS = listOf(
    RgbaColor(224f / 255f, 137f / 255f, 44f / 255f),
    RgbaColor(224f / 255f, 58f / 255f, 50f / 255f),
    RgbaColor(180f / 255f, 74f / 255f, 224f / 255f),
    RgbaColor(51f / 255f, 200f / 255f, 204f / 255f),
    RgbaColor(60f / 255f, 181f / 255f, 74f / 255f),
    RgbaColor(49f / 255f, 80f / 255f, 232f / 255f),
    RgbaColor(217f / 255f, 193f / 255f, 74f / 255f),
)
private val FISH_ALPHAS = floatArrayOf(0.30f, 0.42f, 0.55f, 0.70f, 0.88f)
private val FIVE_SAMPLES = listOf(
    0.50f to 0.50f,
    0.25f to 0.30f,
    0.75f to 0.30f,
    0.25f to 0.72f,
    0.75f to 0.72f,
)

internal data class RgbaColor(val r: Float, val g: Float, val b: Float, val a: Float = 1f) {
    fun withAlpha(alpha: Float): RgbaColor = copy(a = alpha.coerceIn(0f, 1f))
    fun toCompose(): Color = Color(r, g, b, a)
}

internal data class Vec2(val x: Float, val y: Float) {
    operator fun plus(other: Vec2): Vec2 = Vec2(x + other.x, y + other.y)
    operator fun minus(other: Vec2): Vec2 = Vec2(x - other.x, y - other.y)
    operator fun times(value: Float): Vec2 = Vec2(x * value, y * value)
    fun dot(other: Vec2): Float = x * other.x + y * other.y
    fun length(): Float = sqrt(dot(this))
    fun norm(): Vec2 {
        val length = length()
        return if (length > 0.00001f) this * (1f / length) else Vec2(1f, 0f)
    }
    fun perp(): Vec2 = Vec2(-y, x)
    fun limit(maximum: Float): Vec2 {
        val length = length()
        return if (length > maximum && length > 0.00001f) this * (maximum / length) else this
    }

    companion object {
        fun angle(angle: Float): Vec2 = Vec2(cos(angle), sin(angle))
    }
}

private fun lerp(a: Float, b: Float, t: Float): Float = a + (b - a) * t
private fun smoothstep(low: Float, high: Float, value: Float): Float {
    val t = ((value - low) / (high - low)).coerceIn(0f, 1f)
    return t * t * (3f - 2f * t)
}
private fun fract(value: Float): Float = value - floor(value)
private fun hash1(value: Int): Float = fract(sin(value * 0.1031f) * 43758.547f)
private fun hash3(x: Int, y: Int, z: Int): Float {
    var h = x * 374761393 xor (y * 668265263) xor (z * 1442695041)
    h = (h xor (h ushr 13)) * 1274126177
    h = h xor (h ushr 16)
    return (h.toLong() and 0xffffffffL).toFloat() / 4294967296f
}

private fun angleDiff(from: Float, to: Float): Float {
    var difference = (to - from) % TAU
    if (difference > PI) difference -= TAU
    if (difference < -PI) difference += TAU
    return difference
}

private fun classicHalfWidth(s: Float): Float = when {
    s < 0.13f -> 0.09f * sin((s / 0.13f) * PI.toFloat() / 2f).pow(0.95f)
    s < 0.30f -> 0.09f + 0.016f * smoothstep(0.13f, 0.30f, s)
    s < 0.84f -> 0.019f + 0.087f * (1f - (s - 0.30f) / 0.54f).pow(1.25f)
    else -> {
        val k = (s - 0.84f) / 0.16f
        0.019f * (1f - k) + 0.012f * sin(k * PI.toFloat())
    }
}

private val WHALE_OUTLINE = listOf(
    0.0f to 0.074f, 0.025f to 0.1f, 0.06f to 0.115f,
    0.12f to 0.125f, 0.22f to 0.128f, 0.35f to 0.118f,
    0.50f to 0.096f, 0.62f to 0.074f, 0.74f to 0.05f,
    0.82f to 0.032f, 0.88f to 0.024f, 1.0f to 0.012f,
)

private fun whaleHalfWidth(s: Float): Float {
    for (index in 0 until WHALE_OUTLINE.lastIndex) {
        val (s0, w0) = WHALE_OUTLINE[index]
        val (s1, w1) = WHALE_OUTLINE[index + 1]
        if (s <= s1) return w0 + (w1 - w0) * smoothstep(s0, s1, s)
    }
    return WHALE_OUTLINE.last().second
}

internal data class HeadShape(val span: Float, val sweep: Float, val depth: Float, val notch: Float)
internal data class Lobe(val tipS: Float, val tipR: Float, val lead: Float, val trail: Float)
internal data class Lobes(val upper: Lobe, val lower: Lobe)

internal data class SharkShape(
    val halfWidth: (Float) -> Float = ::classicHalfWidth,
    val pectoral: FloatArray = floatArrayOf(0.15f, 0.43f, 0.55f, 0.26f),
    val falcate: Boolean = true,
    val pelvic: FloatArray = floatArrayOf(0.57f, 0.65f, 0.69f, 0.085f),
    val caudal: Float = 0.085f,
    val dorsal: FloatArray = floatArrayOf(0.33f, 0.47f),
    val secondDorsal: FloatArray = floatArrayOf(0.71f, 0.76f),
    val head: HeadShape? = null,
    val eye: FloatArray? = floatArrayOf(0.10f, 0.14f),
    val gills: FloatArray = floatArrayOf(0.19f, 0.29f),
    val tint: FloatArray = floatArrayOf(0.92f, 0.97f, 1.05f),
    val flatHead: Boolean = false,
    val mouth: Float? = null,
    val lobes: Lobes? = null,
    val dorsalAcross: Float = 0.3f,
    val eyeAcross: Float = 0.6f,
    val ridges: Boolean = false,
    val spots: Boolean = false,
)

internal enum class SharkSpecies(val shape: SharkShape) {
    CLASSIC(SharkShape()),
    HAMMERHEAD(
        SharkShape(
            halfWidth = { s ->
                when {
                    s < 0.06f -> 0.045f
                    s < 0.30f -> 0.045f + 0.061f * smoothstep(0.06f, 0.30f, s)
                    else -> classicHalfWidth(s) * 0.92f
                }
            },
            pectoral = floatArrayOf(0.17f, 0.40f, 0.50f, 0.22f),
            pelvic = floatArrayOf(0.56f, 0.63f, 0.67f, 0.075f),
            caudal = 0.11f,
            dorsal = floatArrayOf(0.28f, 0.44f),
            secondDorsal = floatArrayOf(0.70f, 0.74f),
            head = HeadShape(0.17f, 0.035f, 0.09f, 0.0f),
            eye = null,
            gills = floatArrayOf(0.16f, 0.26f),
            tint = floatArrayOf(0.80f, 0.90f, 1.16f),
        ),
    ),
    GREAT_HAMMER(
        SharkShape(
            halfWidth = { s ->
                when {
                    s < 0.05f -> 0.04f
                    s < 0.30f -> 0.04f + 0.07f * smoothstep(0.05f, 0.30f, s)
                    else -> classicHalfWidth(s) * 0.95f
                }
            },
            pectoral = floatArrayOf(0.16f, 0.38f, 0.49f, 0.24f),
            pelvic = floatArrayOf(0.55f, 0.62f, 0.67f, 0.085f),
            caudal = 0.13f,
            dorsal = floatArrayOf(0.24f, 0.45f),
            secondDorsal = floatArrayOf(0.68f, 0.74f),
            head = HeadShape(0.21f, 0.006f, 0.085f, 0.014f),
            eye = null,
            gills = floatArrayOf(0.15f, 0.25f),
            tint = floatArrayOf(0.86f, 0.93f, 1.02f),
        ),
    ),
    MAKO(
        SharkShape(
            halfWidth = { s ->
                when {
                    s < 0.17f -> 0.088f * sin((s / 0.17f) * PI.toFloat() / 2f).pow(1.5f)
                    s < 0.32f -> 0.088f + 0.012f * smoothstep(0.17f, 0.32f, s)
                    s < 0.86f -> 0.014f + 0.086f * (1f - (s - 0.32f) / 0.54f).pow(1.45f)
                    else -> {
                        val k = (s - 0.86f) / 0.14f
                        0.014f * (1f - k) + 0.01f * sin(k * PI.toFloat())
                    }
                }
            },
            pectoral = floatArrayOf(0.18f, 0.40f, 0.50f, 0.21f),
            pelvic = floatArrayOf(0.58f, 0.64f, 0.68f, 0.06f),
            caudal = 0.13f,
            dorsal = floatArrayOf(0.34f, 0.45f),
            secondDorsal = floatArrayOf(0.76f, 0.79f),
            eye = floatArrayOf(0.11f, 0.15f),
            gills = floatArrayOf(0.20f, 0.30f),
            tint = floatArrayOf(0.78f, 0.90f, 1.20f),
        ),
    ),
    TIGER(
        SharkShape(
            halfWidth = { s ->
                when {
                    s < 0.13f -> 0.10f * sin((s / 0.13f) * PI.toFloat() / 2f).pow(0.45f)
                    s < 0.30f -> 0.10f + 0.014f * smoothstep(0.13f, 0.30f, s)
                    s < 0.84f -> 0.019f + 0.095f * (1f - (s - 0.30f) / 0.54f).pow(1.20f)
                    else -> {
                        val k = (s - 0.84f) / 0.16f
                        0.019f * (1f - k) + 0.012f * sin(k * PI.toFloat())
                    }
                }
            },
            pectoral = floatArrayOf(0.15f, 0.42f, 0.53f, 0.25f),
            caudal = 0.095f,
            dorsal = floatArrayOf(0.33f, 0.46f),
            secondDorsal = floatArrayOf(0.71f, 0.75f),
            eye = floatArrayOf(0.08f, 0.12f),
            gills = floatArrayOf(0.19f, 0.28f),
            tint = floatArrayOf(1.02f, 0.95f, 0.84f),
        ),
    ),
    THRESHER(
        SharkShape(
            halfWidth = { s ->
                when {
                    s < 0.08f -> 0.07f * sin((s / 0.08f) * PI.toFloat() / 2f).pow(0.75f)
                    s < 0.20f -> 0.07f + 0.02f * smoothstep(0.08f, 0.20f, s)
                    s < 0.48f -> 0.012f + 0.078f * (1f - (s - 0.20f) / 0.28f).pow(1.30f)
                    else -> {
                        val t = (s - 0.48f) / 0.52f
                        0.012f * (1f - t) + 0.006f * sin(t * PI.toFloat() * 0.9f) + 0.002f
                    }
                }
            },
            pectoral = floatArrayOf(0.12f, 0.27f, 0.36f, 0.20f),
            pelvic = floatArrayOf(0.37f, 0.41f, 0.44f, 0.045f),
            caudal = 0.0f,
            dorsal = floatArrayOf(0.24f, 0.32f),
            secondDorsal = floatArrayOf(0.45f, 0.47f),
            eye = floatArrayOf(0.05f, 0.10f),
            gills = floatArrayOf(0.11f, 0.18f),
            tint = floatArrayOf(1.0f, 0.90f, 1.08f),
        ),
    ),
    WHALE(
        SharkShape(
            halfWidth = ::whaleHalfWidth,
            pectoral = floatArrayOf(0.17f, 0.36f, 0.52f, 0.30f),
            falcate = false,
            pelvic = floatArrayOf(0.60f, 0.68f, 0.74f, 0.07f),
            caudal = 0.0f,
            dorsal = floatArrayOf(0.47f, 0.57f),
            secondDorsal = floatArrayOf(0.74f, 0.77f),
            eye = floatArrayOf(0.035f, 0.062f),
            gills = floatArrayOf(0.11f, 0.20f),
            tint = floatArrayOf(0.80f, 0.92f, 1.12f),
            flatHead = true,
            mouth = 0.024f,
            lobes = Lobes(
                upper = Lobe(0.99f, 0.27f, 0.85f, 0.965f),
                lower = Lobe(0.985f, 0.17f, 0.865f, 0.96f),
            ),
            dorsalAcross = 0.16f,
            eyeAcross = 0.8f,
            ridges = true,
            spots = true,
        ),
    ),
}

internal data class SpeciesScale(val species: SharkSpecies, val scale: Float)

internal data class SharkConfig(
    val cast: List<SpeciesScale>,
    val fish: Int,
    val maxSize: Float,
    val clearCentre: Boolean,
    val contain: Boolean,
    val darkAlpha: Float,
    val lightAlpha: Float,
    val lengthFactor: Float = 0.44f,
) {
    companion object {
        // Sharkode-tuned cast for Aropass: four unmistakable silhouettes, no
        // prey-fish noise; the small-scale detail comes from the ink itself.
        fun ocean(): SharkConfig = SharkConfig(
            cast = listOf(
                SpeciesScale(SharkSpecies.GREAT_HAMMER, 1.08f),
                SpeciesScale(SharkSpecies.MAKO, 0.80f),
                SpeciesScale(SharkSpecies.TIGER, 0.73f),
                SpeciesScale(SharkSpecies.THRESHER, 0.54f),
            ),
            fish = 0,
            maxSize = 1.35f,
            clearCentre = true,
            contain = false,
            darkAlpha = 0.68f,
            lightAlpha = 0.62f,
        )

        fun soloHero(): SharkConfig = SharkConfig(
            cast = listOf(SpeciesScale(SharkSpecies.CLASSIC, 1.0f)),
            fish = 0,
            maxSize = 1.0f,
            clearCentre = true,
            contain = true,
            darkAlpha = 0.92f,
            lightAlpha = 0.92f,
            lengthFactor = 0.62f,
        )

        fun soloEmpty(): SharkConfig = SharkConfig(
            cast = listOf(SpeciesScale(SharkSpecies.CLASSIC, 1.0f)),
            fish = 42,
            maxSize = 1.15f,
            clearCentre = false,
            contain = true,
            darkAlpha = 0.92f,
            lightAlpha = 0.92f,
        )
    }
}

internal data class Shark(
    val id: Int,
    val species: SharkSpecies,
    val length: Float,
    var x: Float,
    var y: Float,
    var heading: Float,
    var speed: Float = 30f,
    val size: Float,
    var phase: Float,
    var turn: Float = 0f,
    var turnTarget: Float = 0f,
    val nodes: Array<Vec2> = Array(SHARK_NODES) { Vec2(0f, 0f) },
    val depth: Float = size.coerceIn(0f, 1f),
) {
    init {
        resetGeometry()
    }

    fun direction(): Vec2 = Vec2.angle(heading)

    fun resetGeometry() {
        val direction = direction()
        val segment = length / (SHARK_NODES - 1).toFloat()
        for (index in nodes.indices) {
            nodes[index] = Vec2(
                x - direction.x * segment * index,
                y - direction.y * segment * index,
            )
        }
    }
}

private fun fitInFrame(nodes: Array<Vec2>, inset: Float, width: Float, height: Float) {
    val minX = nodes.minOf { it.x }
    val minY = nodes.minOf { it.y }
    val maxX = nodes.maxOf { it.x }
    val maxY = nodes.maxOf { it.y }
    val dx = when {
        minX < inset -> inset - minX
        maxX > width - inset -> width - inset - maxX
        else -> 0f
    }
    val dy = when {
        minY < inset -> inset - minY
        maxY > height - inset -> height - inset - maxY
        else -> 0f
    }
    if (dx != 0f || dy != 0f) {
        for (index in nodes.indices) nodes[index] = nodes[index] + Vec2(dx, dy)
    }
}

internal data class Fish(
    val id: Int,
    val species: Int,
    val school: Int,
    var position: Vec2,
    var velocity: Vec2,
    val size: Float,
    var phase: Float,
    var alarm: Float = 0f,
    var heat: Float = 0f,
) {
    companion object {
        fun create(id: Int, width: Float, height: Float): Fish {
            val species = id % 5
            val nominal = floatArrayOf(7.2f, 8.8f, 8.0f, 10.4f, 5.6f)[species]
            return Fish(
                id = id,
                species = species,
                school = id / 5,
                position = Vec2(hash1(id * 11 + 5) * width, hash1(id * 13 + 9) * height),
                velocity = Vec2.angle(hash1(id * 7 + 3) * TAU) * (nominal * 0.72f),
                size = 0.75f + hash1(id * 17 + 2) * 0.5f,
                phase = hash1(id * 19 + 4) * TAU,
            )
        }
    }
}

private data class Splash(val position: Vec2, var age: Float, val life: Float = 1.6f)
private data class Deposit(val x: Float, val y: Float, val amount: Float)
private data class StageMetrics(
    val config: SharkConfig,
    val width: Float,
    val height: Float,
)

internal class SharkOcean(val config: SharkConfig) {
    var width: Float = 0f
        private set
    var height: Float = 0f
        private set
    var cw: Float = 10f
        private set
    var ch: Float = 15f
        private set
    var cols: Int = 0
        private set
    var rows: Int = 0
        private set
    var elapsed: Float = 0f
    internal val sharks = mutableListOf<Shark>()
    internal val fish = mutableListOf<Fish>()
    internal var energy = FloatArray(0)
    private val splashes = mutableListOf<Splash>()

    init {
        resize(960f, 640f)
    }

    fun resize(width: Float, height: Float): Boolean {
        if (width <= 1f || height <= 1f) return false
        if (kotlin.math.abs(this.width - width) <= 1f && kotlin.math.abs(this.height - height) <= 1f) return false
        this.width = width
        this.height = height
        // Fine etching grid: roughly 195 columns at phone width, capped so
        // monospace glyphs stay legible on smaller canvases.
        cw = round(minOf(width / 195f, height / 60f)).coerceIn(5f, 8f)
        ch = round(cw * 1.45f)
        cols = ceil(width / cw).toInt()
        rows = ceil(height / ch).toInt()
        energy = FloatArray(cols * rows)
        splashes.clear()
        sharks.clear()
        val minSide = min(width, height)
        val baseLength = if (config.lengthFactor > 0.5f) {
            (minSide * config.lengthFactor).coerceIn(160f, 320f)
        } else {
            (minSide * config.lengthFactor).coerceIn(170f, 430f)
        }
        val castCount = config.cast.size
        config.cast.forEachIndexed { index, entry ->
            val scale = entry.scale.coerceAtMost(config.maxSize)
            val length = baseLength * scale
            val inset = length * 0.30f
            val orbitRadius = if (config.contain) {
                val vertical = height / 2f - inset - length * 0.10f
                val horizontal = (width / 2f - inset) / ((width / minSide) * 0.9f)
                (minSide * 0.10f).coerceAtLeast(
                    (minSide * (0.28f + hash1(index + 41) * 0.12f)).coerceAtMost(vertical).coerceAtMost(horizontal),
                )
            } else {
                minSide * (0.28f + hash1(index + 41) * 0.12f)
            }
            val angle = index.toFloat() / castCount * TAU + (hash1(index + 80) - 0.5f) * 0.8f
            val orbitDirection = if (index % 2 == 0) 1f else -1f
            val shark = Shark(
                id = index + 1,
                species = entry.species,
                length = length,
                x = width / 2f + cos(angle) * orbitRadius * (width / minSide) * 0.9f,
                y = height / 2f + sin(angle) * orbitRadius,
                heading = angle + orbitDirection * PI.toFloat() / 2f,
                size = scale,
                phase = hash1(index + 12) * TAU,
            )
            if (config.contain) {
                fitInFrame(shark.nodes, inset, width, height)
                shark.x = shark.nodes[0].x
                shark.y = shark.nodes[0].y
            }
            sharks += shark
        }
        sharks.sortBy { it.length }
        val areaScale = ((width * height) / (1280f * 800f)).coerceIn(0.55f, 1.35f)
        val count = round(config.fish * areaScale).toInt().let { if (config.fish > 0) it.coerceAtLeast(8) else 0 }
        fish.clear()
        repeat(count) { id -> fish += Fish.create(id, width, height) }
        return true
    }

    fun splash(x: Float, y: Float) {
        val centre = Vec2(x, y)
        splashes += Splash(centre, 0f)
        fish.forEach { item ->
            val delta = item.position - centre
            val distance = delta.length()
            if (distance < 180f) {
                val strength = 1f - distance / 180f
                item.alarm = max(item.alarm, 0.65f + strength * 0.35f)
                item.velocity = (item.velocity + delta.norm() * (24f * strength)).limit(20f)
            }
        }
    }

    fun step(dt: Float) {
        val step = dt.coerceIn(0.001f, 0.05f)
        elapsed += step
        stepWake(step)
        val fishSnapshot = fish.map { it.copy() }
        val stage = StageMetrics(config, width, height)
        sharks.forEach { shark -> stepShark(shark, stage, fishSnapshot, step) }
        stepFish(step)
    }

    private fun stepShark(shark: Shark, stage: StageMetrics, fish: List<Fish>, dt: Float) {
        val length = shark.length
        val noise = sin(shark.phase * 0.31f + shark.id) * 0.30f +
            sin(shark.phase * 0.83f + shark.id * 2.3f) * 0.18f
        var target = noise * 0.9f
        val position = Vec2(shark.x, shark.y)
        val direction = shark.direction()
        val inset = length * 0.30f
        if (position.x < inset || position.x > stage.width - inset ||
            position.y < inset || position.y > stage.height - inset
        ) {
            val desired = (Vec2(stage.width * 0.5f, stage.height * 0.5f) - position).norm()
            target += (direction.x * desired.y - direction.y * desired.x) * 2.4f
        }
        var bestDistance = length * 0.9f + 160f
        var hunt: Vec2? = null
        fish.forEach { item ->
            val delta = item.position - position
            val distance = delta.length()
            if (distance < bestDistance && delta.norm().dot(direction) > 0.20f) {
                bestDistance = distance
                hunt = delta.norm()
            }
        }
        hunt?.let { desired ->
            target += (direction.x * desired.y - direction.y * desired.x) * 0.8f
        }
        if (stage.config.clearCentre) {
            val ex = (position.x - stage.width * 0.5f) / (stage.width * 0.30f)
            val ey = (position.y - stage.height * 0.5f) / (stage.height * 0.16f)
            if (ex * ex + ey * ey < 1f) target += if (shark.id % 2 == 0) 0.75f else -0.75f
        }
        shark.turnTarget = target.coerceIn(-1.15f, 1.15f)
        shark.turn = lerp(shark.turn, shark.turnTarget, (dt * 3f).coerceIn(0f, 1f))
        val maxTurn = min(0.8f, shark.speed / (length * 0.22f)) * dt
        shark.heading += (shark.turn * dt).coerceIn(-maxTurn, maxTurn)
        val cruise = 30f + length * 0.04f
        shark.speed = lerp(shark.speed, cruise, (dt * 1.1f).coerceIn(0f, 1f))
        shark.phase += dt * (2f + shark.speed / 24f)
        val currentDirection = shark.direction()
        shark.x += currentDirection.x * shark.speed * dt
        shark.y += currentDirection.y * shark.speed * dt
        if (stage.config.contain) {
            val xMargin = inset.coerceAtMost(stage.width * 0.45f)
            val yMargin = inset.coerceAtMost(stage.height * 0.45f)
            shark.x = shark.x.coerceIn(xMargin, (stage.width - inset).coerceAtLeast(stage.width * 0.45f))
            shark.y = shark.y.coerceIn(yMargin, (stage.height - inset).coerceAtLeast(stage.height * 0.45f))
        }
        shark.nodes[0] = Vec2(shark.x, shark.y)

        val segment = length / (SHARK_NODES - 1).toFloat()
        val maxBend = 0.16f
        var previousAngle = shark.heading + PI.toFloat()
        for (index in 1 until SHARK_NODES) {
            val previous = shark.nodes[index - 1]
            val current = shark.nodes[index]
            val rawAngle = atan2(current.y - previous.y, current.x - previous.x)
            val angle = previousAngle + angleDiff(previousAngle, rawAngle).coerceIn(-maxBend, maxBend)
            shark.nodes[index] = previous + Vec2.angle(angle) * segment
            previousAngle = angle
        }
        if (stage.config.contain) {
            fitInFrame(shark.nodes, inset, stage.width, stage.height)
            shark.x = shark.nodes[0].x
            shark.y = shark.nodes[0].y
        }
    }

    private fun stepFish(dt: Float) {
        val snapshot = fish.map { it.copy() }
        for (index in fish.indices) {
            val item = fish[index]
            val original = snapshot[index]
            item.position = original.position
            item.velocity = original.velocity
            item.alarm = original.alarm
            item.heat = original.heat
            item.phase = original.phase
            val nominal = floatArrayOf(7.2f, 8.8f, 8.0f, 10.4f, 5.6f)[item.species]
            val neighbours = floatArrayOf(46f, 58f, 52f, 66f, 34f)[item.species]
            val personal = floatArrayOf(5.5f, 4.2f, 4.8f, 6.4f, 4f)[item.species]
            val alignment = floatArrayOf(1.2f, 1.7f, 1.4f, 1.3f, 0.8f)[item.species]
            val cohesion = floatArrayOf(0.95f, 0.70f, 0.82f, 0.66f, 1.15f)[item.species]
            val separation = floatArrayOf(1.4f, 1.1f, 1.2f, 1.5f, 1.6f)[item.species]
            val wander = floatArrayOf(0.5f, 0.35f, 0.45f, 0.30f, 0.8f)[item.species]
            var centre = Vec2(0f, 0f)
            var averageVelocity = Vec2(0f, 0f)
            var separate = Vec2(0f, 0f)
            var count = 0f
            var contagion = 0f
            snapshot.forEach { other ->
                if (other.id == item.id) return@forEach
                val delta = other.position - item.position
                val distance = delta.length()
                if (other.school == item.school && distance < neighbours && distance > 0.001f) {
                    centre += other.position
                    averageVelocity += other.velocity
                    count += 1f
                    if (distance < personal) {
                        separate += delta * (-separation * (personal - distance) / (distance * personal))
                    }
                }
                if (other.alarm > 0.1f && distance < 110f) {
                    contagion = max(contagion, other.alarm * (1f - distance / 110f))
                }
            }
            var acceleration = separate
            if (count > 0f) {
                centre *= 1f / count
                averageVelocity *= 1f / count
                acceleration += (centre - item.position).norm() * cohesion
                acceleration += averageVelocity.norm() * alignment
            }
            acceleration += Vec2(
                sin(item.position.y * 0.021f + elapsed * 0.32f) * 0.25f,
                cos(item.position.x * 0.018f - elapsed * 0.27f) * 0.20f,
            )
            acceleration += Vec2(
                sin(elapsed * 1.7f + item.phase) * wander,
                cos(elapsed * 1.3f + item.phase * 1.7f) * wander,
            )

            val fishDirection = item.velocity.norm()
            var nearest: Shark? = null
            var nearestDelta = Vec2(0f, 0f)
            var nearestDistance = 140f
            sharks.forEach { shark ->
                val delta = Vec2(shark.x, shark.y) - item.position
                val distance = delta.length()
                val visible = delta.norm().dot(fishDirection) >= -0.6f
                if (visible && distance < nearestDistance) {
                    nearest = shark
                    nearestDelta = delta
                    nearestDistance = distance
                }
                val snout = Vec2(shark.x, shark.y) + shark.direction() * (cw * 1.4f * shark.size)
                if ((item.position - snout).length() < 16f * shark.size) {
                    item.heat = 1f
                    item.alarm = 1f
                }
            }
            nearest?.let { shark ->
                val danger = 1f - nearestDistance / 140f
                item.alarm = max(item.alarm, danger)
                val away = nearestDelta.norm() * -1f
                val side = if (fishDirection.x * nearestDelta.y - fishDirection.y * nearestDelta.x > 0f) 1f else -1f
                acceleration += away * (5f * danger + 1.2f)
                acceleration += away.perp() * (side * (0.35f + danger) * 3.2f * danger)
                val flank = kotlin.math.abs(shark.direction().dot(nearestDelta.norm()))
                if (flank < 0.45f) acceleration += shark.direction().perp() * (side * 2f * danger)
            }
            if (contagion > item.alarm) item.alarm = lerp(item.alarm, contagion, (dt * 7f).coerceIn(0f, 1f))
            val maxSpeed = nominal * if (item.alarm > 0.15f) 1.85f else 1f
            item.velocity = (item.velocity + acceleration * (dt * 8f)).limit(maxSpeed)
            item.position += item.velocity * (dt * cw * 0.18f)
            item.phase += dt * (2f + item.velocity.length() * 0.08f)
            item.alarm = (item.alarm - dt * 0.55f).coerceAtLeast(0f)
            item.heat = (item.heat - dt * 2.4f).coerceAtLeast(0f)

            val margin = 26f
            if (item.position.x < -margin || item.position.x > width + margin || item.position.y < -margin || item.position.y > height + margin) {
                val horizontal = item.position.x < -margin || item.position.x > width + margin
                if (horizontal) {
                    item.position = Vec2(
                        if (item.position.x < 0f) -8f else width + 8f,
                        hash1(item.id + (elapsed * 10f).toInt()) * height,
                    )
                    item.velocity = Vec2(if (item.position.x < 0f) nominal else -nominal, 0f)
                } else {
                    item.position = Vec2(
                        hash1(item.id + (elapsed * 10f).toInt()) * width,
                        if (item.position.y < 0f) -8f else height + 8f,
                    )
                    item.velocity = Vec2(0f, if (item.position.y < 0f) nominal else -nominal)
                }
                item.alarm = 0f
            }
        }
    }

    private fun deposit(x: Float, y: Float, amount: Float) {
        val col = round(x / cw).toInt()
        val row = round(y / ch).toInt()
        if (col in 0 until cols && row in 0 until rows) {
            val index = row * cols + col
            energy[index] = min(6f, energy[index] + amount)
        }
    }

    private fun stepWake(dt: Float) {
        val previous = energy.copyOf()
        val decay = exp(-dt * 1.5f)
        for (row in 0 until rows) {
            for (col in 0 until cols) {
                val index = row * cols + col
                var value = previous[index] * decay
                if (col > 0) value += previous[index - 1] * dt * 0.125f
                if (col + 1 < cols) value += previous[index + 1] * dt * 0.125f
                if (row > 0) value += previous[index - cols] * dt * 0.125f
                if (row + 1 < rows) value += previous[index + cols] * dt * 0.125f
                energy[index] = min(6f, value)
            }
        }
        val deposits = mutableListOf<Deposit>()
        sharks.forEach { shark ->
            for (index in 14 until 19) {
                val node = shark.nodes[index]
                deposits += Deposit(node.x, node.y, 0.50f * shark.size * (1f - (index - 14) / 8f))
            }
        }
        fish.forEach { item ->
            if (item.velocity.length() > 3f) deposits += Deposit(item.position.x, item.position.y, 0.06f + item.alarm * 0.12f)
        }
        splashes.forEach { splash ->
            splash.age += dt
            val radius = 48f * smoothstep(0f, 1f, splash.age / splash.life)
            val strength = (1f - splash.age / splash.life).coerceAtLeast(0f)
            repeat(36) { index ->
                val angle = index / 36f * TAU
                val jitter = hash1(index + 71) * 8f
                deposits += Deposit(
                    splash.position.x + cos(angle) * (radius + jitter),
                    splash.position.y + sin(angle) * (radius + jitter),
                    0.85f * strength,
                )
            }
        }
        deposits.forEach { deposit(it.x, it.y, it.amount) }
        splashes.removeAll { it.age >= it.life }
    }
}

internal data class AsciiGlyph(val ch: Char, val x: Float, val y: Float, val color: RgbaColor)
internal data class WakeDot(val x: Float, val y: Float, val size: Float, val color: RgbaColor)
internal data class AsciiCell(
    val x: Float,
    val y: Float,
    val coverage: Float,
    val flags: Int,
    val fill: RgbaColor?,
    val glyph: AsciiGlyph,
)
internal data class AsciiFrame(
    val cw: Float,
    val ch: Float,
    val cols: Int,
    val rows: Int,
    val gridColor: RgbaColor,
    val wakes: List<WakeDot>,
    val fish: List<AsciiGlyph>,
    val cells: List<AsciiCell>,
)
private data class RasterCell(
    val coverage: Float,
    val shade: Float,
    val key: Int,
    val flags: Int,
    val depth: Float,
    val species: SharkSpecies,
)
private class RasterContext(shark: Shark, val cw: Float, val ch: Float) {
    val species = shark.species
    val shape = shark.species.shape
    val spine = Array(SHARK_NODES) { Vec2(0f, 0f) }
    val arc = FloatArray(SHARK_NODES)
    var arcTotal = 1f
        private set
    val finTipRight: Float
    val finTipLeft: Float

    init {
        val length = shark.length
        val swim = (shark.speed / 60f).coerceIn(0.4f, 1.4f)
        for (index in 0 until SHARK_NODES) {
            val s = index / (SHARK_NODES - 1).toFloat()
            val a = (index - 1).coerceAtLeast(0)
            val b = (index + 1).coerceAtMost(SHARK_NODES - 1)
            var tangent = shark.nodes[a] - shark.nodes[b]
            tangent = tangent * (1f / tangent.length().coerceAtLeast(1f))
            val amplitude = length * 0.05f * (0.1f + 0.9f * s.pow(1.8f)) * swim
            val offset = amplitude * sin(shark.phase - s * 5.2f)
            spine[index] = shark.nodes[index] + Vec2(-tangent.y * offset, tangent.x * offset)
        }
        for (index in 1 until SHARK_NODES) {
            arc[index] = arc[index - 1] + (spine[index] - spine[index - 1]).length()
        }
        arcTotal = arc[SHARK_NODES - 1].coerceAtLeast(1f)
        val bank = (shark.turn * 0.45f).coerceIn(-0.35f, 0.35f)
        val flex = 1f + 0.06f * sin(shark.phase * 0.5f)
        val reach = shape.pectoral[3]
        finTipRight = length * reach * flex * (1f - bank)
        finTipLeft = length * reach * flex * (1f + bank)
    }
}
private data class SampleHit(
    val inside: Boolean,
    val flag: Int,
    val shade: Float,
    val s: Float,
    val v: Float,
    val distance: Float,
)

/**
 * Rasterizes one ocean in the requested style.
 *
 * [SharkStyle.PRISM] keeps the upstream look (1px grid, shaded blocks, carved glyphs, chromatic
 * shimmer). [SharkStyle.MONO] paints pure glyphs only: no grid, no filled blocks, no accents.
 */
internal object AsciiRenderer {
    fun render(
        ocean: SharkOcean,
        dark: Boolean,
        style: SharkStyle = SharkStyle.PRISM,
    ): AsciiFrame {
        val alpha = if (dark) ocean.config.darkAlpha else ocean.config.lightAlpha
        val wakes = mutableListOf<WakeDot>()
        val fishGlyphs = mutableListOf<AsciiGlyph>()
        val cells = mutableListOf<AsciiCell>()
        for (row in 0 until ocean.rows) {
            for (col in 0 until ocean.cols) {
                val energy = ocean.energy[row * ocean.cols + col]
                if (energy > 0.45f) {
                    val dot = if (energy > 1.4f) 3f else 2f
                    val color = when {
                        !style.fillsCells -> monoInk(dark, 0.62f, 0.8f)
                        dark -> RgbaColor(110f / 255f, 230f / 255f, 1f)
                        else -> RgbaColor(0.24f, 0.30f, 0.37f)
                    }
                    val maxWakeAlpha = when {
                        !style.fillsCells -> 0.40f
                        dark -> 0.75f
                        else -> 0.22f
                    }
                    wakes += WakeDot(
                        col * ocean.cw + ocean.cw * 0.66f - dot * 0.5f,
                        row * ocean.ch + ocean.ch * 0.64f - dot * 0.5f,
                        dot,
                        color.withAlpha(((energy - 0.35f) * 0.55f).coerceIn(0.12f, maxWakeAlpha)),
                    )
                }
            }
        }
        ocean.fish.forEach { item ->
            val brightness = (
                (0.25f + item.velocity.length() / 16f + item.alarm * 0.35f) * item.size
            ).coerceIn(0f, 0.999f)
            val bucket = (brightness * 5).toInt()
            val color = when {
                !style.fillsCells -> monoInk(dark, 0.55f, 0.7f).withAlpha(0.45f)
                dark -> RgbaColor(0.90f, 0.93f, 1f).withAlpha(0.9f)
                else -> RgbaColor(0.26f, 0.31f, 0.37f).withAlpha(0.32f)
            }
            fishGlyphs += AsciiGlyph(
                '-', item.position.x, item.position.y,
                color.withAlpha(FISH_ALPHAS[bucket] * color.a),
            )
            if (style.fillsCells && item.heat > 0.04f) {
                fishGlyphs += AsciiGlyph(
                    if (item.heat > 0.55f) '*' else '·',
                    item.position.x + ocean.cw * 0.45f,
                    item.position.y - ocean.ch * 0.35f,
                    ACCENTS[0].withAlpha(item.heat),
                )
            }
        }
        val occupied = HashMap<Pair<Int, Int>, RasterCell>()
        ocean.sharks.sortedBy { it.length }.forEach { shark -> rasterShark(ocean, shark, occupied) }
        val ordered = occupied.toList().sortedWith(compareBy({ it.first.second }, { it.first.first }))
        for ((key, cell) in ordered) {
            val (col, row) = key
            val x = col * ocean.cw
            val y = row * ocean.ch
            val centreAlpha = centreAlpha(ocean, x + ocean.cw * 0.5f, y + ocean.ch * 0.5f)
            if (centreAlpha <= 0.005f) continue
            val opacity = alpha * centreAlpha
            cells += shadeCell(cell, ocean.elapsed, dark, opacity, x, y, style)
        }
        return AsciiFrame(
            ocean.cw, ocean.ch, ocean.cols, ocean.rows,
            if (style.showGrid) {
                if (dark) RgbaColor(1f, 1f, 1f, 0.035f) else RgbaColor(0.12f, 0.12f, 0.12f, 0.03f)
            } else {
                RgbaColor(0f, 0f, 0f, 0f)
            },
            wakes, fishGlyphs, cells,
        )
    }
}

/** Monochrome glyph ink: cool silver-slate in dark mode, graphite in light mode. */
private fun monoInk(dark: Boolean, shade: Float, depth: Float): RgbaColor {
    val t = (shade * (0.55f + 0.45f * depth)).coerceIn(0f, 1f)
    val soft = if (dark) floatArrayOf(108f, 118f, 138f) else floatArrayOf(102f, 108f, 122f)
    val strong = if (dark) floatArrayOf(168f, 178f, 200f) else floatArrayOf(45f, 50f, 62f)
    return RgbaColor(
        lerp(soft[0], strong[0], t) / 255f,
        lerp(soft[1], strong[1], t) / 255f,
        lerp(soft[2], strong[2], t) / 255f,
    )
}

private fun centreAlpha(ocean: SharkOcean, x: Float, y: Float): Float {
    if (!ocean.config.clearCentre) return 1f
    val dx = (x - ocean.width * 0.5f) / (ocean.width * 0.5f)
    val dy = (y - ocean.height * 0.5f) / (ocean.height * 0.5f)
    return smoothstep(0.16f, 0.58f, sqrt(dx * dx + dy * dy))
}

private fun inTriangle(
    px: Float, py: Float,
    ax: Float, ay: Float,
    bx: Float, by: Float,
    cx: Float, cy: Float,
): Boolean {
    val d1 = (px - bx) * (ay - by) - (ax - bx) * (py - by)
    val d2 = (px - cx) * (by - cy) - (bx - cx) * (py - cy)
    val d3 = (px - ax) * (cy - ay) - (cx - ax) * (py - ay)
    val negative = d1 < 0f || d2 < 0f || d3 < 0f
    val positive = d1 > 0f || d2 > 0f || d3 > 0f
    return !(negative && positive)
}

private fun inLobe(s: Float, r: Float, lobe: Lobe): Boolean {
    if (r < 0f || r > lobe.tipR) return false
    val k = r / lobe.tipR
    val lead = lobe.lead + (lobe.tipS - lobe.lead) * k
    val trail = lobe.trail + (lobe.tipS - lobe.trail) * k * k
    return s >= lead && s <= trail
}

private fun spotted(context: RasterContext, s: Float, v: Float, length: Float): Int {
    if (s < 0.03f || s > 0.84f) return 0
    val head = s < 0.20f
    val pu = context.cw * if (head) 1.5f else 1.9f
    val pv = context.ch * if (head) 1.15f else 1.45f
    val gu = s * length / pu
    val gv = v / pv
    val cu = floor(gu).toInt()
    val cv = floor(gv).toInt()
    if (hash3(cu, cv, 29) < 0.14f) return 0
    val du = (gu - cu - 0.25f - 0.5f * hash3(cu, cv, 5)) * pu
    val dv = (gv - cv - 0.25f - 0.5f * hash3(cu, cv, 17)) * pv
    val radius = if (head) 3.2f else 4.1f
    if (du * du + dv * dv >= radius * radius) return 0
    return if (head) FLAG_FLECK else FLAG_SPOT
}

private fun marked(context: RasterContext, s: Float, v: Float, length: Float, across: Float): Boolean {
    if (context.species != SharkSpecies.TIGER || s < 0.20f || s > 0.90f || across > 0.85f) return false
    val wobble = 0.35f * sin(v / length * 25f + s * 5f)
    val bar = sin(s * PI.toFloat() * 2f * 9f + wobble)
    return bar > 0.65f - 0.5f * smoothstep(0.20f, 0.42f, s) + 0.4f * smoothstep(0.80f, 0.90f, s)
}

private fun sampleShark(context: RasterContext, px: Float, py: Float, length: Float): SampleHit {
    var best = Float.POSITIVE_INFINITY
    var bestS = 0f
    var bestSign = 1f
    var bestNx = 0f
    var bestNy = 0f
    var ahead = false
    for (index in 0 until SHARK_NODES - 1) {
        val a = context.spine[index]
        val b = context.spine[index + 1]
        val sx = b.x - a.x
        val sy = b.y - a.y
        val length2 = (sx * sx + sy * sy).coerceAtLeast(1f)
        val raw = ((px - a.x) * sx + (py - a.y) * sy) / length2
        val u = raw.coerceIn(0f, 1f)
        val qx = a.x + sx * u
        val qy = a.y + sy * u
        val distance2 = (px - qx) * (px - qx) + (py - qy) * (py - qy)
        if (distance2 < best) {
            best = distance2
            val segmentLength = sqrt(length2)
            bestS = (context.arc[index] + u * segmentLength) / context.arcTotal
            bestSign = if (sx * (py - a.y) - sy * (px - a.x) >= 0f) 1f else -1f
            bestNx = -sy / segmentLength * bestSign
            bestNy = sx / segmentLength * bestSign
            ahead = index == 0 && raw < 0f
        }
    }
    val a = sqrt(best)
    val s = bestS
    val u = s * length
    val shape = context.shape
    val width = shape.halfWidth(s) * length
    val result = SampleHit(false, FLAG_BODY, 0f, s, a * bestSign, a)
    if (shape.flatHead && ahead) return result

    shape.head?.let { head ->
        if (u < length * (head.sweep + head.depth + head.notch)) {
            val span = length * head.span
            val r = a / span
            val front = length * head.sweep * r * r +
                length * head.notch * (1f - r / 0.14f).coerceAtLeast(0f)
            val depth = length * head.depth * (1f - 0.2f * r.pow(4))
            if (r <= 1f && u >= front && u <= front + depth) {
                return result.copy(
                    inside = true,
                    flag = if (r > 0.84f) FLAG_EYE else FLAG_BODY,
                    shade = if (r > 0.84f) 0f else 0.62f - 0.20f * r +
                        if (u < front + length * 0.012f) 0.10f else 0f,
                )
            }
        }
    }

    if (a <= width) {
        val across = a / width.coerceAtLeast(1f)
        val facing = (bestNx * -0.6f + bestNy * -0.8f) * across
        var shade = 0.58f - across * across * 0.42f + facing * 0.26f
        var flag = FLAG_BODY
        val spot = if (shape.spots) spotted(context, s, a * bestSign, length) else 0
        shape.mouth?.let { mouth ->
            if (s < mouth && across < 0.86f) {
                flag = FLAG_MOUTH
                shade = 0f
            }
        }
        if (flag != FLAG_MOUTH) {
            if (s > shape.dorsal[0] && s < shape.dorsal[1] && across < shape.dorsalAcross) {
                flag = FLAG_RIDGE
                shade = 1f
            } else if (s > shape.secondDorsal[0] && s < shape.secondDorsal[1] && across < 0.4f) {
                shade = shade.coerceAtLeast(0.82f)
            } else {
                val eye = shape.eye
                if (eye != null && s > eye[0] && s < eye[1] && across > shape.eyeAcross) {
                    flag = FLAG_EYE
                    shade = 0f
                }
            }
            if (flag == FLAG_BODY && s > shape.gills[0] && s < shape.gills[1] && across > 0.58f) {
                val slit = floor(((s - shape.gills[0]) / (shape.gills[1] - shape.gills[0])) * 5f).toInt()
                if (slit % 2 == 0) shade *= 0.45f
            } else if (flag == FLAG_BODY && spot != 0) {
                flag = spot
            } else if (flag == FLAG_BODY && !shape.flatHead && s < 0.05f) {
                shade = shade.coerceAtLeast(0.70f)
            } else if (flag == FLAG_BODY && shape.ridges && s > 0.20f && s < 0.80f &&
                (across < 0.09f || kotlin.math.abs(across - 0.50f) < 0.07f)
            ) {
                shade = (shade + 0.14f).coerceAtMost(1f)
            } else if (flag == FLAG_BODY && marked(context, s, a * bestSign, length, across)) {
                flag = FLAG_MARK
            }
        }
        return result.copy(inside = true, flag = flag, shade = shade)
    }

    val tip = if (bestSign > 0f) context.finTipRight else context.finTipLeft
    val p = shape.pectoral
    val pectoral = inTriangle(u, a, length * p[0], 0f, length * p[1], 0f, length * p[2], tip)
    val cutout = shape.falcate && inTriangle(
        u, a,
        length * p[1], 0f,
        length * (p[1] + (p[2] - p[1]) * 0.33f), tip * 0.55f,
        length * p[2], tip,
    )
    if (pectoral && !cutout) {
        val flag = if (shape.spots) {
            val spot = spotted(context, s, a * bestSign, length)
            if (spot == 0) FLAG_FIN else spot
        } else if (marked(context, s, a * bestSign, length, 0f)) FLAG_MARK else FLAG_FIN
        return result.copy(
            inside = true,
            flag = flag,
            shade = 0.38f + 0.22f * (1f - (a / tip).coerceIn(0f, 1f)),
        )
    }

    val pelvic = shape.pelvic
    val fin = inTriangle(
        u, a,
        length * pelvic[0], 0f,
        length * pelvic[1], 0f,
        length * pelvic[2], length * pelvic[3],
    ) || (shape.caudal > 0f && inTriangle(
        u, a,
        length * 0.86f, 0f,
        length * 0.95f, 0f,
        length, length * shape.caudal,
    ))
    if (fin) return result.copy(inside = true, flag = FLAG_FIN, shade = 0.36f)
    shape.lobes?.let { lobes ->
        val lobe = if (bestSign > 0f) lobes.upper else lobes.lower
        if (inLobe(s, a / length, lobe)) {
            return result.copy(
                inside = true,
                flag = FLAG_FIN,
                shade = 0.30f + 0.20f * (1f - a / (length * lobe.tipR)),
            )
        }
    }
    return result
}

private fun rasterShark(ocean: SharkOcean, shark: Shark, occupied: HashMap<Pair<Int, Int>, RasterCell>) {
    val length = shark.length
    val context = RasterContext(shark, ocean.cw, ocean.ch)
    var minX = Float.POSITIVE_INFINITY
    var minY = Float.POSITIVE_INFINITY
    var maxX = Float.NEGATIVE_INFINITY
    var maxY = Float.NEGATIVE_INFINITY
    context.spine.forEach { point ->
        minX = min(minX, point.x)
        minY = min(minY, point.y)
        maxX = max(maxX, point.x)
        maxY = max(maxY, point.y)
    }
    val reach = length * 0.36f
    val c0 = floor((minX - reach) / ocean.cw).toInt().coerceAtLeast(0)
    val c1 = floor((maxX + reach) / ocean.cw).toInt().coerceAtMost(ocean.cols - 1)
    val r0 = floor((minY - reach) / ocean.ch).toInt().coerceAtLeast(0)
    val r1 = floor((maxY + reach) / ocean.ch).toInt().coerceAtMost(ocean.rows - 1)
    if (c0 > c1 || r0 > r1) return
    val skipBeyond = reach + sqrt(ocean.cw * ocean.cw + ocean.ch * ocean.ch)
    for (row in r0..r1) {
        for (col in c0..c1) {
            val x = col * ocean.cw
            val y = row * ocean.ch
            val center = sampleShark(
                context,
                x + FIVE_SAMPLES[0].first * ocean.cw,
                y + FIVE_SAMPLES[0].second * ocean.ch,
                length,
            )
            if (!center.inside && center.distance > skipBeyond) continue
            var hits = if (center.inside) 1 else 0
            FIVE_SAMPLES.drop(1).forEach { (sx, sy) ->
                if (sampleShark(context, x + sx * ocean.cw, y + sy * ocean.ch, length).inside) hits += 1
            }
            if (hits == 0) continue
            val coverage = hits / 5f
            val key = (hash3(
                round(center.s * 52f).toInt(),
                round(center.v / (ocean.cw * 0.9f)).toInt(),
                shark.id,
            ) * 4294967296.0).toLong().toInt()
            val interior = center.inside && coverage >= 0.6f
            val shade = if (interior) {
                (center.shade + (hash3(col, row, floor(ocean.elapsed * 6f).toInt()) - 0.5f) * 0.06f)
                    .coerceIn(0f, 1f)
            } else coverage
            occupied[col to row] = RasterCell(
                coverage = coverage,
                shade = shade,
                key = key,
                flags = if (interior) center.flag else FLAG_EDGE,
                depth = shark.depth,
                species = shark.species,
            )
        }
    }
}

private fun tone(level: Float, tint: FloatArray, dark: Boolean): RgbaColor {
    if (dark) {
        return RgbaColor(
            (level * tint[0]).roundToInt().coerceAtMost(255) / 255f,
            (level * tint[1]).roundToInt().coerceAtMost(255) / 255f,
            (level * tint[2] + 4f).roundToInt().coerceAtMost(255) / 255f,
        )
    }
    val paper = floatArrayOf(247f, 246f, 243f)
    val ink = floatArrayOf(35f, 35f, 35f)
    val k = (level / 255f).coerceIn(0f, 1f)
    val channels = FloatArray(3)
    for (index in 0 until 3) {
        channels[index] = ((ink[index] + (paper[index] - ink[index]) * k) *
            (1f + (tint[index] - 1f) * 0.5f)).roundToInt().toFloat().coerceIn(0f, paper[index])
    }
    return RgbaColor(channels[0] / 255f, channels[1] / 255f, channels[2] / 255f)
}

private fun paperInk(strength: Float, tint: FloatArray, alpha: Float): RgbaColor {
    val s = strength.coerceIn(0f, 1f)
    val light = floatArrayOf(104f, 112f, 128f)
    val dark = floatArrayOf(36f, 40f, 50f)
    val channels = FloatArray(3) { index ->
        val base = light[index] + (dark[index] - light[index]) * s
        (base * (0.8f + 0.2f * tint[index])).coerceIn(0f, 255f) / 255f
    }
    return RgbaColor(channels[0], channels[1], channels[2], alpha)
}

/**
 * Warm-paper Prism: graphite and cool slate glyphs over a faint blue-grey
 * wash, never dark solid tiles. Matches the Windows desktop paper etching.
 */
private fun paperCell(cell: RasterCell, alpha: Float, x: Float, y: Float): AsciiCell {
    val unsignedKey = cell.key.toLong() and 0xffffffffL
    val shade = cell.shade
    val dim = 0.7f + 0.3f * cell.depth
    val tint = cell.species.shape.tint
    val ch = when (cell.flags) {
        FLAG_RIDGE -> RIDGE[((unsignedKey ushr 8) % RIDGE.size).toInt()]
        FLAG_EYE -> 'o'
        FLAG_MARK -> MARK_GLYPHS[((unsignedKey ushr 8) % MARK_GLYPHS.size).toInt()]
        FLAG_SPOT -> SPOT_GLYPHS[((unsignedKey ushr 8) % SPOT_GLYPHS.size).toInt()]
        FLAG_FLECK -> FLECK_GLYPHS[((unsignedKey ushr 8) % FLECK_GLYPHS.size).toInt()]
        FLAG_MOUTH -> '='
        FLAG_FIN -> FIN_GLYPHS[((unsignedKey ushr 8) % FIN_GLYPHS.size).toInt()]
        else -> {
            val jitter = ((unsignedKey ushr 4) % 3L).toInt() - 1
            SKIN_RAMP[(floor((1f - shade) * 8.99f).toInt() + jitter).coerceIn(0, 8)]
        }
    }
    if (cell.flags == FLAG_EDGE) {
        val strength = (0.34f + 0.30f * shade) * dim
        return AsciiCell(
            x, y, cell.coverage, cell.flags, null,
            AsciiGlyph(ch, x, y, paperInk(strength, tint, alpha * 0.78f)),
        )
    }
    val density = when (cell.flags) {
        FLAG_RIDGE, FLAG_EYE -> 0.05f
        FLAG_SPOT, FLAG_FLECK, FLAG_MARK -> 0.08f
        else -> 0.06f + 0.15f * shade
    }
    val fill = RgbaColor(0.31f, 0.37f, 0.44f).withAlpha((alpha * density).coerceAtMost(0.2f))
    val strength = when (cell.flags) {
        FLAG_EYE, FLAG_RIDGE -> 0.95f
        FLAG_SPOT, FLAG_FLECK -> 0.35f
        else -> (0.52f + 0.42f * shade) * dim
    }
    return AsciiCell(
        x, y, cell.coverage, cell.flags, fill,
        AsciiGlyph(ch, x, y, paperInk(strength, tint, alpha * 0.9f)),
    )
}

private fun shadeCell(
    cell: RasterCell,
    elapsed: Float,
    dark: Boolean,
    alpha: Float,
    x: Float,
    y: Float,
    style: SharkStyle,
): AsciiCell {
    if (!dark && style.fillsCells) return paperCell(cell, alpha, x, y)
    val key = cell.key
    val unsignedKey = key.toLong() and 0xffffffffL
    val shade = cell.shade
    val dim = 0.7f + 0.3f * cell.depth
    val tint = cell.species.shape.tint
    val tick = floor(elapsed * 2.4f + (unsignedKey % 997L).toFloat() / 97f).toInt()
    val roll = hash3(key, tick, 7)
    val accent = ACCENTS[(unsignedKey % ACCENTS.size).toInt()]
    if (cell.flags == FLAG_EDGE) {
        val set = if (shade >= 0.5f) EDGE_HEAVY else EDGE_LIGHT
        val ch = set[((unsignedKey ushr 8) % set.size).toInt()]
        var color = tone((70f + shade * 80f) * dim, tint, dark)
        if (dark && roll < 0.07f) color = accent
        if (!style.fillsCells) color = monoInk(dark, (70f + shade * 80f) * dim / 240f, cell.depth)
        return AsciiCell(
            x, y, cell.coverage, cell.flags, null,
            AsciiGlyph(ch, x, y, color.withAlpha(alpha)),
        )
    }
    val level = when (cell.flags) {
        FLAG_RIDGE -> 226f
        FLAG_EYE -> 12f
        FLAG_MARK -> 24f + shade * 22f
        FLAG_SPOT, FLAG_FLECK -> 40f + shade * 130f
        FLAG_MOUTH -> 72f
        FLAG_FIN -> 40f + shade * 120f
        else -> 46f + shade * 160f
    } * dim
    val ch = when (cell.flags) {
        FLAG_RIDGE -> RIDGE[((unsignedKey ushr 8) % RIDGE.size).toInt()]
        FLAG_EYE -> 'o'
        FLAG_MARK -> MARK_GLYPHS[((unsignedKey ushr 8) % MARK_GLYPHS.size).toInt()]
        FLAG_SPOT -> SPOT_GLYPHS[((unsignedKey ushr 8) % SPOT_GLYPHS.size).toInt()]
        FLAG_FLECK -> FLECK_GLYPHS[((unsignedKey ushr 8) % FLECK_GLYPHS.size).toInt()]
        FLAG_MOUTH -> '='
        FLAG_FIN -> FIN_GLYPHS[((unsignedKey ushr 8) % FIN_GLYPHS.size).toInt()]
        else -> {
            val jitter = ((unsignedKey ushr 4) % 3L).toInt() - 1
            val index = (floor((1f - shade) * 8.99f).toInt() + jitter).coerceIn(0, 8)
            SKIN_RAMP[index]
        }
    }
    if (!style.fillsCells) {
        return AsciiCell(
            x, y, cell.coverage, cell.flags, null,
            AsciiGlyph(ch, x, y, monoInk(dark, level / 240f, cell.depth).withAlpha(alpha)),
        )
    }
    val color = when {
        cell.flags == FLAG_EYE -> if (dark) {
            RgbaColor(154f / 255f, 160f / 255f, 173f / 255f)
        } else RgbaColor(247f / 255f, 246f / 255f, 243f / 255f)
        cell.flags == FLAG_MARK -> tone(70f, tint, dark)
        cell.flags == FLAG_SPOT || cell.flags == FLAG_FLECK -> if (dark) {
            RgbaColor(242f / 255f, 246f / 255f, 1f)
        } else RgbaColor(247f / 255f, 246f / 255f, 243f / 255f)
        cell.flags == FLAG_MOUTH -> if (dark) {
            RgbaColor(201f / 255f, 210f / 255f, 230f / 255f)
        } else RgbaColor(247f / 255f, 246f / 255f, 243f / 255f)
        dark && roll < 0.09f -> accent
        roll < 0.13f -> if (dark) RgbaColor(1f, 1f, 1f) else RgbaColor(247f / 255f, 246f / 255f, 243f / 255f)
        shade > 0.55f -> if (dark) {
            RgbaColor(14f / 255f, 15f / 255f, 19f / 255f)
        } else RgbaColor(35f / 255f, 35f / 255f, 35f / 255f)
        else -> if (dark) {
            RgbaColor(27f / 255f, 29f / 255f, 36f / 255f)
        } else RgbaColor(22f / 255f, 22f / 255f, 22f / 255f)
    }
    return AsciiCell(
        x, y, cell.coverage, cell.flags,
        tone(level, tint, dark).withAlpha(alpha),
        AsciiGlyph(ch, x, y, color.withAlpha(alpha)),
    )
}

@Composable
fun AsciiSharkBackdrop(
    modifier: Modifier = Modifier,
    verifySeq: Long = 0L,
    style: SharkStyle = SharkStyle.PRISM,
) {
    AsciiSharkCanvas(
        config = SharkConfig.ocean(),
        modifier = modifier,
        verifySeq = verifySeq,
        style = style,
    )
}

@Composable
internal fun SoloSharkCanvas(
    hero: Boolean,
    modifier: Modifier = Modifier,
    verifySeq: Long = 0L,
    style: SharkStyle = SharkStyle.PRISM,
) {
    AsciiSharkCanvas(
        config = if (hero) SharkConfig.soloHero() else SharkConfig.soloEmpty(),
        modifier = modifier,
        verifySeq = verifySeq,
        forceDarkStage = if (hero) true else null,
        style = style,
    )
}

@Composable
internal fun AsciiSharkCanvas(
    config: SharkConfig,
    modifier: Modifier = Modifier,
    verifySeq: Long = 0L,
    forceDarkStage: Boolean? = null,
    style: SharkStyle = SharkStyle.PRISM,
) {
    val dark = forceDarkStage ?: (MaterialTheme.colorScheme.background.luminance() < 0.5f)
    val ocean = remember(config) { SharkOcean(config) }
    var frame by remember(config) { mutableStateOf<AsciiFrame?>(null) }
    val lastVerify = remember(config) { mutableLongStateOf(verifySeq) }
    val drawGrid = style.showGrid
    val textPaint = remember {
        NativePaint(NativePaint.ANTI_ALIAS_FLAG).apply {
            textAlign = NativePaint.Align.CENTER
            typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        }
    }

    LaunchedEffect(verifySeq) {
        if (verifySeq != lastVerify.longValue) {
            ocean.splash(ocean.width * 0.5f, ocean.height * 0.5f)
            lastVerify.longValue = verifySeq
        }
    }
    LaunchedEffect(config, dark, style) {
        var previous = 0L
        while (isActive) {
            val started = System.nanoTime()
            val now = withFrameNanos { it }
            if (previous == 0L) previous = now
            val dt = ((now - previous) / 1_000_000_000f).coerceIn(0.001f, 0.05f)
            previous = now
            ocean.step(dt)
            frame = AsciiRenderer.render(ocean, dark, style)
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            delay((42L - elapsedMs).coerceAtLeast(4L))
        }
    }

    Canvas(modifier = modifier.fillMaxSize()) {
        val resized = ocean.resize(size.width, size.height)
        val current = frame
        val drawFrame = if (resized || current == null) {
            AsciiRenderer.render(ocean, dark, style)
        } else {
            current
        }
        val grid = drawFrame.gridColor.toCompose()
        if (drawGrid) {
            for (col in 0..drawFrame.cols) {
                val x = col * drawFrame.cw
                drawLine(grid, Offset(x, 0f), Offset(x, drawFrame.rows * drawFrame.ch), strokeWidth = 1f)
            }
            for (row in 0..drawFrame.rows) {
                val y = row * drawFrame.ch
                drawLine(grid, Offset(0f, y), Offset(drawFrame.cols * drawFrame.cw, y), strokeWidth = 1f)
            }
        }
        drawFrame.wakes.forEach { dot ->
            drawRect(dot.color.toCompose(), Offset(dot.x, dot.y), Size(dot.size, dot.size))
        }
        drawFrame.cells.forEach { cell ->
            cell.fill?.let { color ->
                drawRect(
                    color = color.toCompose(),
                    topLeft = Offset(cell.x + 1f, cell.y + 1f),
                    size = Size(drawFrame.cw - 1f, drawFrame.ch - 1f),
                )
            }
        }
        textPaint.textSize = round(drawFrame.ch * 0.74f)
        fun drawGlyph(glyph: AsciiGlyph) {
            val color = glyph.color
            textPaint.color = android.graphics.Color.argb(
                (color.a.coerceIn(0f, 1f) * 255f).roundToInt(),
                (color.r.coerceIn(0f, 1f) * 255f).roundToInt(),
                (color.g.coerceIn(0f, 1f) * 255f).roundToInt(),
                (color.b.coerceIn(0f, 1f) * 255f).roundToInt(),
            )
            val x = glyph.x + drawFrame.cw * 0.5f
            val baseline = glyph.y + drawFrame.ch * 0.5f - (textPaint.descent() + textPaint.ascent()) / 2f
            drawContext.canvas.nativeCanvas.drawText(glyph.ch.toString(), x, baseline, textPaint)
        }
        drawFrame.fish.forEach(::drawGlyph)
        drawFrame.cells.forEach { cell -> drawGlyph(cell.glyph) }
    }
}
