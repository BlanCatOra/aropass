package io.github.blancatora.aropass.ui

import io.github.blancatora.aropass.state.SharkMode
import io.github.blancatora.aropass.state.SharkStyle
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

private const val SKIN_RAMP_GLYPHS = ":;t%SX8#@"

/** Spread between the largest and smallest channel; near 0 for monochrome ink. */
private fun chroma(color: RgbaColor): Float {
    val high = maxOf(color.r, color.g, color.b)
    val low = minOf(color.r, color.g, color.b)
    return high - low
}

class AsciiSharkEngineTest {
    private fun classicOcean(): SharkOcean {
        val config = SharkConfig.ocean().copy(
            cast = listOf(SpeciesScale(SharkSpecies.CLASSIC, 1.0f)),
            fish = 0,
            clearCentre = false,
            darkAlpha = 1f,
        )
        return SharkOcean(config).also { it.resize(1240f, 850f) }
    }

    private fun soloOcean(): SharkOcean = SharkOcean(SharkConfig.soloEmpty()).also { it.resize(760f, 520f) }

    @Test
    fun classicProportionsMatchReferenceGate() {
        val ocean = classicOcean()
        assertEquals(374f, ocean.sharks[0].length)
        val frame = AsciiRenderer.render(ocean, dark = true, style = SharkStyle.PRISM)
        val minX = frame.cells.minOf { it.x }
        val maxX = frame.cells.maxOf { it.x }
        val minY = frame.cells.minOf { it.y }
        val maxY = frame.cells.maxOf { it.y }
        val columns = (maxX - minX) / frame.cw + 1f
        val rows = (maxY - minY) / frame.ch + 1f
        assertTrue("major span $columns x $rows", maxOf(columns, rows) >= 24f)
        assertTrue("pectoral span $columns x $rows", minOf(columns, rows) >= 9f)
    }

    @Test
    fun darkBodyHasSilverGreyLuminance() {
        val frame = AsciiRenderer.render(classicOcean(), dark = true, style = SharkStyle.PRISM)
        val brightest = frame.cells
            .filter { it.flags == FLAG_BODY && it.fill != null }
            .maxOf { cell ->
                val color = cell.fill!!
                maxOf(color.r, color.g, color.b) * 255f
            }
        assertTrue("brightest body channel $brightest", brightest >= 155f)
    }

    @Test
    fun bodyUsesExactUpstreamGlyphRamp() {
        val frame = AsciiRenderer.render(classicOcean(), dark = true, style = SharkStyle.PRISM)
        val bodies = frame.cells.filter { it.flags == FLAG_BODY }
        assertTrue(bodies.isNotEmpty())
        assertTrue(bodies.all { it.glyph.ch in ":;t%SX8#@" })
        assertFalse(bodies.any { it.glyph.ch in charArrayOf('+', '>', '*', '/') })
    }

    @Test
    fun soloUsesHeroLengthAndTheStyleDrivesTheGrid() {
        val hero = SharkOcean(SharkConfig.soloHero())
        hero.resize(360f, 196f)
        assertEquals(160f, hero.sharks[0].length)
        assertTrue(SharkStyle.PRISM.showGrid)
        assertFalse(SharkStyle.MONO.showGrid)
        assertTrue(SharkStyle.PRISM.fillsCells)
        assertFalse(SharkStyle.MONO.fillsCells)
    }

    @Test
    fun followLeaderSegmentsKeepReferenceLength() {
        val ocean = classicOcean()
        repeat(12) { ocean.step(0.042f) }
        val shark = ocean.sharks[0]
        val segment = shark.length / 19f
        for (index in 1 until shark.nodes.size) {
            val distance = (shark.nodes[index] - shark.nodes[index - 1]).length()
            assertEquals(segment, distance, 0.01f)
        }
    }

    @Test
    fun sharkModeDefaultsToOceanAndMigratesLegacyValues() {
        assertEquals(SharkMode.OCEAN, SharkMode.fromPreferences(null, null))
        assertEquals(SharkMode.OFF, SharkMode.fromPreferences(null, false))
        assertEquals(SharkMode.OCEAN, SharkMode.fromPreferences(null, true))
        assertEquals(SharkMode.SOLO, SharkMode.fromPreferences("single", null))
        assertEquals(SharkMode.OCEAN, SharkMode.fromPreferences("school", null))
        assertEquals(SharkMode.OFF, SharkMode.fromPreferences("off", true))
        assertEquals(SharkMode.SOLO, SharkMode.fromPreferences("solo", false))
        assertEquals(SharkMode.OCEAN, SharkMode.fromPreferences("ocean", false))
        SharkMode.entries.forEach { mode ->
            assertEquals(mode, SharkMode.fromPreferences(mode.prefValue, null))
        }
    }

    @Test
    fun sharkStyleDefaultsToPrismAndRoundTripsEveryValue() {
        assertEquals(SharkStyle.PRISM, SharkStyle.fromPreferences(null))
        assertEquals(SharkStyle.PRISM, SharkStyle.fromPreferences(null, "colour"))
        assertEquals(SharkStyle.MONO, SharkStyle.fromPreferences("mono"))
        assertEquals(SharkStyle.PRISM, SharkStyle.fromPreferences("prism"))
        SharkStyle.entries.forEach { style ->
            assertEquals(style, SharkStyle.fromPreferences(style.prefValue, 0))
        }
    }

    @Test
    fun placementOffHidesEveryCanvasAndKeepsTheFourCombinations() {
        assertFalse(SharkMode.OFF.isActive)
        assertTrue(SharkMode.SOLO.isActive)
        assertTrue(SharkMode.OCEAN.isActive)
        val combos = SharkMode.entries
            .filter { it.isActive }
            .flatMap { mode -> SharkStyle.entries.map { style -> mode to style } }
        assertEquals(4, combos.size)
        assertTrue(
            combos.containsAll(
                listOf(
                    SharkMode.SOLO to SharkStyle.MONO,
                    SharkMode.OCEAN to SharkStyle.MONO,
                    SharkMode.SOLO to SharkStyle.PRISM,
                    SharkMode.OCEAN to SharkStyle.PRISM,
                ),
            ),
        )
    }

    @Test
    fun styleSwitchesGridBlocksAndPaletteForEveryCombination() {
        val oceans = listOf("solo" to soloOcean(), "ocean" to classicOcean())
        SharkStyle.entries.forEach { style ->
            oceans.forEach { (label, ocean) ->
                listOf(true, false).forEach { dark ->
                    val frame = AsciiRenderer.render(ocean, dark, style)
                    assertTrue(
                        "$label ${style.prefValue} never uses +, >, * or /",
                        frame.cells.none { it.glyph.ch in charArrayOf('+', '>', '*', '/') },
                    )
                    val bodies = frame.cells.filter { it.flags == FLAG_BODY }
                    assertTrue("$label ${style.prefValue} produced no body cells", bodies.isNotEmpty())
                    assertTrue(bodies.all { it.glyph.ch in SKIN_RAMP_GLYPHS })
                    if (style == SharkStyle.MONO) {
                        assertTrue("$label mono fills a cell block", frame.cells.all { it.fill == null })
                        assertEquals("$label mono draws a grid", 0f, frame.gridColor.a, 0f)
                        assertTrue(frame.cells.all { chroma(it.glyph.color) <= 0.16f })
                        assertTrue(frame.wakes.all { chroma(it.color) <= 0.16f })
                        assertTrue(frame.fish.all { it.ch == '-' && chroma(it.color) <= 0.16f })
                    } else {
                        assertTrue("$label prism hides the grid", frame.gridColor.a > 0f)
                        assertTrue(frame.cells.any { it.fill != null })
                        if (dark) {
                            val brightest = bodies.filter { it.fill != null }.maxOf { cell ->
                                val color = cell.fill!!
                                maxOf(color.r, color.g, color.b) * 255f
                            }
                            assertTrue("$label prism luminance $brightest", brightest >= 155f)
                        }
                    }
                }
            }
        }
    }

    @Test
    fun gridUsesReferenceCellClampsAndRoundedAspect() {
        val ocean = SharkOcean(SharkConfig.ocean())
        ocean.resize(1920f, 1080f)
        assertEquals(8f, ocean.cw)
        assertEquals(12f, ocean.ch)
        ocean.resize(640f, 480f)
        assertEquals(5f, ocean.cw)
        assertTrue(ocean.ch in 7f..8f)
        assertEquals(ocean.cols * ocean.rows, ocean.energy.size)
    }

    @Test
    fun rendererSeparatesShadedBlocksAndFiveSampleEdges() {
        val ocean = SharkOcean(SharkConfig.soloEmpty())
        val frame = AsciiRenderer.render(ocean, dark = true, style = SharkStyle.PRISM)
        assertTrue(frame.cells.isNotEmpty())
        assertTrue(frame.cells.any { it.fill != null && it.coverage >= 0.6f })
        assertTrue(frame.cells.any { it.fill == null && it.coverage < 0.6f })
        assertTrue(frame.cells.all { it.coverage in 0.2f..1f })
        assertTrue(frame.gridColor.a > 0f)
    }

    @Test
    fun shimmerUsesBodyCoordinatesAndStaggeredClock() {
        val ocean = SharkOcean(SharkConfig.soloEmpty())
        val first = AsciiRenderer.render(ocean, dark = true)
        ocean.elapsed += 1f
        val second = AsciiRenderer.render(ocean, dark = true)
        assertNotEquals(
            first.cells.map { it.glyph.color },
            second.cells.map { it.glyph.color },
        )
        assertFalse(second.cells.any { it.glyph.ch == ' ' })
    }

    @Test
    fun wakeDiffusesAndSplashRaisesAlarm() {
        val ocean = SharkOcean(SharkConfig.ocean().copy(fish = 20))
        ocean.step(0.042f)
        assertTrue(ocean.energy.any { it > 0f })
        val before = ocean.energy.copyOf()
        ocean.step(0.042f)
        assertFalse(before.contentEquals(ocean.energy))
        ocean.splash(ocean.width * 0.5f, ocean.height * 0.5f)
        assertTrue(ocean.fish.any { it.alarm > 0f })
        repeat(12) { ocean.step(0.042f) }
        assertTrue(ocean.energy.any { it > 0.45f })
    }

    @Test
    fun paperPrismEtchesWithLightWashInsteadOfDarkTiles() {
        val ocean = SharkOcean(SharkConfig.ocean()).also { it.resize(1080f, 2400f) }
        val paper = AsciiRenderer.render(ocean, dark = false, style = SharkStyle.PRISM)
        val fills = paper.cells.mapNotNull { it.fill }
        assertTrue(fills.isNotEmpty())
        assertTrue(fills.all { it.a <= 0.2001f })
        val glyphs = paper.cells.map { it.glyph.color }
        assertTrue(glyphs.isNotEmpty())
        assertTrue(glyphs.all { maxOf(it.r, it.g, it.b) < 0.56f && chroma(it) <= 0.3f })
        // The abyss keeps its saturated translucent blocks untouched.
        val abyss = AsciiRenderer.render(ocean, dark = true, style = SharkStyle.PRISM)
        assertTrue(abyss.cells.mapNotNull { it.fill }.any { it.a > 0.5f })
    }

    @Test
    fun oceanUsesFourSharkCastWithoutPreyNoise() {
        val ocean = SharkOcean(SharkConfig.ocean())
        assertEquals(0, ocean.fish.size)
        assertEquals(
            listOf(
                SharkSpecies.THRESHER,
                SharkSpecies.TIGER,
                SharkSpecies.MAKO,
                SharkSpecies.GREAT_HAMMER,
            ),
            ocean.sharks.map { it.species },
        )
    }

    @Test
    fun allSpeciesProduceCellsAndBoids() {
        SharkSpecies.entries.forEach { species ->
            val config = SharkConfig.ocean().copy(
                cast = listOf(SpeciesScale(species, 0.8f)),
                fish = 20,
                clearCentre = false,
            )
            val ocean = SharkOcean(config)
            repeat(4) { ocean.step(0.042f) }
            val frame = AsciiRenderer.render(ocean, dark = true, style = SharkStyle.PRISM)
            assertTrue("$species produced no cells", frame.cells.isNotEmpty())
            assertTrue(frame.fish.any { it.ch == '-' })
            assertTrue(ocean.fish.size >= 8)
        }
    }
}
