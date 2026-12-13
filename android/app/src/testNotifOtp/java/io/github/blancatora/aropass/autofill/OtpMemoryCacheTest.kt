package io.github.blancatora.aropass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OtpMemoryCacheTest {

    @Test
    fun expiresAfterTtlAndConsumesOnce() {
        var nowMs = 10_000L
        val cache = OtpMemoryCache(ttlMs = 120_000L, redactionWindowMs = 300_000L) { nowMs }

        cache.put("482910", "Messages")
        val initial = cache.peek()
        assertNotNull(initial)
        assertEquals("482910", initial?.code)
        assertEquals("Messages", initial?.sourceLabel)
        assertEquals(120L, initial?.remainingSeconds)

        nowMs += 60_000L
        assertEquals(60L, cache.peek()?.remainingSeconds)

        val consumed = cache.consume()
        assertEquals("482910", consumed?.code)
        assertNull(cache.peek())

        cache.put("112233", "Mail")
        nowMs += 120_000L
        assertNull(cache.peek())
    }

    @Test
    fun tracksRedactionWindowAndClearsCleanly() {
        var nowMs = 1_000L
        val cache = OtpMemoryCache(ttlMs = 120_000L, redactionWindowMs = 300_000L) { nowMs }

        cache.markRedacted()
        assertTrue(cache.wasRedactedRecently())

        cache.put("998877", "WeChat")
        cache.clear()
        assertNull(cache.peek())
        assertFalse(cache.wasRedactedRecently())

        cache.markRedacted()
        nowMs += 300_001L
        assertFalse(cache.wasRedactedRecently())
    }
}
