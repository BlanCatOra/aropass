package io.github.blancatora.aropass.autofill

import org.junit.Assert.assertEquals
import org.junit.Test

class LiveIslandTextTest {
    @Test
    fun compactChipFitsSevenCharactersOrTruncatesClearly() {
        assertEquals("482913", compactChipText("482913"))
        assertEquals("A!b2C#7", compactChipText(" A!b2C#7 "))
        assertEquals("Aropas…", compactChipText("Aropass-Demo-2026"))
        assertEquals("Aropass", compactChipText("   "))
    }
}
