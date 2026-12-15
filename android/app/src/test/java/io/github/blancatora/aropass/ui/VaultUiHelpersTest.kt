package io.github.blancatora.aropass.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.aropass_ffi.FfiVaultEntry

class VaultUiHelpersTest {
    private fun entry(title: String, folder: String? = null, username: String = "user") = FfiVaultEntry(
        id = title, title = title, username = username, password = "secret", url = null, notes = "",
        hasOtp = false, otpauthUri = null, folder = folder, favorite = false, updatedAtMs = 0u,
        attachmentCount = 0u, passkeyCount = 0u,
    )

    @Test fun filtersByFolderAndSearch() {
        val entries = listOf(entry("Work mail", " Work "), entry("Home", null), entry("Work bank", "Work"))
        assertEquals(listOf("Work mail", "Work bank"), filterVaultEntries(entries, "work", "Work").map { it.title })
        assertEquals(listOf("Home"), filterVaultEntries(entries, "", "").map { it.title })
        assertEquals(3, filterVaultEntries(entries, "", null).size)
    }

    @Test fun detectsUnfiledEntries() {
        assertTrue(hasUnfiledEntries(listOf(entry("a", " "))))
        assertFalse(hasUnfiledEntries(listOf(entry("a", "Work"))))
    }

    @Test fun formatsAttachmentSizesWithStableDecimal() {
        assertEquals("12 B", formatAttachmentSize(12))
        assertEquals("1.5 KB", formatAttachmentSize(1536))
        assertEquals("1.0 MB", formatAttachmentSize(1_048_576))
    }

    @Test fun formatsOtpAndPreservesSteam() {
        assertEquals("123 456", formatOtpCodeDisplay("123456", false))
        assertEquals("1234 5678", formatOtpCodeDisplay("12345678", false))
        assertEquals("123456", formatOtpCodeDisplay("123456", true))
        assertEquals("1234", formatOtpCodeDisplay("1234", false))
    }

    @Test fun guessesMimeTypes() {
        assertEquals("image/png", guessMimeType("image.PNG"))
        assertEquals("image/jpeg", guessMimeType("photo.jpeg"))
        assertEquals("application/pdf", guessMimeType("a.pdf"))
        assertEquals("text/csv", guessMimeType("a.csv"))
        assertEquals("application/json", guessMimeType("a.json"))
        assertEquals("application/xml", guessMimeType("a.xml"))
        assertEquals("application/octet-stream", guessMimeType("a.bin"))
    }

    @Test fun scoresPasswordStrength() {
        assertEquals(0, evaluateMasterPasswordStrength(""))
        assertEquals(1, evaluateMasterPasswordStrength("short"))
        assertEquals(2, evaluateMasterPasswordStrength("abcdefgh"))
        assertEquals(2, evaluateMasterPasswordStrength("Abcdefghijk"))
        assertEquals(3, evaluateMasterPasswordStrength("Abcdefgh1234"))
    }
}

