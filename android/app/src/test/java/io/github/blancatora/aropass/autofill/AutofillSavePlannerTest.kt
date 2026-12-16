package io.github.blancatora.aropass.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.aropass_ffi.FfiVaultEntry

class AutofillSavePlannerTest {
    private fun entry(
        id: String = "entry-1",
        title: String = "GitHub",
        username: String = "alice@example.test",
        url: String? = "https://www.github.com/login",
    ) = FfiVaultEntry(
        id = id,
        title = title,
        username = username,
        password = "old-password",
        url = url,
        notes = "recovery codes",
        hasOtp = true,
        otpauthUri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP",
        folder = "Work",
        favorite = true,
        updatedAtMs = 1u,
        attachmentCount = 2u,
        passkeyCount = 1u,
    )

    @Test
    fun createsNewEntryFromWebDomainWhenNoExistingCredentialMatches() {
        val plan = AutofillSavePlanner.plan(
            webDomain = "accounts.example.test",
            packageName = null,
            existing = listOf(entry()),
            username = "  new@example.test ",
            password = "NewPassword!1",
        )!!
        assertFalse(plan.isUpdate)
        assertNull(plan.input.id)
        assertEquals("accounts.example.test", plan.input.title)
        assertEquals("new@example.test", plan.input.username)
        assertEquals("NewPassword!1", plan.input.password)
        assertEquals("https://accounts.example.test", plan.input.url)
        assertFalse(plan.input.favorite)
    }

    @Test
    fun updatesSameHostAndUsernameInPlacePreservingMetadata() {
        val existing = entry()
        val plan = AutofillSavePlanner.plan(
            webDomain = "github.com",
            packageName = "com.github.android",
            existing = listOf(existing),
            username = " ALICE@example.test ",
            password = "RotatedPassword!2",
        )!!
        assertTrue(plan.isUpdate)
        assertEquals(existing.id, plan.input.id)
        assertEquals("GitHub", plan.input.title)
        assertEquals("RotatedPassword!2", plan.input.password)
        assertEquals(existing.url, plan.input.url)
        assertEquals("recovery codes", plan.input.notes)
        assertEquals(existing.otpauthUri, plan.input.otpauthUri)
        assertEquals("Work", plan.input.folder)
        assertTrue(plan.input.favorite)
    }

    @Test
    fun doesNotOverwriteDifferentUsernameOnSameHost() {
        val plan = AutofillSavePlanner.plan(
            webDomain = "github.com",
            packageName = null,
            existing = listOf(entry(username = "alice@example.test")),
            username = "bob@example.test",
            password = "BobPassword!3",
        )!!
        assertFalse(plan.isUpdate)
        assertNull(plan.input.id)
    }

    @Test
    fun fallsBackToPackageNameForNativeAppsAndSkipsEmptyPasswords() {
        val appPlan = AutofillSavePlanner.plan(
            webDomain = null,
            packageName = "com.example.app",
            existing = emptyList(),
            username = "user",
            password = "NativePassword!4",
        )!!
        assertEquals("com.example.app", appPlan.input.title)
        assertEquals("", appPlan.input.url)
        assertNull(
            AutofillSavePlanner.plan(
                webDomain = "github.com",
                packageName = "com.github.android",
                existing = emptyList(),
                username = "alice",
                password = "",
            ),
        )
    }

    @Test
    fun normalizesLoopbackPortsAndTrailingDots() {
        assertEquals("127.0.0.1", AutofillSavePlanner.normalizeHost("http://127.0.0.1:8080/login"))
        assertEquals("github.com", AutofillSavePlanner.normalizeHost("GitHub.com."))
        assertNull(AutofillSavePlanner.normalizeHost("   "))
    }
}
