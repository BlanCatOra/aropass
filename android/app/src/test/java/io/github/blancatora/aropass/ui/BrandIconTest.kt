package io.github.blancatora.aropass.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BrandIconTest {
    @Test
    fun resolvesOnlyNonSecretMetadata() {
        assertEquals("github.com", BrandIconResolver.domainFor("GitHub", "https://github.com/login"))
        assertEquals("github.com", BrandIconResolver.domainFor("GitHub", null))
        assertEquals("steamcommunity.com", BrandIconResolver.domainFor("Steam", null))
        assertEquals("figma.com", BrandIconResolver.domainFor("Figma", "https://www.figma.com/files"))
        assertEquals("example.test", BrandIconResolver.domainFor("Any Title", "https://example.test/account"))
    }

    @Test
    fun skipsLocalHostsAndUnknownServices() {
        assertNull(BrandIconResolver.domainFor("Aropass Local Test", "http://127.0.0.1"))
        assertNull(BrandIconResolver.domainFor("Home Router", "http://192.168.1.1"))
        assertNull(BrandIconResolver.domainFor("localhost", "http://localhost:8080"))
        assertNull(BrandIconResolver.domainFor("Offline Note", null))
    }

    @Test
    fun knownBrandsMatchOnlyOnWordBoundaries() {
        assertEquals("apple.com", BrandIconResolver.domainFor("Apple", null))
        assertEquals("apple.com", BrandIconResolver.domainFor("Apple ID", null))
        assertNull(BrandIconResolver.domainFor("Pineapple Notes", null))
        assertEquals("aws.amazon.com", BrandIconResolver.domainFor("AWS Console", null))
        assertEquals("aws.amazon.com", BrandIconResolver.domainFor("Amazon Web Services", null))
        assertNull(BrandIconResolver.domainFor("flaws", null))
        assertNull(BrandIconResolver.domainFor("Laws of UX", null))
        assertEquals("github.com", BrandIconResolver.domainFor("GitHub Enterprise", null))
        assertEquals("github.com", BrandIconResolver.domainFor("My-GitHub-Login", null))
        assertEquals("github.com", BrandIconResolver.domainFor("我的GitHub账户", null))
        // Conservative: a brand glued to another ASCII word is a different name.
        assertNull(BrandIconResolver.domainFor("GitHubLogin", null))
        assertNull(BrandIconResolver.domainFor("MyGitHub", null))
    }

    @Test
    fun rejectsOversizedOrInvalidIconDimensions() {
        assertFalse(isSupportedIconSize(0, 32))
        assertFalse(isSupportedIconSize(32, 0))
        assertFalse(isSupportedIconSize(-16, 16))
        assertFalse(isSupportedIconSize(4096, 16))
        assertFalse(isSupportedIconSize(BRAND_ICON_MAX_SOURCE_EDGE + 1, 16))
        assertFalse(isSupportedIconSize(16, BRAND_ICON_MAX_SOURCE_EDGE + 1))
        assertTrue(isSupportedIconSize(16, 16))
        assertTrue(isSupportedIconSize(256, 256))
        assertTrue(isSupportedIconSize(BRAND_ICON_MAX_SOURCE_EDGE, BRAND_ICON_MAX_SOURCE_EDGE))
    }

    @Test
    fun downsamplesLargeIconsToABoundedEdge() {
        assertEquals(1, brandIconSampleSize(16, 16))
        assertEquals(1, brandIconSampleSize(192, 192))
        assertEquals(2, brandIconSampleSize(193, 64))
        assertEquals(2, brandIconSampleSize(256, 256))
        assertEquals(8, brandIconSampleSize(1024, 1024))
        assertEquals(8, brandIconSampleSize(48, 1024))
        for ((width, height) in listOf(256 to 256, 512 to 128, 1024 to 1024, 1023 to 767)) {
            val sample = brandIconSampleSize(width, height)
            assertTrue(sample >= 1)
            assertTrue(maxOf(width / sample, height / sample) <= BRAND_ICON_MAX_DECODED_EDGE)
        }
        // Invalid metadata never causes a shift loop.
        assertEquals(1, brandIconSampleSize(0, 10))
        val extreme = brandIconSampleSize(Int.MAX_VALUE, Int.MAX_VALUE)
        assertTrue(extreme in 2..(1 shl 28))
        assertTrue(Int.MAX_VALUE / extreme <= BRAND_ICON_MAX_DECODED_EDGE)
    }

    @Test
    fun failedIconFetchesAreRememberedOnlyForTheShortTtl() {
        val gate = BrandIconRetryGate(ttlMs = 60_000L)
        assertTrue(gate.allow("github.com", 1_000L))
        gate.recordFailure("github.com", 1_000L)
        assertFalse(gate.allow("github.com", 1_001L))
        assertFalse(gate.allow("github.com", 60_999L))
        // Still independent per domain while the failure is fresh.
        assertTrue(gate.allow("figma.com", 1_001L))
        // Once the TTL elapses the next attempt is allowed again.
        assertTrue(gate.allow("github.com", 61_000L))
        gate.recordFailure("github.com", 61_000L)
        gate.recordSuccess("github.com")
        assertTrue(gate.allow("github.com", 61_001L))
    }

    @Test
    fun rejectsMalformedOrTraversalHosts() {
        assertTrue(isValidPublicHost("github.com"))
        assertTrue(isValidPublicHost("www.example.test"))
        assertTrue(isValidPublicHost("8.8.8.8"))
        // Syntactically valid IPv4; locality is enforced by isLocalOrPrivateHost.
        assertTrue(isValidPublicHost("127.0.0.1"))
        assertFalse(isValidPublicHost("foo_bar.com"))
        assertFalse(isValidPublicHost("-bad.example"))
        assertFalse(isValidPublicHost("localhost"))
        assertFalse(isValidPublicHost("""..\..\evil.example"""))
        assertNull(BrandIconResolver.domainFor("Anything", """https://..\..\evil.example/x"""))
        assertNull(BrandIconResolver.domainFor("Anything", "https://foo_bar.example/x"))
        assertTrue(isLocalOrPrivateHost("127.0.0.1"))
        assertTrue(isLocalOrPrivateHost("192.168.1.20"))
        assertTrue(isLocalOrPrivateHost("printer.local"))
        assertFalse(isLocalOrPrivateHost("github.com"))
    }

    @Test
    fun faviconRedirectsStayOnPublicHttpsHosts() {
        assertEquals(
            "https://github.githubassets.com/favicon.ico",
            iconRedirectTarget("https://github.com/favicon.ico", "https://github.githubassets.com/favicon.ico")?.toString(),
        )
        assertEquals(
            "https://github.com/assets/favicon.ico",
            iconRedirectTarget("https://github.com/favicon.ico", "/assets/favicon.ico")?.toString(),
        )
        assertNull(iconRedirectTarget("https://github.com/favicon.ico", "http://github.com/favicon.ico"))
        assertNull(iconRedirectTarget("https://github.com/favicon.ico", "https://127.0.0.1/favicon.ico"))
        assertNull(iconRedirectTarget("https://github.com/favicon.ico", "https://localhost/favicon.ico"))
        assertNull(iconRedirectTarget("https://github.com/favicon.ico", "https://192.168.1.10/a.ico"))
        assertNull(iconRedirectTarget("https://github.com/favicon.ico", "file:///etc/passwd"))
        assertNull(iconRedirectTarget("https://github.com/favicon.ico", """https://..\..\evil.example/a.ico"""))
        assertNull(iconRedirectTarget("https://github.com/favicon.ico", "https://foo_bar.example/a.ico"))
    }

    @Test
    fun brandTokenHelperRejectsEmbeddedWords() {
        assertTrue(containsBrandToken("aws console", "aws"))
        assertFalse(containsBrandToken("flaws", "aws"))
        assertFalse(containsBrandToken("pineapple notes", "apple"))
        assertTrue(containsBrandToken("我的github账户", "github"))
        assertFalse(containsBrandToken("githublogin", "github"))
    }
}
