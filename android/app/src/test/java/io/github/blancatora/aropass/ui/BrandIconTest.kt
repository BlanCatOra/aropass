package io.github.blancatora.aropass.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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
}
