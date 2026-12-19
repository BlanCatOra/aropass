package io.github.blancatora.aropass.ui

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

internal const val BRAND_ICON_MAX_BYTES = 262_144
internal const val BRAND_ICON_MAX_SOURCE_EDGE = 1024
internal const val BRAND_ICON_MAX_DECODED_EDGE = 192
internal const val BRAND_ICON_NEGATIVE_TTL_MS = 60_000L

/**
 * Short negative cache for favicon lookups. A failed fetch is remembered only
 * for [ttlMs]; it must never pin a domain to the monogram for the lifetime of
 * the process (a cold start can easily happen while offline).
 */
internal class BrandIconRetryGate(private val ttlMs: Long = BRAND_ICON_NEGATIVE_TTL_MS) {
    private val retryAfterMs = HashMap<String, Long>()

    @Synchronized
    fun allow(domain: String, nowMs: Long): Boolean {
        val retryAt = retryAfterMs[domain] ?: return true
        if (nowMs < retryAt) return false
        retryAfterMs.remove(domain)
        return true
    }

    @Synchronized
    fun recordFailure(domain: String, nowMs: Long) {
        retryAfterMs[domain] = nowMs + ttlMs
    }

    @Synchronized
    fun recordSuccess(domain: String) {
        retryAfterMs.remove(domain)
    }

    @Synchronized
    fun clear() {
        retryAfterMs.clear()
    }
}

/**
 * Largest power-of-two `inSampleSize` that keeps both decoded edges within
 * [maxDecodedEdge]. Pure so the decoding bound is unit-tested on the JVM.
 */
internal fun brandIconSampleSize(
    width: Int,
    height: Int,
    maxDecodedEdge: Int = BRAND_ICON_MAX_DECODED_EDGE,
): Int {
    if (width <= 0 || height <= 0 || maxDecodedEdge <= 0) return 1
    var sample = 1
    while (sample < (1 shl 28) && maxOf(width, height) / sample > maxDecodedEdge) {
        sample = sample shl 1
    }
    return sample
}

/** Refuse absurd or unknown dimensions before allocating any bitmap memory. */
internal fun isSupportedIconSize(width: Int, height: Int): Boolean =
    width in 1..BRAND_ICON_MAX_SOURCE_EDGE && height in 1..BRAND_ICON_MAX_SOURCE_EDGE

private fun Char.isAsciiAlphanumeric(): Boolean =
    this in 'a'..'z' || this in 'A'..'Z' || this in '0'..'9'

/**
 * Match a known brand only on an ASCII word boundary, so `Pineapple Notes`,
 * `flaws` or `laws` never resolve to Apple/AWS while `AWS Console`,
 * `GitHub Enterprise` and `我的GitHub账户` still do.
 */
internal fun containsBrandToken(loweredName: String, brand: String): Boolean {
    if (brand.isEmpty()) return false
    var index = loweredName.indexOf(brand)
    while (index >= 0) {
        val end = index + brand.length
        val beforeOk = index == 0 || !loweredName[index - 1].isAsciiAlphanumeric()
        val afterOk = end == loweredName.length || !loweredName[end].isAsciiAlphanumeric()
        if (beforeOk && afterOk) return true
        index = loweredName.indexOf(brand, index + 1)
    }
    return false
}

/**
 * Brand icons are resolved only from non-secret metadata: the entry's website
 * host and/or its issuer/service name (e.g. "GitHub", "Steam"). Passwords,
 * OTP secrets, usernames and notes are never read by this resolver.
 */
internal object BrandIconResolver {
    private val cache = HashMap<String, ImageBitmap>()
    private val retryGate = BrandIconRetryGate()
    internal var clockMs: () -> Long = { System.currentTimeMillis() }
    private val knownDomains = listOf(
        "github" to "github.com",
        "gitlab" to "gitlab.com",
        "steam" to "steamcommunity.com",
        "google" to "google.com",
        "microsoft" to "microsoft.com",
        "cloudflare" to "cloudflare.com",
        "proton" to "proton.me",
        "figma" to "figma.com",
        "notion" to "notion.so",
        "amazon" to "aws.amazon.com",
        "aws" to "aws.amazon.com",
        "discord" to "discord.com",
        "apple" to "apple.com",
        "dropbox" to "dropbox.com",
        "slack" to "slack.com",
        "twitch" to "twitch.tv",
        "reddit" to "reddit.com",
        "openai" to "openai.com",
        "binance" to "binance.com",
    )

    internal fun domainFor(name: String, url: String?): String? {
        val host = url?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            runCatching {
                val normalized = if (raw.contains("://")) raw else "https://$raw"
                URL(normalized).host.lowercase(Locale.ROOT).removePrefix("www.")
            }.getOrNull()
        }
        if (!host.isNullOrBlank() && !isLocalHost(host)) return host
        val lowered = name.lowercase(Locale.ROOT)
        return knownDomains.firstOrNull { containsBrandToken(lowered, it.first) }?.second
    }

    private fun isLocalHost(host: String): Boolean {
        if (host == "localhost" || host.endsWith(".local") || !host.contains('.')) return true
        val octets = host.split('.').map { it.toIntOrNull() ?: return false }
        if (octets.size != 4 || octets.any { it !in 0..255 }) return false
        val (a, b) = octets
        return a == 127 || a == 10 || a == 0 || (a == 192 && b == 168) ||
            (a == 169 && b == 254) || (a == 172 && b in 16..31)
    }

    @Synchronized
    internal fun peek(domain: String): ImageBitmap? = cache[domain]

    @Synchronized
    internal fun clearForTests() {
        cache.clear()
        retryGate.clear()
    }

    internal suspend fun load(name: String, url: String?): ImageBitmap? {
        val domain = domainFor(name, url) ?: return null
        synchronized(this) {
            cache[domain]?.let { return it }
            if (!retryGate.allow(domain, clockMs())) return null
        }
        val fetched = withContext(Dispatchers.IO) { fetch(domain) }
        synchronized(this) {
            if (fetched != null) {
                cache[domain] = fetched
                retryGate.recordSuccess(domain)
            } else {
                retryGate.recordFailure(domain, clockMs())
            }
        }
        return fetched
    }

    private fun fetch(domain: String): ImageBitmap? {
        val connection = try {
            (URL("https://$domain/favicon.ico").openConnection() as HttpURLConnection).apply {
                connectTimeout = 2500
                readTimeout = 3000
                instanceFollowRedirects = true
                setRequestProperty("Accept", "image/*")
                setRequestProperty("User-Agent", "Aropass-BrandIcon/1.0")
            }
        } catch (_: Exception) {
            return null
        }
        return try {
            if (connection.responseCode !in 200..299) return null
            val bytes = connection.inputStream.use { input ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    total += read
                    if (total > BRAND_ICON_MAX_BYTES) return null
                    out.write(buffer, 0, read)
                }
                out.toByteArray()
            }
            decodeBounded(bytes)
        } catch (_: Exception) {
            null
        } finally {
            connection.disconnect()
        }
    }

    /**
     * Decode an untrusted favicon with strict bounds: first read only the
     * dimensions, reject invalid or oversized declarations, then downsample to
     * at most [BRAND_ICON_MAX_DECODED_EDGE] per edge. OOM is caught so a hostile
     * image falls back to the monogram instead of crashing the process.
     */
    private fun decodeBounded(bytes: ByteArray): ImageBitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        try {
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        } catch (_: Exception) {
            return null
        } catch (_: OutOfMemoryError) {
            return null
        }
        if (!isSupportedIconSize(bounds.outWidth, bounds.outHeight)) return null
        val options = BitmapFactory.Options().apply {
            inSampleSize = brandIconSampleSize(bounds.outWidth, bounds.outHeight)
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return try {
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, options)?.asImageBitmap()
        } catch (_: Exception) {
            null
        } catch (_: OutOfMemoryError) {
            null
        }
    }
}

/**
 * Circular brand badge. Tries the service's own favicon first; the monogram is
 * only a graceful offline fallback while/if that fetch cannot complete.
 */
@Composable
internal fun BrandIcon(
    name: String,
    url: String? = null,
    modifier: Modifier = Modifier,
    badgeSize: Dp = 38.dp,
) {
    val domain = remember(name, url) { BrandIconResolver.domainFor(name, url) }
    var bitmap by remember(domain) { mutableStateOf(domain?.let { BrandIconResolver.peek(it) }) }
    LaunchedEffect(domain) {
        if (domain != null) bitmap = BrandIconResolver.load(name, url)
    }
    Box(
        modifier = modifier
            .size(badgeSize)
            .clip(CircleShape)
            .background(MaterialTheme.colorScheme.primaryContainer),
        contentAlignment = Alignment.Center,
    ) {
        val icon = bitmap
        if (icon != null) {
            Image(
                bitmap = icon,
                contentDescription = null,
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .size(badgeSize * 0.62f)
                    .clip(RoundedCornerShape(5.dp)),
            )
        } else {
            Text(
                text = name.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "?",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
        }
    }
}
