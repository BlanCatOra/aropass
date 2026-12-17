package io.github.blancatora.aropass.ui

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

/**
 * Brand icons are resolved only from non-secret metadata: the entry's website
 * host and/or its issuer/service name (e.g. "GitHub", "Steam"). Passwords,
 * OTP secrets, usernames and notes are never read by this resolver.
 */
internal object BrandIconResolver {
    private val cache = HashMap<String, ImageBitmap?>()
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
                URL(normalized).host.lowercase().removePrefix("www.")
            }.getOrNull()
        }
        if (!host.isNullOrBlank() && !isLocalHost(host)) return host
        val lowered = name.lowercase()
        return knownDomains.firstOrNull { lowered.contains(it.first) }?.second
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
    private fun put(domain: String, icon: ImageBitmap?) {
        cache[domain] = icon
    }

    internal suspend fun load(name: String, url: String?): ImageBitmap? {
        val domain = domainFor(name, url) ?: return null
        synchronized(this) { if (cache.containsKey(domain)) return cache[domain] }
        val fetched = withContext(Dispatchers.IO) { fetch(domain) }
        put(domain, fetched)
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
                    if (total > 262144) return null
                    out.write(buffer, 0, read)
                }
                out.toByteArray()
            }
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size)?.asImageBitmap()
        } catch (_: Exception) {
            null
        } finally {
            connection.disconnect()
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
