package io.github.blancatora.aropass.autofill

class OtpMemoryCache(
    private val ttlMs: Long = 120_000L,
    private val redactionWindowMs: Long = 300_000L,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    private data class Entry(
        val code: String,
        val sourceLabel: String,
        val createdAtMs: Long,
    )

    private var current: Entry? = null
    private var lastRedactedAtMs: Long? = null

    @Synchronized
    fun put(code: String, sourceLabel: String) {
        if (code.isBlank()) return
        current = Entry(
            code = code.trim(),
            sourceLabel = sourceLabel.ifBlank { "Notification" },
            createdAtMs = clockMs(),
        )
    }

    @Synchronized
    fun peek(): CachedOtpSnapshot? {
        val entry = current ?: return null
        val elapsed = clockMs() - entry.createdAtMs
        if (elapsed < 0L || elapsed >= ttlMs) {
            current = null
            return null
        }
        val remainingSec = ((ttlMs - elapsed + 999L) / 1000L).coerceAtLeast(1L)
        return CachedOtpSnapshot(
            code = entry.code,
            sourceLabel = entry.sourceLabel,
            remainingSeconds = remainingSec,
        )
    }

    @Synchronized
    fun consume(): CachedOtpSnapshot? {
        val snapshot = peek() ?: return null
        current = null
        return snapshot
    }

    @Synchronized
    fun markRedacted() {
        lastRedactedAtMs = clockMs()
    }

    @Synchronized
    fun wasRedactedRecently(): Boolean {
        val ts = lastRedactedAtMs ?: return false
        val elapsed = clockMs() - ts
        if (elapsed < 0L || elapsed >= redactionWindowMs) {
            lastRedactedAtMs = null
            return false
        }
        return true
    }

    @Synchronized
    fun clear() {
        current = null
        lastRedactedAtMs = null
    }
}
