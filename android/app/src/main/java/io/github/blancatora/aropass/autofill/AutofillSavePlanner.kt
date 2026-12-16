package io.github.blancatora.aropass.autofill

import java.net.URI
import java.util.Locale
import uniffi.aropass_ffi.FfiVaultEntry
import uniffi.aropass_ffi.FfiVaultEntryInput

data class AutofillSavePlan(
    val isUpdate: Boolean,
    val input: FfiVaultEntryInput,
)

/**
 * Converts a completed Android autofill save into an entry update or insert.
 *
 * Existing entries for the same website + username are updated in place so
 * saving a rotated password does not create duplicates or lose notes,
 * folders, OTPs, attachments, or passkeys (the FFI upsert preserves the
 * latter two for an existing id).
 */
object AutofillSavePlanner {
    fun normalizeHost(raw: String?): String? {
        val value = raw?.trim().orEmpty()
        if (value.isEmpty()) return null
        val candidate = if (value.contains("://")) value else "https://$value"
        val host = runCatching { URI(candidate).host }.getOrNull()
            ?.trim()
            ?.trimEnd('.')
            ?.lowercase(Locale.ROOT)
            ?.removePrefix("www.")
        return host?.takeIf { it.isNotEmpty() }
    }

    fun plan(
        webDomain: String?,
        packageName: String?,
        existing: List<FfiVaultEntry>,
        username: String,
        password: String,
    ): AutofillSavePlan? {
        if (password.isEmpty()) return null
        val cleanUsername = username.trim()
        val host = normalizeHost(webDomain)
        val fallbackTitle = packageName?.trim().orEmpty().ifEmpty { "Aropass" }
        val url = host?.let { "https://$it" }.orEmpty()

        val match = host?.let { target ->
            existing.firstOrNull { entry ->
                normalizeHost(entry.url) == target &&
                    entry.username.trim().equals(cleanUsername, ignoreCase = true)
            }
        }

        val input = if (match != null) {
            FfiVaultEntryInput(
                id = match.id,
                title = match.title.ifBlank { host ?: fallbackTitle },
                username = cleanUsername,
                password = password,
                url = match.url?.takeIf { it.isNotBlank() } ?: url,
                notes = match.notes,
                otpauthUri = match.otpauthUri,
                folder = match.folder,
                favorite = match.favorite,
            )
        } else {
            FfiVaultEntryInput(
                id = null,
                title = host ?: fallbackTitle,
                username = cleanUsername,
                password = password,
                url = url,
                notes = "",
                otpauthUri = null,
                folder = "",
                favorite = false,
            )
        }
        return AutofillSavePlan(isUpdate = match != null, input = input)
    }
}
