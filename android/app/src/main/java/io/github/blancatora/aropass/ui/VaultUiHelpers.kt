package io.github.blancatora.aropass.ui

import uniffi.aropass_ffi.FfiVaultEntry
import java.util.Locale

const val MAX_ANDROID_ATTACHMENT_BYTES: Long = 10L * 1024L * 1024L

fun filterVaultEntries(entries: List<FfiVaultEntry>, query: String, selectedFolder: String?): List<FfiVaultEntry> {
    val needle = query.trim()
    return entries.filter { entry ->
        val folderMatches = when {
            selectedFolder == null -> true
            selectedFolder.isEmpty() -> entry.folder.isNullOrBlank()
            else -> entry.folder?.trim() == selectedFolder.trim()
        }
        val queryMatches = needle.isEmpty() || listOfNotNull(entry.title, entry.username, entry.url, entry.notes, entry.folder)
            .any { it.contains(needle, ignoreCase = true) }
        folderMatches && queryMatches
    }
}

fun hasUnfiledEntries(entries: List<FfiVaultEntry>): Boolean = entries.any { it.folder.isNullOrBlank() }

fun formatAttachmentSize(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1_048_576 -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.1f MB", bytes / 1_048_576.0)
}

fun formatOtpCodeDisplay(code: String, isSteam: Boolean): String = when {
    isSteam -> code
    code.length == 6 -> "${code.take(3)} ${code.drop(3)}"
    code.length == 8 -> "${code.take(4)} ${code.drop(4)}"
    else -> code
}

fun guessMimeType(filename: String): String = when (filename.substringAfterLast('.', "").lowercase(Locale.ROOT)) {
    "png" -> "image/png"
    "jpg", "jpeg" -> "image/jpeg"
    "pdf" -> "application/pdf"
    "txt" -> "text/plain"
    "md" -> "text/markdown"
    "csv" -> "text/csv"
    "json" -> "application/json"
    "xml" -> "application/xml"
    else -> "application/octet-stream"
}

fun evaluateMasterPasswordStrength(password: String): Int {
    if (password.isEmpty()) return 0
    if (password.length < 8) return 1
    val classes = listOf(password.any(Char::isLowerCase), password.any(Char::isUpperCase), password.any(Char::isDigit), password.any { !it.isLetterOrDigit() }).count { it }
    return if (password.length >= 12 && classes >= 2) 3 else 2
}
