package io.github.blancatora.aropass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import uniffi.aropass_ffi.FfiGeneratedSecret
import uniffi.aropass_ffi.FfiWatchtowerReport
import kotlin.math.roundToInt

@Composable
fun SecurityScreen(
    watchtower: FfiWatchtowerReport?,
    generatedSecret: FfiGeneratedSecret?,
    onRefreshWatchtower: () -> Unit,
    onGeneratePassword: (Int, Boolean, Boolean, Boolean, Boolean, Boolean) -> Unit,
    onGeneratePassphrase: (Int, Boolean, Boolean) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var passphraseMode by remember { mutableStateOf(false) }
    var length by remember { mutableIntStateOf(20) }
    var wordCount by remember { mutableIntStateOf(4) }
    var upper by remember { mutableStateOf(true) }
    var lower by remember { mutableStateOf(true) }
    var digits by remember { mutableStateOf(true) }
    var symbols by remember { mutableStateOf(true) }
    var excludeAmbiguous by remember { mutableStateOf(true) }
    var capitalize by remember { mutableStateOf(true) }
    var includeNumber by remember { mutableStateOf(true) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Spacer(modifier = Modifier.height(4.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text(
                        text = "Watchtower",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "Runs strictly offline on your decrypted vault.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(onClick = onRefreshWatchtower) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Refresh Audit")
                }
            }
        }

        item {
            val weakCount = watchtower?.weakPasswords?.size ?: 0
            val reusedCount = watchtower?.reusedPasswords?.sumOf { it.entryIds.size } ?: 0
            val no2faCount = watchtower?.missingTwoFactor?.size ?: 0
            val scanned = watchtower?.scannedEntries?.toInt() ?: 0

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                MetricTile("Weak", weakCount, Modifier.weight(1f))
                MetricTile("Reused", reusedCount, Modifier.weight(1f))
                MetricTile("No 2FA", no2faCount, Modifier.weight(1f))
                MetricTile("Scanned", scanned, Modifier.weight(1f))
            }
        }

        if (watchtower != null && watchtower.weakPasswords.isNotEmpty()) {
            item {
                Text(
                    text = "Weak Passwords",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            items(watchtower.weakPasswords, key = { "weak_${it.entryId}" }) { finding ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(finding.title, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = finding.reasons.joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
        }

        if (watchtower != null && watchtower.reusedPasswords.isNotEmpty()) {
            item {
                Text(
                    text = "Reused Passwords",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            items(watchtower.reusedPasswords.indices.toList(), key = { "reused_$it" }) { idx ->
                val group = watchtower.reusedPasswords[idx]
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Text(
                            text = "${group.titles.size} entries share the same password",
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.error,
                        )
                        Text(
                            text = group.titles.joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        if (watchtower != null && watchtower.missingTwoFactor.isNotEmpty()) {
            item {
                Text(
                    text = "Missing Two-Factor",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            items(watchtower.missingTwoFactor.take(6), key = { "no2fa_${it.entryId}" }) { finding ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(finding.title, fontWeight = FontWeight.Medium)
                        Text(
                            text = "No 2FA",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Secret Generator",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = !passphraseMode,
                            onClick = { passphraseMode = false },
                            label = { Text("Password") },
                        )
                        FilterChip(
                            selected = passphraseMode,
                            onClick = { passphraseMode = true },
                            label = { Text("Passphrase") },
                        )
                    }

                    if (!passphraseMode) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Length: $length")
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(onClick = { length = (length - 2).coerceAtLeast(8) }) {
                                    Text("-")
                                }
                                OutlinedButton(onClick = { length = (length + 2).coerceAtMost(64) }) {
                                    Text("+")
                                }
                            }
                        }
                        GeneratorToggle("Uppercase (A-Z)", upper) { upper = it }
                        GeneratorToggle("Lowercase (a-z)", lower) { lower = it }
                        GeneratorToggle("Digits (0-9)", digits) { digits = it }
                        GeneratorToggle("Symbols (!@#...)", symbols) { symbols = it }
                        GeneratorToggle("Exclude look-alikes", excludeAmbiguous) { excludeAmbiguous = it }
                    } else {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Words: $wordCount")
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(onClick = { wordCount = (wordCount - 1).coerceAtLeast(3) }) {
                                    Text("-")
                                }
                                OutlinedButton(onClick = { wordCount = (wordCount + 1).coerceAtMost(10) }) {
                                    Text("+")
                                }
                            }
                        }
                        GeneratorToggle("Capitalize words", capitalize) { capitalize = it }
                        GeneratorToggle("Include number", includeNumber) { includeNumber = it }
                    }

                    Button(
                        onClick = {
                            if (passphraseMode) {
                                onGeneratePassphrase(wordCount, capitalize, includeNumber)
                            } else {
                                onGeneratePassword(length, upper, lower, digits, symbols, excludeAmbiguous)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (passphraseMode) "Generate Passphrase" else "Generate Password")
                    }

                    if (generatedSecret != null) {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = generatedSecret.value,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = "Estimated entropy: ${generatedSecret.entropyBits.roundToInt()} bits",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        clipboard.setText(AnnotatedString(generatedSecret.value))
                                    },
                                ) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy generated secret")
                                }
                            }
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

@Composable
private fun MetricTile(label: String, value: Int, modifier: Modifier = Modifier) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = modifier,
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = value.toString(),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary,
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun GeneratorToggle(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text = label, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
