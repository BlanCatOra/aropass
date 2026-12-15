package io.github.blancatora.aropass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.theme.SecretMonoTextStyle
import io.github.blancatora.aropass.theme.TonalSectionCard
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
    onShowCopied: () -> Unit = {},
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
            .padding(horizontal = 20.dp),
        contentPadding = PaddingValues(top = 8.dp, bottom = 120.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.watchtower_title),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    HelpIconButton(
                        title = stringResource(R.string.help_watchtower_title),
                        body = stringResource(R.string.help_watchtower_body),
                    )
                }
                IconButton(onClick = onRefreshWatchtower) {
                    Icon(
                        Icons.Rounded.Refresh,
                        contentDescription = stringResource(R.string.cd_refresh_audit),
                    )
                }
            }
        }

        item {
            val weakCount = watchtower?.weakPasswords?.size ?: 0
            val reusedCount = watchtower?.reusedPasswords?.sumOf { it.entryIds.size } ?: 0
            val no2faCount = watchtower?.missingTwoFactor?.size ?: 0
            val scanned = watchtower?.scannedEntries?.toInt() ?: 0

            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    MetricTile(
                        label = stringResource(R.string.watchtower_metric_weak),
                        value = weakCount,
                        containerColor = if (weakCount > 0) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surfaceContainerLow,
                        contentColor = if (weakCount > 0) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f),
                    )
                    MetricTile(
                        label = stringResource(R.string.watchtower_metric_reused),
                        value = reusedCount,
                        containerColor = if (reusedCount > 0) MaterialTheme.colorScheme.tertiaryContainer else MaterialTheme.colorScheme.surfaceContainerLow,
                        contentColor = if (reusedCount > 0) MaterialTheme.colorScheme.onTertiaryContainer else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    MetricTile(
                        label = stringResource(R.string.watchtower_metric_no_2fa),
                        value = no2faCount,
                        containerColor = if (no2faCount > 0) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceContainerLow,
                        contentColor = if (no2faCount > 0) MaterialTheme.colorScheme.onSecondaryContainer else MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f),
                    )
                    MetricTile(
                        label = stringResource(R.string.metric_scanned),
                        value = scanned,
                        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                        contentColor = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f),
                    )
                }

                if (watchtower != null && watchtower.flaggedEntryCount == 0u && watchtower.scannedEntries > 0u) {
                    Surface(
                        color = MaterialTheme.colorScheme.primaryContainer,
                        shape = MaterialTheme.shapes.large,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Text(
                                text = stringResource(R.string.watchtower_all_clear),
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }
            }
        }

        if (watchtower != null && watchtower.weakPasswords.isNotEmpty()) {
            item {
                Text(
                    text = stringResource(R.string.section_weak_passwords),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            items(watchtower.weakPasswords, key = { "weak_${it.entryId}" }) { finding ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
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
                    text = stringResource(R.string.section_reused_passwords),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            itemsIndexed(watchtower.reusedPasswords, key = { idx, _ -> "reused_$idx" }) { _, group ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(
                            text = stringResource(R.string.reused_share_count, group.titles.size),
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
                    text = stringResource(R.string.section_missing_2fa),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            val visibleNo2fa = watchtower.missingTwoFactor.take(6)
            items(visibleNo2fa, key = { "no2fa_${it.entryId}" }) { finding ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(finding.title, fontWeight = FontWeight.Medium)
                        Text(
                            text = stringResource(R.string.badge_no_2fa),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
        }

        item {
            TonalSectionCard {
                Text(
                    text = stringResource(R.string.generator_title),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !passphraseMode,
                        onClick = { passphraseMode = false },
                        label = { Text(stringResource(R.string.gen_mode_password)) },
                    )
                    FilterChip(
                        selected = passphraseMode,
                        onClick = { passphraseMode = true },
                        label = { Text(stringResource(R.string.gen_mode_passphrase)) },
                    )
                }

                if (!passphraseMode) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(stringResource(R.string.gen_length_value, length))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FilledTonalButton(onClick = { length = (length - 2).coerceAtLeast(8) }) {
                                Text("-")
                            }
                            FilledTonalButton(onClick = { length = (length + 2).coerceAtMost(64) }) {
                                Text("+")
                            }
                        }
                    }
                    GeneratorToggle(stringResource(R.string.gen_uppercase), upper) { upper = it }
                    GeneratorToggle(stringResource(R.string.gen_lowercase), lower) { lower = it }
                    GeneratorToggle(stringResource(R.string.gen_digits), digits) { digits = it }
                    GeneratorToggle(stringResource(R.string.gen_symbols), symbols) { symbols = it }
                    GeneratorToggle(stringResource(R.string.gen_exclude_ambiguous), excludeAmbiguous) {
                        excludeAmbiguous = it
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(stringResource(R.string.gen_words_value, wordCount))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FilledTonalButton(onClick = { wordCount = (wordCount - 1).coerceAtLeast(3) }) {
                                Text("-")
                            }
                            FilledTonalButton(onClick = { wordCount = (wordCount + 1).coerceAtMost(10) }) {
                                Text("+")
                            }
                        }
                    }
                    GeneratorToggle(stringResource(R.string.gen_capitalize_words), capitalize) {
                        capitalize = it
                    }
                    GeneratorToggle(stringResource(R.string.gen_include_number), includeNumber) {
                        includeNumber = it
                    }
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
                    Text(
                        stringResource(
                            if (passphraseMode) R.string.btn_generate_passphrase else R.string.btn_generate_password,
                        ),
                    )
                }

                if (generatedSecret != null) {
                    val entropyRatio = (generatedSecret.entropyBits / 128.0).toFloat().coerceIn(0f, 1f)
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = generatedSecret.value,
                                        style = SecretMonoTextStyle,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Spacer(modifier = Modifier.height(2.dp))
                                    Text(
                                        text = stringResource(
                                            R.string.gen_entropy_bits,
                                            generatedSecret.entropyBits.roundToInt(),
                                        ),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        clipboard.setText(AnnotatedString(generatedSecret.value))
                                        onShowCopied()
                                    },
                                ) {
                                    Icon(
                                        Icons.Rounded.ContentCopy,
                                        contentDescription = stringResource(R.string.cd_copy_generated_secret),
                                    )
                                }
                            }
                            LinearProgressIndicator(
                                progress = { entropyRatio },
                                trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricTile(
    label: String,
    value: Int,
    containerColor: Color,
    contentColor: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        color = containerColor,
        shape = MaterialTheme.shapes.medium,
        modifier = modifier,
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = value.toString(),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = contentColor,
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
