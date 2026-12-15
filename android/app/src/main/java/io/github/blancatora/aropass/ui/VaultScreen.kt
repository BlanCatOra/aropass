package io.github.blancatora.aropass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.state.SharkMode
import io.github.blancatora.aropass.state.SharkStyle
import uniffi.aropass_ffi.FfiVaultEntry
import uniffi.aropass_ffi.FfiVaultEntryInput
import uniffi.aropass_ffi.FfiWatchtowerReport

@Composable
fun VaultScreen(
    entries: List<FfiVaultEntry>,
    watchtower: FfiWatchtowerReport?,
    cloudEnabled: Boolean,
    verifySeq: Long,
    verifiedRecently: Boolean,
    showHero: Boolean,
    sharkMode: SharkMode,
    sharkStyle: SharkStyle,
    onVerifyVault: () -> Unit,
    onOpenSecurity: () -> Unit,
    onUpsertEntry: (FfiVaultEntryInput) -> Unit,
    onDeleteEntry: (String) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var showAddDialog by remember { mutableStateOf(false) }
    val needsAttention = watchtower?.let {
        it.weakPasswords.isNotEmpty() || it.reusedPasswords.isNotEmpty() || it.missingTwoFactor.isNotEmpty()
    } ?: false

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 20.dp),
            contentPadding = PaddingValues(top = 4.dp, bottom = 184.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (showHero) {
                item {
                    VaultHeroCard(
                        itemCount = entries.size,
                        cloudEnabled = cloudEnabled,
                        needsAttention = needsAttention,
                        verifySeq = verifySeq,
                        verifiedRecently = verifiedRecently,
                        sharkMode = sharkMode,
                        sharkStyle = sharkStyle,
                        onVerify = onVerifyVault,
                        onReview = onOpenSecurity,
                    )
                }
            }

            if (entries.isEmpty()) {
                item {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(240.dp),
                    ) {
                        if (sharkMode == SharkMode.SOLO) {
                            SoloSharkCanvas(
                                hero = false,
                                verifySeq = verifySeq,
                                modifier = Modifier.matchParentSize(),
                                style = sharkStyle,
                            )
                        }
                        Surface(
                            modifier = Modifier.align(Alignment.Center),
                            color = MaterialTheme.colorScheme.surface.copy(
                                alpha = when (sharkMode) {
                                    SharkMode.OFF -> 0.90f
                                    SharkMode.SOLO -> 0.94f
                                    SharkMode.OCEAN -> 0.76f
                                },
                            ),
                            shape = MaterialTheme.shapes.extraLarge,
                        ) {
                            Column(
                                modifier = Modifier.padding(horizontal = 20.dp, vertical = 16.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Text(
                                    text = stringResource(R.string.vault_empty_title),
                                    style = MaterialTheme.typography.titleMedium,
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                Text(
                                    text = stringResource(R.string.vault_empty_hint),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }
                    }
                }
            }

            items(entries, key = { it.id }) { entry ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow.copy(
                        alpha = if (sharkMode == SharkMode.OCEAN) 0.88f else 1f,
                    ),
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = entry.title,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                if (entry.favorite) {
                                    Icon(
                                        imageVector = Icons.Rounded.Star,
                                        contentDescription = stringResource(R.string.cd_favorite),
                                        tint = MaterialTheme.colorScheme.secondary,
                                        modifier = Modifier.padding(start = 6.dp),
                                    )
                                }
                            }
                            if (entry.username.isNotEmpty()) {
                                Text(
                                    text = entry.username,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (!entry.url.isNullOrBlank()) {
                                Text(
                                    text = entry.url ?: "",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                        }
                        if (entry.password.isNotEmpty()) {
                            IconButton(
                                onClick = {
                                    clipboard.setText(AnnotatedString(entry.password))
                                },
                            ) {
                                Icon(
                                    Icons.Rounded.ContentCopy,
                                    contentDescription = stringResource(R.string.cd_copy_password),
                                )
                            }
                        }
                        IconButton(onClick = { onDeleteEntry(entry.id) }) {
                            Icon(
                                Icons.Rounded.Delete,
                                contentDescription = stringResource(R.string.cd_delete_item),
                            )
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = { showAddDialog = true },
            containerColor = MaterialTheme.colorScheme.primaryContainer.copy(
                alpha = if (sharkMode == SharkMode.OCEAN) 0.92f else 1f,
            ),
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            shape = MaterialTheme.shapes.large,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .navigationBarsPadding()
                .padding(end = 20.dp, bottom = 96.dp),
        ) {
            Icon(
                Icons.Rounded.Add,
                contentDescription = stringResource(R.string.cd_add_vault_item),
            )
        }
    }

    if (showAddDialog) {
        AddEntryDialog(
            onDismiss = { showAddDialog = false },
            onConfirm = { input ->
                onUpsertEntry(input)
                showAddDialog = false
            },
        )
    }
}

@Composable
private fun AddEntryDialog(
    onDismiss: () -> Unit,
    onConfirm: (FfiVaultEntryInput) -> Unit,
) {
    var title by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("") }
    var otpUri by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.dialog_new_entry_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text(stringResource(R.string.field_title_example)) },
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
                OutlinedTextField(
                    value = username,
                    onValueChange = { username = it },
                    label = { Text(stringResource(R.string.field_username_email)) },
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.field_password)) },
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text(stringResource(R.string.field_website_url)) },
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
                OutlinedTextField(
                    value = otpUri,
                    onValueChange = { otpUri = it },
                    label = { Text(stringResource(R.string.field_otp_uri_optional)) },
                    singleLine = true,
                    shape = MaterialTheme.shapes.small,
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = title.isNotBlank(),
                onClick = {
                    onConfirm(
                        FfiVaultEntryInput(
                            id = null,
                            title = title.trim(),
                            username = username.trim(),
                            password = password,
                            url = url.trim().ifEmpty { null },
                            notes = "",
                            otpauthUri = otpUri.trim().ifEmpty { null },
                            folder = null,
                            favorite = false,
                        ),
                    )
                },
            ) {
                Text(stringResource(R.string.action_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}
