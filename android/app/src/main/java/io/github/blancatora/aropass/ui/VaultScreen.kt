package io.github.blancatora.aropass.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AttachFile
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.state.SharkMode
import io.github.blancatora.aropass.state.SharkStyle
import uniffi.aropass_ffi.FfiPasskeyCredential
import uniffi.aropass_ffi.FfiVaultAttachment
import uniffi.aropass_ffi.FfiVaultEntry
import uniffi.aropass_ffi.FfiVaultEntryInput
import uniffi.aropass_ffi.FfiWatchtowerReport

@OptIn(ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
fun VaultScreen(
    allEntries: List<FfiVaultEntry>,
    entries: List<FfiVaultEntry>,
    folders: List<String>,
    selectedFolder: String?,
    unfiledExists: Boolean,
    selectedEntryId: String?,
    selectedEntryAttachments: List<FfiVaultAttachment>,
    selectedEntryPasskeys: List<FfiPasskeyCredential>,
    watchtower: FfiWatchtowerReport?,
    cloudEnabled: Boolean,
    verifySeq: Long,
    verifiedRecently: Boolean,
    showHero: Boolean,
    sharkMode: SharkMode,
    sharkStyle: SharkStyle,
    onVerifyVault: () -> Unit,
    onOpenSecurity: () -> Unit,
    onSelectFolder: (String?) -> Unit,
    onOpenEntryDetail: (String?) -> Unit,
    onUpsertEntry: (FfiVaultEntryInput) -> Unit,
    onToggleFavorite: (FfiVaultEntry) -> Unit,
    onDeleteEntry: (String) -> Unit,
    onGenerateInlinePassword: ((String) -> Unit) -> Unit,
    onAddAttachment: (String, String, String, ByteArray) -> Unit,
    onExportAttachment: (String, String, (String, String, ByteArray) -> Unit) -> Unit,
    onDeleteAttachment: (String, String) -> Unit,
    onAddPasskey: (String, String, String, String, String) -> Unit,
    onDeletePasskey: (String, String) -> Unit,
    onShowCopied: () -> Unit,
    onShowBanner: (String) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var showEditorDialog by remember { mutableStateOf(false) }
    var editingEntry by remember { mutableStateOf<FfiVaultEntry?>(null) }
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
                        itemCount = allEntries.size,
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

            if (folders.isNotEmpty()) {
                item {
                    LazyRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        contentPadding = PaddingValues(vertical = 2.dp),
                    ) {
                        item {
                            FilterChip(
                                selected = selectedFolder == null,
                                onClick = { onSelectFolder(null) },
                                label = { Text(stringResource(R.string.folder_all), maxLines = 1) },
                                colors = opaqueFolderChipColors(),
                            )
                        }
                        items(folders, key = { "folder_$it" }) { folderName ->
                            FilterChip(
                                selected = selectedFolder == folderName,
                                onClick = { onSelectFolder(folderName) },
                                label = { Text(folderName, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                                colors = opaqueFolderChipColors(),
                            )
                        }
                        if (unfiledExists) {
                            item {
                                FilterChip(
                                    selected = selectedFolder == "",
                                    onClick = { onSelectFolder("") },
                                    label = { Text(stringResource(R.string.folder_unfiled), maxLines = 1) },
                                    colors = opaqueFolderChipColors(),
                                )
                            }
                        }
                    }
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
                                    SharkMode.OCEAN -> 0.95f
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
                            }
                        }
                    }
                }
            }

            items(entries, key = { it.id }) { entry ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateItem()
                        .clickable { onOpenEntryDetail(entry.id) },
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Surface(
                            color = MaterialTheme.colorScheme.primaryContainer,
                            shape = CircleShape,
                            modifier = Modifier.size(40.dp),
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                val initial = entry.title.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "?"
                                Text(
                                    text = initial,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                        }
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = entry.title,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                                if (entry.favorite) {
                                    Icon(
                                        imageVector = Icons.Rounded.Star,
                                        contentDescription = stringResource(R.string.cd_favorite),
                                        tint = MaterialTheme.colorScheme.secondary,
                                        modifier = Modifier
                                            .padding(start = 6.dp)
                                            .size(16.dp),
                                    )
                                }
                            }
                            if (entry.username.isNotEmpty()) {
                                Text(
                                    text = entry.username,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            val hasMeta = !entry.folder.isNullOrBlank() ||
                                entry.hasOtp ||
                                entry.attachmentCount > 0u ||
                                entry.passkeyCount > 0u
                            if (hasMeta) {
                                Spacer(modifier = Modifier.height(6.dp))
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    if (!entry.folder.isNullOrBlank()) {
                                        MiniMetaChip(
                                            icon = Icons.Rounded.Folder,
                                            text = entry.folder ?: "",
                                        )
                                    }
                                    if (entry.hasOtp) {
                                        MiniMetaChip(
                                            icon = Icons.Rounded.VerifiedUser,
                                            text = "2FA",
                                        )
                                    }
                                    if (entry.attachmentCount > 0u) {
                                        MiniMetaChip(
                                            icon = Icons.Rounded.AttachFile,
                                            text = entry.attachmentCount.toString(),
                                        )
                                    }
                                    if (entry.passkeyCount > 0u) {
                                        MiniMetaChip(
                                            icon = Icons.Rounded.Key,
                                            text = entry.passkeyCount.toString(),
                                        )
                                    }
                                }
                            }
                        }
                        if (entry.password.isNotEmpty()) {
                            IconButton(
                                onClick = {
                                    clipboard.setText(AnnotatedString(entry.password))
                                    onShowCopied()
                                },
                            ) {
                                Icon(
                                    Icons.Rounded.ContentCopy,
                                    contentDescription = stringResource(R.string.cd_copy_password),
                                )
                            }
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = {
                editingEntry = null
                showEditorDialog = true
            },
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

    val detailEntry = selectedEntryId?.let { targetId ->
        allEntries.firstOrNull { it.id == targetId }
    }
    if (detailEntry != null) {
        EntryDetailSheet(
            entry = detailEntry,
            attachments = selectedEntryAttachments,
            passkeys = selectedEntryPasskeys,
            onDismiss = { onOpenEntryDetail(null) },
            onEdit = { entry ->
                editingEntry = entry
                showEditorDialog = true
            },
            onToggleFavorite = onToggleFavorite,
            onDeleteEntry = onDeleteEntry,
            onAddAttachment = onAddAttachment,
            onExportAttachment = onExportAttachment,
            onDeleteAttachment = onDeleteAttachment,
            onAddPasskey = onAddPasskey,
            onDeletePasskey = onDeletePasskey,
            onShowCopied = onShowCopied,
            onShowBanner = onShowBanner,
        )
    }

    if (showEditorDialog) {
        EntryEditorDialog(
            initialEntry = editingEntry,
            existingFolders = folders,
            onDismiss = { showEditorDialog = false },
            onGeneratePassword = onGenerateInlinePassword,
            onConfirm = { input ->
                onUpsertEntry(input)
                showEditorDialog = false
            },
        )
    }
}

@Composable
private fun opaqueFolderChipColors() = FilterChipDefaults.filterChipColors(
    containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
    labelColor = MaterialTheme.colorScheme.onSurface,
    selectedContainerColor = MaterialTheme.colorScheme.secondaryContainer,
    selectedLabelColor = MaterialTheme.colorScheme.onSecondaryContainer,
)

@Composable
private fun MiniMetaChip(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    text: String,
) {
    Surface(
        color = MaterialTheme.colorScheme.secondaryContainer,
        shape = MaterialTheme.shapes.extraLarge,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(11.dp),
                tint = MaterialTheme.colorScheme.onSecondaryContainer,
            )
            Text(
                text = text,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun EntryEditorDialog(
    initialEntry: FfiVaultEntry?,
    existingFolders: List<String>,
    onDismiss: () -> Unit,
    onGeneratePassword: ((String) -> Unit) -> Unit,
    onConfirm: (FfiVaultEntryInput) -> Unit,
) {
    var title by remember(initialEntry?.id) { mutableStateOf(initialEntry?.title ?: "") }
    var username by remember(initialEntry?.id) { mutableStateOf(initialEntry?.username ?: "") }
    var password by remember(initialEntry?.id) { mutableStateOf(initialEntry?.password ?: "") }
    var showPassword by remember(initialEntry?.id) { mutableStateOf(false) }
    var url by remember(initialEntry?.id) { mutableStateOf(initialEntry?.url ?: "") }
    var folder by remember(initialEntry?.id) { mutableStateOf(initialEntry?.folder ?: "") }
    var otpUri by remember(initialEntry?.id) { mutableStateOf(initialEntry?.otpauthUri ?: "") }
    var notes by remember(initialEntry?.id) { mutableStateOf(initialEntry?.notes ?: "") }
    var favorite by remember(initialEntry?.id) { mutableStateOf(initialEntry?.favorite ?: false) }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
                    .navigationBarsPadding()
                    .imePadding(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(64.dp)
                        .padding(horizontal = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    IconButton(onClick = onDismiss) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = stringResource(R.string.action_cancel),
                        )
                    }
                    Text(
                        text = stringResource(
                            if (initialEntry == null) R.string.dialog_new_entry_title else R.string.detail_edit,
                        ),
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        enabled = title.isNotBlank(),
                        onClick = {
                            onConfirm(
                                FfiVaultEntryInput(
                                    id = initialEntry?.id,
                                    title = title.trim(),
                                    username = username.trim(),
                                    password = password,
                                    url = url.trim().ifEmpty { null },
                                    notes = notes,
                                    otpauthUri = otpUri.trim().ifEmpty { null },
                                    folder = folder.trim().ifEmpty { null },
                                    favorite = favorite,
                                ),
                            )
                        },
                    ) {
                        Text(stringResource(R.string.action_save))
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = MaterialTheme.shapes.large,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedTextField(
                                value = title,
                                onValueChange = { title = it },
                                label = { Text(stringResource(R.string.field_title_example)) },
                                singleLine = true,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = username,
                                onValueChange = { username = it },
                                label = { Text(stringResource(R.string.field_username_email)) },
                                singleLine = true,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = password,
                                onValueChange = { password = it },
                                label = { Text(stringResource(R.string.field_password)) },
                                singleLine = true,
                                shape = MaterialTheme.shapes.small,
                                visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                                trailingIcon = {
                                    Row {
                                        IconButton(onClick = { showPassword = !showPassword }) {
                                            Icon(
                                                imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                contentDescription = stringResource(R.string.cd_toggle_password),
                                            )
                                        }
                                        IconButton(onClick = { onGeneratePassword { generated -> password = generated } }) {
                                            Icon(
                                                imageVector = Icons.Rounded.AutoAwesome,
                                                contentDescription = stringResource(R.string.cd_generate_password),
                                            )
                                        }
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = url,
                                onValueChange = { url = it },
                                label = { Text(stringResource(R.string.field_website_url)) },
                                singleLine = true,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }

                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = MaterialTheme.shapes.large,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedTextField(
                                value = folder,
                                onValueChange = { folder = it },
                                label = { Text(stringResource(R.string.field_folder_optional)) },
                                singleLine = true,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            if (existingFolders.isNotEmpty()) {
                                FlowRow(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    existingFolders.take(8).forEach { f ->
                                        FilterChip(
                                            selected = folder.trim() == f,
                                            onClick = { folder = if (folder.trim() == f) "" else f },
                                            label = { Text(f, maxLines = 1) },
                                        )
                                    }
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = stringResource(R.string.field_favorite),
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                                Switch(checked = favorite, onCheckedChange = { favorite = it })
                            }
                        }
                    }

                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        shape = MaterialTheme.shapes.large,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedTextField(
                                value = otpUri,
                                onValueChange = { otpUri = it },
                                label = { Text(stringResource(R.string.field_otp_uri_optional)) },
                                singleLine = true,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = notes,
                                onValueChange = { notes = it },
                                label = { Text(stringResource(R.string.field_notes_optional)) },
                                minLines = 3,
                                maxLines = 6,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
            }
        }
    }
}
