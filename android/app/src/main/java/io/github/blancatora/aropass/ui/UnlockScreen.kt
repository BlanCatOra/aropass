package io.github.blancatora.aropass.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLanguage

@Composable
fun UnlockScreen(
    vaultExists: Boolean,
    busy: Boolean,
    biometricReady: Boolean,
    errorMessage: String?,
    selectedLanguage: AppLanguage,
    onSelectLanguage: (AppLanguage) -> Unit,
    onCreateVault: (String) -> Unit,
    onUnlock: (String) -> Unit,
    onBiometricUnlock: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var showConfirmPassword by remember { mutableStateOf(false) }
    var languageMenuOpen by remember { mutableStateOf(false) }

    val strengthLevel = if (!vaultExists) evaluateMasterPasswordStrength(password) else 0
    val hasMismatch = !vaultExists && confirmPassword.isNotEmpty() && password != confirmPassword

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .imePadding(),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
            Column(
                modifier = Modifier
                    .weight(1f, fill = false)
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp, vertical = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                Box(
                    modifier = Modifier
                        .size(72.dp)
                        .background(
                            color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.45f),
                            shape = CircleShape,
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    Box(
                        modifier = Modifier
                            .size(56.dp)
                            .background(
                                color = MaterialTheme.colorScheme.primaryContainer,
                                shape = RoundedCornerShape(16.dp),
                            ),
                        contentAlignment = Alignment.Center,
                    ) {
                        // The real Aropass shield artwork in warm vermilion ink.
                        Icon(
                            painter = painterResource(R.drawable.ic_brand_shield_mono),
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.tertiary,
                            modifier = Modifier.size(34.dp),
                        )
                    }
                }
                Spacer(modifier = Modifier.height(14.dp))
                Text(
                    text = stringResource(R.string.app_name),
                    style = MaterialTheme.typography.headlineMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(modifier = Modifier.height(22.dp))

                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(20.dp)) {
                        OutlinedTextField(
                            value = password,
                            onValueChange = { password = it },
                            label = { Text(stringResource(R.string.master_password_label)) },
                            singleLine = true,
                            shape = MaterialTheme.shapes.small,
                            visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = {
                                IconButton(onClick = { showPassword = !showPassword }) {
                                    Icon(
                                        imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                        contentDescription = stringResource(R.string.cd_toggle_password),
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )

                        if (!vaultExists) {
                            if (password.isNotEmpty()) {
                                Spacer(modifier = Modifier.height(8.dp))
                                val (strengthTextRes, strengthFraction, strengthColor) = when (strengthLevel) {
                                    1 -> Triple(R.string.pw_strength_short, 0.33f, MaterialTheme.colorScheme.error)
                                    2 -> Triple(R.string.pw_strength_fair, 0.66f, MaterialTheme.colorScheme.tertiary)
                                    else -> Triple(R.string.pw_strength_strong, 1.0f, MaterialTheme.colorScheme.primary)
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    LinearProgressIndicator(
                                        progress = { strengthFraction },
                                        color = strengthColor,
                                        trackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                        modifier = Modifier.weight(1f),
                                    )
                                    Text(
                                        text = stringResource(strengthTextRes),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = strengthColor,
                                    )
                                }
                            }
                            Spacer(modifier = Modifier.height(12.dp))
                            OutlinedTextField(
                                value = confirmPassword,
                                onValueChange = { confirmPassword = it },
                                label = { Text(stringResource(R.string.confirm_master_password_label)) },
                                singleLine = true,
                                shape = MaterialTheme.shapes.small,
                                visualTransformation = if (showConfirmPassword) VisualTransformation.None else PasswordVisualTransformation(),
                                trailingIcon = {
                                    IconButton(onClick = { showConfirmPassword = !showConfirmPassword }) {
                                        Icon(
                                            imageVector = if (showConfirmPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                            contentDescription = stringResource(R.string.cd_toggle_password),
                                        )
                                    }
                                },
                                isError = hasMismatch,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            if (hasMismatch) {
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = stringResource(R.string.pw_mismatch_hint),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                        }

                        if (!errorMessage.isNullOrBlank()) {
                            Spacer(modifier = Modifier.height(12.dp))
                            Surface(
                                color = MaterialTheme.colorScheme.errorContainer,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = errorMessage,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                )
                            }
                        }

                        Spacer(modifier = Modifier.height(18.dp))

                        Button(
                            enabled = !busy && password.isNotEmpty() && (vaultExists || (password == confirmPassword && strengthLevel >= 2)),
                            onClick = {
                                val pw = password
                                password = ""
                                confirmPassword = ""
                                if (vaultExists) onUnlock(pw) else onCreateVault(pw)
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp),
                        ) {
                            Text(
                                stringResource(
                                    if (vaultExists) R.string.btn_unlock_vault else R.string.btn_create_vault,
                                ),
                            )
                        }

                        if (vaultExists && biometricReady) {
                            Spacer(modifier = Modifier.height(10.dp))
                            FilledTonalButton(
                                enabled = !busy,
                                onClick = onBiometricUnlock,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Fingerprint,
                                    contentDescription = null,
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(stringResource(R.string.btn_unlock_biometric))
                            }
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(64.dp))
            }

            Box(
                modifier = Modifier
                    .align(Alignment.BottomStart)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
            ) {
                TextButton(onClick = { languageMenuOpen = true }) {
                    Text(
                        "🌐  " + stringResource(languageLabelRes(selectedLanguage)),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                DropdownMenu(
                    expanded = languageMenuOpen,
                    onDismissRequest = { languageMenuOpen = false },
                ) {
                    AppLanguage.values().forEach { language ->
                        DropdownMenuItem(
                            text = {
                                Text(
                                    languageFlag(language) + "  " +
                                        stringResource(languageLabelRes(language)),
                                )
                            },
                            trailingIcon = if (language == selectedLanguage) {
                                { Text("✓", color = MaterialTheme.colorScheme.primary) }
                            } else {
                                null
                            },
                            onClick = {
                                languageMenuOpen = false
                                onSelectLanguage(language)
                            },
                        )
                    }
                }
            }
        }
    }
}

private fun languageLabelRes(language: AppLanguage): Int = when (language) {
    AppLanguage.SYSTEM -> R.string.lang_system
    AppLanguage.ZH_CN -> R.string.lang_zh_cn
    AppLanguage.EN -> R.string.lang_en
    AppLanguage.JA -> R.string.lang_ja
    AppLanguage.KO -> R.string.lang_ko
    AppLanguage.ES -> R.string.lang_es
    AppLanguage.FR -> R.string.lang_fr
}

private fun languageFlag(language: AppLanguage): String = when (language) {
    AppLanguage.SYSTEM -> "🌐"
    AppLanguage.ZH_CN -> "🇨🇳"
    AppLanguage.EN -> "🇬🇧"
    AppLanguage.JA -> "🇯🇵"
    AppLanguage.KO -> "🇰🇷"
    AppLanguage.ES -> "🇪🇸"
    AppLanguage.FR -> "🇫🇷"
}
