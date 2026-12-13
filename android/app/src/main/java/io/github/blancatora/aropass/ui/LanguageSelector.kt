package io.github.blancatora.aropass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLanguage

@Composable
fun LanguageSelectorPills(
    selectedLanguage: AppLanguage,
    onSelectLanguage: (AppLanguage) -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        FilterChip(
            selected = selectedLanguage == AppLanguage.SYSTEM,
            onClick = { onSelectLanguage(AppLanguage.SYSTEM) },
            label = { Text(stringResource(R.string.lang_system)) },
        )
        FilterChip(
            selected = selectedLanguage == AppLanguage.ZH_CN,
            onClick = { onSelectLanguage(AppLanguage.ZH_CN) },
            label = { Text(stringResource(R.string.lang_zh_cn)) },
        )
        FilterChip(
            selected = selectedLanguage == AppLanguage.EN,
            onClick = { onSelectLanguage(AppLanguage.EN) },
            label = { Text(stringResource(R.string.lang_en)) },
        )
    }
}
