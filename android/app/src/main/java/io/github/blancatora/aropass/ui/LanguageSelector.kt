package io.github.blancatora.aropass.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.github.blancatora.aropass.R
import io.github.blancatora.aropass.i18n.AppLanguage

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LanguageSelectorPills(
    selectedLanguage: AppLanguage,
    onSelectLanguage: (AppLanguage) -> Unit,
    modifier: Modifier = Modifier,
) {
    FlowRow(
        modifier = modifier,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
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
        FilterChip(
            selected = selectedLanguage == AppLanguage.JA,
            onClick = { onSelectLanguage(AppLanguage.JA) },
            label = { Text(stringResource(R.string.lang_ja)) },
        )
        FilterChip(
            selected = selectedLanguage == AppLanguage.KO,
            onClick = { onSelectLanguage(AppLanguage.KO) },
            label = { Text(stringResource(R.string.lang_ko)) },
        )
        FilterChip(
            selected = selectedLanguage == AppLanguage.ES,
            onClick = { onSelectLanguage(AppLanguage.ES) },
            label = { Text(stringResource(R.string.lang_es)) },
        )
        FilterChip(
            selected = selectedLanguage == AppLanguage.FR,
            onClick = { onSelectLanguage(AppLanguage.FR) },
            label = { Text(stringResource(R.string.lang_fr)) },
        )
    }
}