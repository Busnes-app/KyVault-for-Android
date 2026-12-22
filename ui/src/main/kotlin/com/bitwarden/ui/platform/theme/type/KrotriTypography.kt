package com.bitwarden.ui.platform.theme.type

import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import com.bitwarden.ui.R

/**
 * Krotri's primary UI font family, backed by the Space Grotesk variable font (matching `ky-ui`).
 */
val krotriFontFamily: FontFamily = FontFamily(
    spaceGroteskVariableFont(weight = FontWeight.Normal),
    spaceGroteskVariableFont(weight = FontWeight.Medium),
    spaceGroteskVariableFont(weight = FontWeight.SemiBold),
    spaceGroteskVariableFont(weight = FontWeight.Bold),
)

/**
 * Krotri's monospace font family for secrets and verification codes, backed by IBM Plex Mono.
 */
val krotriMonoFontFamily: FontFamily = FontFamily(
    Font(resId = R.font.ibm_plex_mono_regular, weight = FontWeight.Normal),
    Font(resId = R.font.ibm_plex_mono_medium, weight = FontWeight.Medium),
    Font(resId = R.font.ibm_plex_mono_semibold, weight = FontWeight.SemiBold),
)

/**
 * The Krotri [BitwardenTypography], preserving the layout scale while using Space Grotesk and
 * IBM Plex Mono to match Krotri Vault web.
 */
val krotriTypography: BitwardenTypography = bitwardenTypography.copy(
    displayLarge = bitwardenTypography.displayLarge.copy(fontFamily = krotriFontFamily),
    displayMedium = bitwardenTypography.displayMedium.copy(fontFamily = krotriFontFamily),
    displaySmall = bitwardenTypography.displaySmall.copy(fontFamily = krotriFontFamily),
    headlineLarge = bitwardenTypography.headlineLarge.copy(fontFamily = krotriFontFamily),
    headlineMedium = bitwardenTypography.headlineMedium.copy(fontFamily = krotriFontFamily),
    headlineSmall = bitwardenTypography.headlineSmall.copy(fontFamily = krotriFontFamily),
    titleExtraLarge = bitwardenTypography.titleExtraLarge.copy(fontFamily = krotriFontFamily),
    titleLarge = bitwardenTypography.titleLarge.copy(fontFamily = krotriFontFamily),
    titleMedium = bitwardenTypography.titleMedium.copy(fontFamily = krotriFontFamily),
    titleSmall = bitwardenTypography.titleSmall.copy(fontFamily = krotriFontFamily),
    bodyLarge = bitwardenTypography.bodyLarge.copy(fontFamily = krotriFontFamily),
    bodyLargeEmphasis = bitwardenTypography.bodyLargeEmphasis.copy(fontFamily = krotriFontFamily),
    bodyMedium = bitwardenTypography.bodyMedium.copy(fontFamily = krotriFontFamily),
    bodyMediumEmphasis = bitwardenTypography.bodyMediumEmphasis.copy(fontFamily = krotriFontFamily),
    bodySmall = bitwardenTypography.bodySmall.copy(fontFamily = krotriFontFamily),
    labelLarge = bitwardenTypography.labelLarge.copy(fontFamily = krotriFontFamily),
    labelLargeEmphasis = bitwardenTypography.labelLargeEmphasis.copy(fontFamily = krotriFontFamily),
    labelLargeRegular = bitwardenTypography.labelLargeRegular.copy(fontFamily = krotriFontFamily),
    labelMedium = bitwardenTypography.labelMedium.copy(fontFamily = krotriFontFamily),
    labelSmall = bitwardenTypography.labelSmall.copy(fontFamily = krotriFontFamily),
    sensitiveInfoSmall = bitwardenTypography.sensitiveInfoSmall.copy(
        fontFamily = krotriMonoFontFamily,
    ),
    sensitiveInfoMedium = bitwardenTypography.sensitiveInfoMedium.copy(
        fontFamily = krotriMonoFontFamily,
    ),
    eyebrowMedium = bitwardenTypography.eyebrowMedium.copy(fontFamily = krotriFontFamily),
)

private fun spaceGroteskVariableFont(weight: FontWeight): Font =
    Font(
        resId = R.font.space_grotesk_variable,
        weight = weight,
        variationSettings = FontVariation.Settings(FontVariation.weight(weight.weight)),
    )
