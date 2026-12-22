package com.bitwarden.ui.platform.theme.color

import androidx.compose.material3.ColorScheme
import androidx.compose.ui.graphics.Color

/**
 * Exact Krotri Heather palette tokens derived from `ky-ui/src/tokens.css`.
 *
 * Light (`heather-light`) and dark (`heather-dark`) surfaces, inks, accents, lines, and
 * semantic status colors match the Krotri web suite so every screen meets WCAG AA contrast.
 */
internal object KrotriHeatherTokens {
    // Heather Light (ky-ui/src/tokens.css :root[data-theme="heather-light"])
    val lightBg: Color = Color(color = 0xFFF3F4F7)
    val lightPanel: Color = Color(color = 0xFFFFFFFF)
    val lightPanelHover: Color = Color(color = 0xFFEFEFF1)
    val lightSidebar: Color = Color(color = 0xFFE9EBF0)
    val lightInk: Color = Color(color = 0xFF4C5061)
    val lightInkStrong: Color = Color(color = 0xFF1B1E2B)
    val lightInkMuted: Color = Color(color = 0xFF5E6271)
    val lightAccent: Color = Color(color = 0xFF5B4482)
    val lightAccentSoft: Color = Color(color = 0xFFECE8F5)
    val lightAccentMid: Color = Color(color = 0xFFD5CBEB)
    val lightAccentBright: Color = Color(color = 0xFF8E75BF)
    val lightButtonText: Color = Color(color = 0xFFFFFFFF)
    val lightLine: Color = Color(color = 0xFFC8CBD6)
    val lightLineStrong: Color = Color(color = 0xFF838692)
    val lightDanger: Color = Color(color = 0xFFA8174E)
    val lightDangerSoft: Color = Color(color = 0xFFF5E3EA)
    val lightDangerBorder: Color = Color(color = 0xFFE4B6C7)
    val lightSuccess: Color = Color(color = 0xFF267442)
    val lightSuccessSoft: Color = Color(color = 0xFFE5EEE8)
    val lightSuccessBorder: Color = Color(color = 0xFFB9D5C3)
    val lightWarning: Color = Color(color = 0xFF7A5F00)
    val lightWarningSoft: Color = Color(color = 0xFFEFECE0)
    val lightWarningBorder: Color = Color(color = 0xFFD5CBA3)
    val lightPrimaryBadgeBorder: Color = Color(color = 0xFFC8BFE0)

    // Heather Dark (ky-ui/src/tokens.css :root[data-theme="heather-dark"])
    val darkBg: Color = Color(color = 0xFF1E212B)
    val darkPanel: Color = Color(color = 0xFF282C38)
    val darkPanelHover: Color = Color(color = 0xFF363A46)
    val darkSidebar: Color = Color(color = 0xFF232632)
    val darkInk: Color = Color(color = 0xFFBCC1D4)
    val darkInkStrong: Color = Color(color = 0xFFEFF1F7)
    val darkInkMuted: Color = Color(color = 0xFFADB2C4)
    val darkAccent: Color = Color(color = 0xFFBAA6E3)
    val darkAccentSoft: Color = Color(color = 0xFF35314A)
    val darkAccentMid: Color = Color(color = 0xFF4A4366)
    val darkAccentBright: Color = Color(color = 0xFFD5C6F2)
    val darkButtonText: Color = Color(color = 0xFF1E212B)
    val darkLine: Color = Color(color = 0xFF43485C)
    val darkLineStrong: Color = Color(color = 0xFF888C9A)
    val darkDanger: Color = Color(color = 0xFFFF8FB1)
    val darkDangerSoft: Color = Color(color = 0xFF423847)
    val darkDangerBorder: Color = Color(color = 0xFF7B5063)
    val darkSuccess: Color = Color(color = 0xFF86EFAC)
    val darkSuccessSoft: Color = Color(color = 0xFF334346)
    val darkSuccessBorder: Color = Color(color = 0xFF4A7A63)
    val darkWarning: Color = Color(color = 0xFFFFD25E)
    val darkWarningSoft: Color = Color(color = 0xFF42403D)
    val darkWarningBorder: Color = Color(color = 0xFF7A6A42)
    val darkPrimaryBadgeBorder: Color = Color(color = 0xFF5E5580)
}

/**
 * The Krotri Heather [BitwardenColorScheme] for light mode.
 */
val krotriLightColorScheme: BitwardenColorScheme = BitwardenColorScheme(
    isDarkTheme = false,
    isDynamicTheme = false,
    text = BitwardenColorScheme.TextColors(
        primary = KrotriHeatherTokens.lightInkStrong,
        secondary = KrotriHeatherTokens.lightInk,
        interaction = KrotriHeatherTokens.lightAccent,
        reversed = KrotriHeatherTokens.lightButtonText,
        codePink = KrotriHeatherTokens.lightDanger,
        codeBlue = KrotriHeatherTokens.lightAccent,
    ),
    background = BitwardenColorScheme.BackgroundColors(
        primary = KrotriHeatherTokens.lightBg,
        secondary = KrotriHeatherTokens.lightPanel,
        tertiary = KrotriHeatherTokens.lightAccentSoft,
        alert = KrotriHeatherTokens.lightInkStrong,
        scrim = KrotriHeatherTokens.lightInkStrong.copy(alpha = 0.4f),
        pressed = KrotriHeatherTokens.lightInkStrong,
    ),
    stroke = BitwardenColorScheme.StrokeColors(
        divider = KrotriHeatherTokens.lightLine,
        border = KrotriHeatherTokens.lightAccent,
        segmentedNav = KrotriHeatherTokens.lightAccentSoft,
    ),
    icon = BitwardenColorScheme.IconColors(
        primary = KrotriHeatherTokens.lightInk,
        secondary = KrotriHeatherTokens.lightAccent,
        reversed = KrotriHeatherTokens.lightButtonText,
        badgeBackground = KrotriHeatherTokens.lightDanger,
        badgeForeground = KrotriHeatherTokens.lightButtonText,
    ),
    filledButton = BitwardenColorScheme.FilledButtonColors(
        background = KrotriHeatherTokens.lightAccent,
        backgroundDisabled = KrotriHeatherTokens.lightSidebar,
        backgroundReversed = KrotriHeatherTokens.lightPanel,
        foreground = KrotriHeatherTokens.lightButtonText,
        foregroundDisabled = KrotriHeatherTokens.lightInkMuted,
        foregroundReversed = KrotriHeatherTokens.lightAccent,
    ),
    outlineButton = BitwardenColorScheme.OutlineButtonColors(
        border = KrotriHeatherTokens.lightAccent,
        borderDisabled = KrotriHeatherTokens.lightLine,
        borderReversed = KrotriHeatherTokens.lightButtonText,
        foreground = KrotriHeatherTokens.lightAccent,
        foregroundDisabled = KrotriHeatherTokens.lightInkMuted,
        foregroundReversed = KrotriHeatherTokens.lightButtonText,
    ),
    toggleButton = BitwardenColorScheme.ToggleButtonColors(
        backgroundOn = KrotriHeatherTokens.lightAccent,
        backgroundOff = KrotriHeatherTokens.lightLineStrong,
        switch = KrotriHeatherTokens.lightPanel,
    ),
    sliderButton = BitwardenColorScheme.SliderButtonColors(
        knobBackground = KrotriHeatherTokens.lightAccent,
        knobLabel = KrotriHeatherTokens.lightButtonText,
        filled = KrotriHeatherTokens.lightAccent,
        unfilled = KrotriHeatherTokens.lightLine,
    ),
    status = BitwardenColorScheme.StatusColors(
        strong = KrotriHeatherTokens.lightSuccess,
        good = KrotriHeatherTokens.lightAccent,
        weak1 = KrotriHeatherTokens.lightDanger,
        weak2 = KrotriHeatherTokens.lightWarning,
        error = KrotriHeatherTokens.lightDanger,
    ),
    statusBadge = BitwardenColorScheme.StatusBadgeColors(
        success = BitwardenColorScheme.StatusBadgeVariantColors(
            border = KrotriHeatherTokens.lightSuccessBorder,
            background = KrotriHeatherTokens.lightSuccessSoft,
            text = KrotriHeatherTokens.lightSuccess,
        ),
        error = BitwardenColorScheme.StatusBadgeVariantColors(
            border = KrotriHeatherTokens.lightDangerBorder,
            background = KrotriHeatherTokens.lightDangerSoft,
            text = KrotriHeatherTokens.lightDanger,
        ),
        warning = BitwardenColorScheme.StatusBadgeVariantColors(
            border = KrotriHeatherTokens.lightWarningBorder,
            background = KrotriHeatherTokens.lightWarningSoft,
            text = KrotriHeatherTokens.lightWarning,
        ),
        primary = BitwardenColorScheme.StatusBadgeVariantColors(
            border = KrotriHeatherTokens.lightPrimaryBadgeBorder,
            background = KrotriHeatherTokens.lightAccentSoft,
            text = KrotriHeatherTokens.lightAccent,
        ),
    ),
    illustration = BitwardenColorScheme.IllustrationColors(
        stroke = KrotriHeatherTokens.lightAccent,
        fillPrimary = KrotriHeatherTokens.lightAccentSoft,
        fillSecondary = KrotriHeatherTokens.lightAccentMid,
        fillTertiary = KrotriHeatherTokens.lightPanel,
        fillAccent = KrotriHeatherTokens.lightAccentBright,
        logo = KrotriHeatherTokens.lightInkStrong,
    ),
)

/**
 * The Krotri Heather [BitwardenColorScheme] for dark mode.
 */
val krotriDarkColorScheme: BitwardenColorScheme = BitwardenColorScheme(
    isDarkTheme = true,
    isDynamicTheme = false,
    text = BitwardenColorScheme.TextColors(
        primary = KrotriHeatherTokens.darkInkStrong,
        secondary = KrotriHeatherTokens.darkInk,
        interaction = KrotriHeatherTokens.darkAccent,
        reversed = KrotriHeatherTokens.darkButtonText,
        codePink = KrotriHeatherTokens.darkDanger,
        codeBlue = KrotriHeatherTokens.darkAccent,
    ),
    background = BitwardenColorScheme.BackgroundColors(
        primary = KrotriHeatherTokens.darkBg,
        secondary = KrotriHeatherTokens.darkPanel,
        tertiary = KrotriHeatherTokens.darkAccentSoft,
        alert = KrotriHeatherTokens.darkInkStrong,
        scrim = Color.Black.copy(alpha = 0.5f),
        pressed = KrotriHeatherTokens.darkInk,
    ),
    stroke = BitwardenColorScheme.StrokeColors(
        divider = KrotriHeatherTokens.darkLine,
        border = KrotriHeatherTokens.darkAccent,
        segmentedNav = KrotriHeatherTokens.darkLine,
    ),
    icon = BitwardenColorScheme.IconColors(
        primary = KrotriHeatherTokens.darkInk,
        secondary = KrotriHeatherTokens.darkAccent,
        reversed = KrotriHeatherTokens.darkButtonText,
        badgeBackground = KrotriHeatherTokens.darkDanger,
        badgeForeground = KrotriHeatherTokens.darkButtonText,
    ),
    filledButton = BitwardenColorScheme.FilledButtonColors(
        background = KrotriHeatherTokens.darkAccent,
        backgroundDisabled = KrotriHeatherTokens.darkPanelHover,
        backgroundReversed = KrotriHeatherTokens.darkPanel,
        foreground = KrotriHeatherTokens.darkButtonText,
        foregroundDisabled = KrotriHeatherTokens.darkLineStrong,
        foregroundReversed = KrotriHeatherTokens.darkAccent,
    ),
    outlineButton = BitwardenColorScheme.OutlineButtonColors(
        border = KrotriHeatherTokens.darkAccent,
        borderDisabled = KrotriHeatherTokens.darkLine,
        borderReversed = KrotriHeatherTokens.darkButtonText,
        foreground = KrotriHeatherTokens.darkAccent,
        foregroundDisabled = KrotriHeatherTokens.darkLineStrong,
        foregroundReversed = KrotriHeatherTokens.darkButtonText,
    ),
    toggleButton = BitwardenColorScheme.ToggleButtonColors(
        backgroundOn = KrotriHeatherTokens.darkAccent,
        backgroundOff = KrotriHeatherTokens.darkLine,
        switch = KrotriHeatherTokens.darkInkStrong,
    ),
    sliderButton = BitwardenColorScheme.SliderButtonColors(
        knobBackground = KrotriHeatherTokens.darkAccent,
        knobLabel = KrotriHeatherTokens.darkButtonText,
        filled = KrotriHeatherTokens.darkAccent,
        unfilled = KrotriHeatherTokens.darkLine,
    ),
    status = BitwardenColorScheme.StatusColors(
        strong = KrotriHeatherTokens.darkSuccess,
        good = KrotriHeatherTokens.darkAccent,
        weak1 = KrotriHeatherTokens.darkDanger,
        weak2 = KrotriHeatherTokens.darkWarning,
        error = KrotriHeatherTokens.darkDanger,
    ),
    statusBadge = BitwardenColorScheme.StatusBadgeColors(
        success = BitwardenColorScheme.StatusBadgeVariantColors(
            border = KrotriHeatherTokens.darkSuccessBorder,
            background = KrotriHeatherTokens.darkSuccessSoft,
            text = KrotriHeatherTokens.darkSuccess,
        ),
        error = BitwardenColorScheme.StatusBadgeVariantColors(
            border = KrotriHeatherTokens.darkDangerBorder,
            background = KrotriHeatherTokens.darkDangerSoft,
            text = KrotriHeatherTokens.darkDanger,
        ),
        warning = BitwardenColorScheme.StatusBadgeVariantColors(
            border = KrotriHeatherTokens.darkWarningBorder,
            background = KrotriHeatherTokens.darkWarningSoft,
            text = KrotriHeatherTokens.darkWarning,
        ),
        primary = BitwardenColorScheme.StatusBadgeVariantColors(
            border = KrotriHeatherTokens.darkPrimaryBadgeBorder,
            background = KrotriHeatherTokens.darkAccentSoft,
            text = KrotriHeatherTokens.darkAccent,
        ),
    ),
    illustration = BitwardenColorScheme.IllustrationColors(
        stroke = KrotriHeatherTokens.darkAccent,
        fillPrimary = KrotriHeatherTokens.darkAccentSoft,
        fillSecondary = KrotriHeatherTokens.darkAccentMid,
        fillTertiary = KrotriHeatherTokens.darkPanel,
        fillAccent = KrotriHeatherTokens.darkAccentBright,
        logo = KrotriHeatherTokens.darkInkStrong,
    ),
)

/**
 * Derives a complete Material 3 [ColorScheme] aligned with Krotri Heather tokens so stock
 * Material components (menus, selection highlights, dialogs, sheets) match the Krotri palette.
 */
internal fun BitwardenColorScheme.toKrotriMaterialColorScheme(
    defaultColorScheme: ColorScheme,
): ColorScheme = defaultColorScheme.copy(
    primary = this.filledButton.background,
    onPrimary = this.filledButton.foreground,
    primaryContainer = this.background.tertiary,
    onPrimaryContainer = this.text.primary,
    secondary = this.text.interaction,
    onSecondary = this.filledButton.foreground,
    secondaryContainer = this.background.tertiary,
    onSecondaryContainer = this.text.primary,
    background = this.background.primary,
    onBackground = this.text.primary,
    surface = this.background.secondary,
    onSurface = this.text.primary,
    surfaceVariant = this.background.primary,
    onSurfaceVariant = this.text.secondary,
    surfaceContainerLowest = this.background.primary,
    surfaceContainerLow = this.background.secondary,
    surfaceContainer = this.background.secondary,
    surfaceContainerHigh = this.background.secondary,
    surfaceContainerHighest = this.background.tertiary,
    outline = this.stroke.divider,
    outlineVariant = this.stroke.divider,
    error = this.status.error,
    onError = this.filledButton.foreground,
    inverseSurface = this.background.alert,
    inverseOnSurface = this.text.reversed,
)
