package com.bitwarden.ui.platform.components.toggle.color

import androidx.compose.material3.SwitchColors
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import com.bitwarden.ui.platform.theme.BitwardenTheme

private const val HIGH_LUMINANCE_THRESHOLD: Float = 0.4f

/**
 * Provides a default set of Bitwarden-styled colors for switches.
 */
@Composable
fun bitwardenSwitchColors(): SwitchColors {
    val colorScheme = BitwardenTheme.colorScheme
    val checkedThumbColor = if (
        colorScheme.isDarkTheme &&
        colorScheme.toggleButton.backgroundOn.luminance() > HIGH_LUMINANCE_THRESHOLD
    ) {
        colorScheme.filledButton.foreground
    } else {
        colorScheme.toggleButton.switch
    }
    return SwitchColors(
        checkedThumbColor = checkedThumbColor,
        checkedTrackColor = colorScheme.toggleButton.backgroundOn,
        checkedBorderColor = Color.Transparent,
        checkedIconColor = colorScheme.toggleButton.backgroundOn,
        uncheckedThumbColor = colorScheme.toggleButton.switch,
        uncheckedTrackColor = colorScheme.toggleButton.backgroundOff,
        uncheckedBorderColor = Color.Transparent,
        uncheckedIconColor = colorScheme.toggleButton.backgroundOn,
        disabledCheckedThumbColor = colorScheme.filledButton.foregroundDisabled,
        disabledCheckedTrackColor = colorScheme.filledButton.backgroundDisabled,
        disabledCheckedBorderColor = Color.Transparent,
        disabledCheckedIconColor = colorScheme.filledButton.backgroundDisabled,
        disabledUncheckedThumbColor = colorScheme.filledButton.foregroundDisabled,
        disabledUncheckedTrackColor = colorScheme.filledButton.backgroundDisabled,
        disabledUncheckedBorderColor = Color.Transparent,
        disabledUncheckedIconColor = colorScheme.filledButton.backgroundDisabled,
    )
}
