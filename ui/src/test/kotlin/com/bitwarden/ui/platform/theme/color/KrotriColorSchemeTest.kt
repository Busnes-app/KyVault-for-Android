package com.bitwarden.ui.platform.theme.color

import androidx.compose.ui.graphics.Color
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

class KrotriColorSchemeTest {

    @Test
    fun `krotriLightColorScheme matches ky-ui heather-light tokens`() {
        assertEquals(Color(0xFFF3F4F7), krotriLightColorScheme.background.primary)
        assertEquals(Color(0xFFFFFFFF), krotriLightColorScheme.background.secondary)
        assertEquals(Color(0xFFECE8F5), krotriLightColorScheme.background.tertiary)
        assertEquals(Color(0xFF1B1E2B), krotriLightColorScheme.text.primary)
        assertEquals(Color(0xFF4C5061), krotriLightColorScheme.text.secondary)
        assertEquals(Color(0xFF5B4482), krotriLightColorScheme.text.interaction)
        assertEquals(Color(0xFF5B4482), krotriLightColorScheme.filledButton.background)
        assertEquals(Color(0xFFFFFFFF), krotriLightColorScheme.filledButton.foreground)
        assertEquals(Color(0xFFC8CBD6), krotriLightColorScheme.stroke.divider)
        assertEquals(Color(0xFFA8174E), krotriLightColorScheme.status.error)
        assertEquals(Color(0xFF267442), krotriLightColorScheme.status.strong)
        assertEquals(Color(0xFF7A5F00), krotriLightColorScheme.status.weak2)
    }

    @Test
    fun `krotriDarkColorScheme matches ky-ui heather-dark tokens`() {
        assertEquals(Color(0xFF1E212B), krotriDarkColorScheme.background.primary)
        assertEquals(Color(0xFF282C38), krotriDarkColorScheme.background.secondary)
        assertEquals(Color(0xFF35314A), krotriDarkColorScheme.background.tertiary)
        assertEquals(Color(0xFFEFF1F7), krotriDarkColorScheme.text.primary)
        assertEquals(Color(0xFFBCC1D4), krotriDarkColorScheme.text.secondary)
        assertEquals(Color(0xFFBAA6E3), krotriDarkColorScheme.text.interaction)
        assertEquals(Color(0xFFBAA6E3), krotriDarkColorScheme.filledButton.background)
        assertEquals(Color(0xFF1E212B), krotriDarkColorScheme.filledButton.foreground)
        assertEquals(Color(0xFF43485C), krotriDarkColorScheme.stroke.divider)
        assertEquals(Color(0xFFFF8FB1), krotriDarkColorScheme.status.error)
        assertEquals(Color(0xFF86EFAC), krotriDarkColorScheme.status.strong)
        assertEquals(Color(0xFFFFD25E), krotriDarkColorScheme.status.weak2)
    }

    @Test
    fun `krotriLightColorScheme text pairs meet WCAG AA contrast`() {
        assertWcagAa("light", krotriLightColorScheme)
    }

    @Test
    fun `krotriDarkColorScheme text pairs meet WCAG AA contrast`() {
        assertWcagAa("dark", krotriDarkColorScheme)
    }

    private fun assertWcagAa(label: String, scheme: BitwardenColorScheme) {
        val pairs = listOf(
            "text.primary on background.primary" to
                (scheme.text.primary to scheme.background.primary),
            "text.primary on background.secondary" to
                (scheme.text.primary to scheme.background.secondary),
            "text.primary on background.tertiary" to
                (scheme.text.primary to scheme.background.tertiary),
            "text.secondary on background.primary" to
                (scheme.text.secondary to scheme.background.primary),
            "text.secondary on background.secondary" to
                (scheme.text.secondary to scheme.background.secondary),
            "text.interaction on background.primary" to
                (scheme.text.interaction to scheme.background.primary),
            "text.interaction on background.secondary" to
                (scheme.text.interaction to scheme.background.secondary),
            "text.reversed on background.alert" to
                (scheme.text.reversed to scheme.background.alert),
            "filledButton.foreground on filledButton.background" to
                (scheme.filledButton.foreground to scheme.filledButton.background),
            "outlineButton.foreground on background.primary" to
                (scheme.outlineButton.foreground to scheme.background.primary),
            "outlineButton.foreground on background.secondary" to
                (scheme.outlineButton.foreground to scheme.background.secondary),
            "status.error on background.secondary" to
                (scheme.status.error to scheme.background.secondary),
            "status.strong on background.secondary" to
                (scheme.status.strong to scheme.background.secondary),
            "status.weak2 on background.secondary" to
                (scheme.status.weak2 to scheme.background.secondary),
            "statusBadge.success" to
                (scheme.statusBadge.success.text to scheme.statusBadge.success.background),
            "statusBadge.error" to
                (scheme.statusBadge.error.text to scheme.statusBadge.error.background),
            "statusBadge.warning" to
                (scheme.statusBadge.warning.text to scheme.statusBadge.warning.background),
            "statusBadge.primary" to
                (scheme.statusBadge.primary.text to scheme.statusBadge.primary.background),
            "illustration.logo on background.primary" to
                (scheme.illustration.logo to scheme.background.primary),
        )
        pairs.forEach { (name, pair) ->
            val ratio = contrastRatio(pair.first, pair.second)
            assertTrue(
                ratio >= 4.5,
                "[$label] $name contrast was ${"%.2f".format(ratio)}:1, expected >= 4.5:1",
            )
        }
    }

    private fun contrastRatio(fg: Color, bg: Color): Double {
        val l1 = relativeLuminance(fg)
        val l2 = relativeLuminance(bg)
        return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)
    }

    private fun relativeLuminance(color: Color): Double {
        fun channel(v: Float): Double = if (v <= 0.03928f) {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).pow(2.4)
        }
        return 0.2126 * channel(color.red) +
            0.7152 * channel(color.green) +
            0.0722 * channel(color.blue)
    }
}
