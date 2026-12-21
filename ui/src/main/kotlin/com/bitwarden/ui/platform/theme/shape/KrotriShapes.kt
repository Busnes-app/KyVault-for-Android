package com.bitwarden.ui.platform.theme.shape

import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.unit.dp

/**
 * Krotri [BitwardenShapes] matching `ky-ui/src/tokens.css` (`--ky-control-radius: 0.5rem` = 8dp,
 * `--ky-radius: 10px` = 10dp).
 */
val krotriShapes: BitwardenShapes = BitwardenShapes(
    actionCard = RoundedCornerShape(size = 10.dp),
    badge = RoundedCornerShape(size = 6.dp),
    bottomSheet = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
    button = RoundedCornerShape(size = 8.dp),
    coachmark = RoundedCornerShape(size = 10.dp),
    content = RoundedCornerShape(size = 10.dp),
    contentBottom = RoundedCornerShape(bottomStart = 10.dp, bottomEnd = 10.dp),
    contentMiddle = RectangleShape,
    contentTop = RoundedCornerShape(topStart = 10.dp, topEnd = 10.dp),
    dialog = RoundedCornerShape(size = 12.dp),
    fab = RoundedCornerShape(size = 12.dp),
    fabItem = RoundedCornerShape(size = 10.dp),
    infoCallout = RoundedCornerShape(size = 10.dp),
    menu = RoundedCornerShape(size = 8.dp),
    progressIndicator = CircleShape,
    row = RectangleShape,
    segmentedControl = RoundedCornerShape(size = 8.dp),
    snackbar = RoundedCornerShape(size = 10.dp),
    favicon = RoundedCornerShape(size = 8.dp),
)
