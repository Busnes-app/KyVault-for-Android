package com.x8bit.bitwarden.ui.tools.feature.send.util

import com.bitwarden.send.SendView
import com.bitwarden.ui.platform.components.icon.model.IconData
import com.x8bit.bitwarden.ui.tools.feature.send.model.SendStatusIcon
import com.x8bit.bitwarden.ui.vault.feature.itemlisting.model.ListingItemOverflowAction
import kotlinx.collections.immutable.ImmutableList
import kotlinx.collections.immutable.toImmutableList
import java.time.Clock

/**
 * Creates the list of trailing label icons to be displayed for a [SendView].
 */
fun SendView.toLabelIcons(clock: Clock = Clock.systemDefaultZone()): ImmutableList<IconData> =
    listOfNotNull(
        SendStatusIcon.DISABLED.takeIf { disabled },
        SendStatusIcon.PASSWORD.takeIf { hasPassword },
        SendStatusIcon.MAX_ACCESS_COUNT_REACHED.takeIf {
            maxAccessCount?.let { maxCount -> accessCount >= maxCount } == true
        },
        SendStatusIcon.EXPIRED.takeIf { expirationDate?.isBefore(clock.instant()) == true },
        SendStatusIcon.PENDING_DELETE.takeIf { deletionDate.isBefore(clock.instant()) },
    )
        .map {
            IconData.Local(
                iconRes = it.iconRes,
                contentDescription = it.contentDescription,
                testTag = it.testTag,
            )
        }
        .toImmutableList()

/**
 * Creates the list of overflow actions to be displayed for a [SendView].
 */
fun SendView.toOverflowActions(
    baseWebSendUrl: String,
): ImmutableList<ListingItemOverflowAction.SendAction> =
    this
        .id
        ?.let { sendId ->
            val sendUrl = toSendUrl(baseWebSendUrl = baseWebSendUrl)
            listOfNotNull(
                sendUrl
                    ?.takeUnless { this.disabled }
                    ?.let { ListingItemOverflowAction.SendAction.CopyUrlClick(sendUrl = it) },
                sendUrl
                    ?.takeUnless { this.disabled }
                    ?.let { ListingItemOverflowAction.SendAction.ShareUrlClick(sendUrl = it) },
                ListingItemOverflowAction.SendAction.ViewClick(sendId = sendId, sendType = type),
                ListingItemOverflowAction.SendAction.EditClick(sendId = sendId, sendType = type)
                    .takeUnless { this.disabled },
                ListingItemOverflowAction.SendAction.RemovePasswordClick(sendId = sendId)
                    .takeIf { this.hasPassword && !this.disabled },
                ListingItemOverflowAction.SendAction.DeleteClick(sendId = sendId),
            )
        }
        .orEmpty()
        .toImmutableList()

/**
 * Creates a sharable url from a [SendView], or `null` if the server has no web vault address and
 * [baseWebSendUrl] is empty.
 */
fun SendView.toSendUrl(
    baseWebSendUrl: String,
): String? = baseWebSendUrl
    .takeUnless { it.isEmpty() }
    ?.let { "$it$accessId/$key" }
