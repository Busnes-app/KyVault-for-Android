package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.verify.domain.DomainVerificationManager
import android.content.pm.verify.domain.DomainVerificationUserState
import android.net.Uri
import android.provider.Settings
import androidx.browser.customtabs.CustomTabsIntent
import androidx.browser.customtabs.CustomTabsService
import com.x8bit.bitwarden.BuildConfig
import java.security.MessageDigest

/**
 * API 31+ App Links verification pre-flight and cert-pinned Custom Tabs browser launcher
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.1, §7.4 D10, §7.8, Test A8).
 */
object VaultAppLinksPreflight {

    sealed class AppLinkStatus {
        data object Verified : AppLinkStatus()
        data object LinkHandlingDisabled : AppLinkStatus()
        data class DomainUnverified(val host: String) : AppLinkStatus()
        /** Non-hosted (`ky`) build or unlisted signing certificate: never sends `keyring_pk` (A8). */
        data object Unavailable : AppLinkStatus()
    }

    fun check(context: Context): AppLinkStatus {
        if (!BuildConfig.IS_HOSTED_BRAND || BuildConfig.HOSTED_VAULT_HOST.isBlank()) {
            return AppLinkStatus.Unavailable
        }
        val dvm = context.getSystemService(DomainVerificationManager::class.java)
            ?: return AppLinkStatus.Unavailable
        val userState = runCatching {
            dvm.getDomainVerificationUserState(context.packageName)
        }.getOrNull() ?: return AppLinkStatus.Unavailable

        if (!userState.isLinkHandlingAllowed) {
            return AppLinkStatus.LinkHandlingDisabled
        }
        val state = userState.hostToStateMap[BuildConfig.HOSTED_VAULT_HOST]
        return if (state == DomainVerificationUserState.DOMAIN_STATE_VERIFIED) {
            AppLinkStatus.Verified
        } else {
            AppLinkStatus.DomainUnverified(BuildConfig.HOSTED_VAULT_HOST)
        }
    }

    fun openAppLinksSettingsIntent(context: Context): Intent =
        Intent(
            Settings.ACTION_APP_OPEN_BY_DEFAULT_SETTINGS,
            Uri.parse("package:${context.packageName}"),
        )

    fun resolvePinnedBrowserSelection(context: Context): VaultBrowserSelection {
        val pm = context.packageManager
        val installedAllowed = VaultBrowserAllowList.ENTRIES.filter { entry ->
            supportsCustomTabs(pm, entry.packageName) && verifyPackageSigners(pm, entry)
        }
        val defaultBrowser = resolveDefaultBrowserPackage(pm)
        val isPlayChannel = BuildConfig.DISTRIBUTION_CHANNEL == "play"
        return VaultBrowserAllowList.selectBrowser(
            defaultBrowserPackage = defaultBrowser,
            installedAllowListed = installedAllowed,
            isPlayChannel = isPlayChannel,
        )
    }

    fun launchCustomTab(context: Context, browserPackage: String, authorizeUrl: String) {
        val customTabsIntent = CustomTabsIntent.Builder()
            .setShowTitle(true)
            .build()
        customTabsIntent.intent.`package` = browserPackage
        customTabsIntent.launchUrl(context, Uri.parse(authorizeUrl))
    }

    private fun supportsCustomTabs(pm: PackageManager, packageName: String): Boolean {
        val serviceIntent = Intent(CustomTabsService.ACTION_CUSTOM_TABS_CONNECTION)
            .setPackage(packageName)
        return pm.resolveService(serviceIntent, 0) != null
    }

    private fun resolveDefaultBrowserPackage(pm: PackageManager): String? {
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse("https://example.invalid/"))
        return pm.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo?.packageName
    }

    private fun verifyPackageSigners(pm: PackageManager, entry: VaultAllowedBrowser): Boolean {
        val info = runCatching {
            pm.getPackageInfo(entry.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        }.getOrNull() ?: return false
        val signingInfo = info.signingInfo ?: return false
        val apkSigners = signingInfo.apkContentsSigners.orEmpty().map { sha256Hex(it.toByteArray()) }
        val history = signingInfo.signingCertificateHistory.orEmpty().map { sha256Hex(it.toByteArray()) }
        val digests = VaultBrowserAllowList.currentSignerDigests(apkSigners, history)
        return VaultBrowserAllowList.verifySigners(
            signerSha256s = digests,
            hasMultipleSigners = signingInfo.hasMultipleSigners(),
            entry = entry,
        )
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02X".format(it) }
}
