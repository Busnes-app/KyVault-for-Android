package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.content.Intent
import com.bitwarden.data.repository.model.Environment
import com.x8bit.bitwarden.BuildConfig

/**
 * Injectable wrapper around [VaultAppLinksPreflight] and hosted-brand build configuration so
 * ViewModels and unit tests can check App Links verification, resolve pinned browsers, and check
 * hosted environment eligibility without static Android service dependencies.
 */
interface VaultAppLinksPreflightClient {
    /** Whether the current build is the hosted Krotri brand. */
    val isHostedBrand: Boolean

    /**
     * Pinned hosted Krotri Vault origin (`https://vault(.staging).krotri.app`), or blank on `ky`.
     */
    val hostedVaultOrigin: String

    /** Pinned hosted Krotri Vault host (`vault(.staging).krotri.app`), or blank on `ky`. */
    val hostedVaultHost: String

    /** Returns `true` when [environment] points to this build's hosted Krotri Vault origin. */
    fun isHostedKrotriEnvironment(environment: Environment): Boolean {
        if (!isHostedBrand || hostedVaultOrigin.isBlank() || hostedVaultHost.isBlank()) {
            return false
        }
        val selfHosted = environment as? Environment.SelfHosted ?: return false
        val baseNormalized = selfHosted.environmentUrlData.base.trim().trimEnd('/')
        val hostedNormalized = hostedVaultOrigin.trim().trimEnd('/')
        return baseNormalized.equals(hostedNormalized, ignoreCase = true) ||
            selfHosted.label.equals(hostedVaultHost, ignoreCase = true)
    }

    /** Checks API 31+ App Links verification for the hosted Krotri domain. */
    fun checkAppLinks(): VaultAppLinksPreflight.AppLinkStatus

    /**
     * Resolves cert-pinned Custom Tabs browser selection (`Direct`, `Picker`, `InstallRequired`).
     */
    fun resolvePinnedBrowserSelection(): VaultBrowserSelection

    /** Builds the system settings Intent for opening App Links configuration. */
    fun openAppLinksSettingsIntent(context: Context): Intent

    /** Launches the authorize URL inside the selected cert-pinned browser Custom Tab. */
    fun launchCustomTab(context: Context, browserPackage: String, authorizeUrl: String)
}

/**
 * Default Android implementation delegating to [VaultAppLinksPreflight] and [BuildConfig].
 */
class DefaultVaultAppLinksPreflightClient(
    private val appContext: Context,
    override val isHostedBrand: Boolean = BuildConfig.IS_HOSTED_BRAND,
    override val hostedVaultOrigin: String = BuildConfig.HOSTED_VAULT_ORIGIN,
    override val hostedVaultHost: String = BuildConfig.HOSTED_VAULT_HOST,
) : VaultAppLinksPreflightClient {

    override fun checkAppLinks(): VaultAppLinksPreflight.AppLinkStatus =
        VaultAppLinksPreflight.check(appContext)

    override fun resolvePinnedBrowserSelection(): VaultBrowserSelection =
        VaultAppLinksPreflight.resolvePinnedBrowserSelection(appContext)

    override fun openAppLinksSettingsIntent(context: Context): Intent =
        VaultAppLinksPreflight.openAppLinksSettingsIntent(context)

    override fun launchCustomTab(context: Context, browserPackage: String, authorizeUrl: String) {
        VaultAppLinksPreflight.launchCustomTab(
            context = context,
            browserPackage = browserPackage,
            authorizeUrl = authorizeUrl,
        )
    }
}
