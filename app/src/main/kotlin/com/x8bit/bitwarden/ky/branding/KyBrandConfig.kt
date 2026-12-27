package com.x8bit.bitwarden.ky.branding

import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.baseApiUrlOrNull
import com.bitwarden.data.repository.util.baseIdentityUrlOrNull
import com.bitwarden.data.repository.util.toEnvironmentUrls
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.platform.util.getHostOrNull

/**
 * Flavor-scoped branding and default environment configuration.
 *
 * Krotri Vault (`krotri` brand flavor, [BuildConfig.IS_HOSTED_BRAND] == true) uses Krotri Vault
 * branding, defaults to [BuildConfig.HOSTED_VAULT_ORIGIN] (`https://vault.krotri.app`), and routes
 * help/privacy/terms links to `krotri.com` while preserving explicit GPL-3.0-only attribution to
 * Bitwarden's open-source Android app.
 *
 * Self-hosted Ky Vault (`ky` brand flavor, [BuildConfig.IS_HOSTED_BRAND] == false) preserves
 * upstream behavior without leaking Krotri branding.
 */
@Suppress("TooManyFunctions")
object KyBrandConfig {
    const val KROTRI_SITE_URL: String = "https://krotri.com"
    const val KROTRI_PRIVACY_URL: String = "https://krotri.com/privacy.html"
    const val KROTRI_TERMS_URL: String = "https://krotri.com/terms.html"
    const val KROTRI_SUPPORT_EMAIL: String = "support@krotri.com"
    const val KROTRI_DOMAIN_LABEL: String = "krotri.com"
    const val KROTRI_OPERATOR_LINE: String = "Krotri, built on Ky\u00A0Technologies."
    const val KROTRI_DELETE_ACCOUNT_LABEL: String = "Delete your Krotri account"
    const val KROTRI_DELETE_ACCOUNT_NOTE: String =
        "This deletes everything in all Krotri apps. Opens your account page in the browser."
    const val SOURCE_CODE_URL: String = "https://github.com/Busnes-app/KyVault-for-Android"
    const val UPSTREAM_ATTRIBUTION_TEXT: String =
        "Based on Bitwarden's open-source Android app (GPL-3.0-only)"

    val isKrotriBrand: Boolean
        get() = BuildConfig.IS_HOSTED_BRAND

    val hostedVaultHost: String
        get() = BuildConfig.HOSTED_VAULT_HOST

    val hostedVaultOrigin: String
        get() = BuildConfig.HOSTED_VAULT_ORIGIN

    val appDisplayName: String
        get() = BuildConfig.APP_DISPLAY_NAME

    /**
     * Returns the default [Environment] when no pre-auth environment URL is stored on disk.
     *
     * In the Krotri flavor this defaults to the hosted Krotri Vault server
     * (`https://vault.krotri.app`, or staging when `-PkyStaging=true`). In the Ky flavor it
     * preserves upstream `Environment.Prod.Us`.
     */
    fun defaultEnvironment(
        isHostedBrand: Boolean = isKrotriBrand,
        hostedOrigin: String = hostedVaultOrigin,
    ): Environment = if (isHostedBrand && hostedOrigin.isNotBlank()) {
        Environment.SelfHosted(
            environmentUrlData = EnvironmentUrlDataJson(base = hostedOrigin),
        )
    } else {
        Environment.Prod.Us
    }

    /**
     * Returns `true` if [environment] represents the flavor's default hosted Krotri Vault server
     * without custom URL overrides.
     */
    fun isDefaultHostedEnvironment(
        environment: Environment,
        isHostedBrand: Boolean = isKrotriBrand,
        hostedOrigin: String = hostedVaultOrigin,
    ): Boolean {
        if (!isHostedBrand || hostedOrigin.isBlank()) return false
        val selfHosted = environment as? Environment.SelfHosted ?: return false
        val data = selfHosted.environmentUrlData
        return data.base.trimEnd('/').equals(hostedOrigin.trimEnd('/'), ignoreCase = true) &&
            data.api.isNullOrBlank() &&
            data.identity.isNullOrBlank() &&
            data.icon.isNullOrBlank() &&
            data.notifications.isNullOrBlank() &&
            data.webVault.isNullOrBlank() &&
            data.events.isNullOrBlank() &&
            data.keyUri.isNullOrBlank()
    }

    /**
     * Returns `true` if [environment] talks to the brand's hosted server in any way: as its base,
     * API or identity URL. Unlike [isDefaultHostedEnvironment] it doesn't matter whether custom
     * URLs are set, so use this one for rules that every account on that server must follow.
     */
    fun isOnHostedServer(
        environment: Environment,
        isHostedBrand: Boolean = isKrotriBrand,
        hostedOrigin: String = hostedVaultOrigin,
    ): Boolean {
        if (!isHostedBrand) return false
        val hostedHost = hostedOrigin.getHostOrNull() ?: return false
        return listOfNotNull(
            environment.environmentUrlData.base,
            environment.baseApiUrlOrNull,
            environment.baseIdentityUrlOrNull,
        ).any { it.trim().getHostOrNull().equals(hostedHost, ignoreCase = true) }
    }

    /**
     * Returns the page where the owner of an account on the brand's hosted server deletes it, or
     * null for any other server. The hosted vault server doesn't delete accounts itself: they
     * belong to all Krotri apps.
     */
    fun hostedAccountDeletionUrl(
        environment: Environment,
        isHostedBrand: Boolean = isKrotriBrand,
        hostedOrigin: String = hostedVaultOrigin,
        issuerOrigin: String = BuildConfig.HOSTED_ISSUER_ORIGIN,
    ): String? = "$issuerOrigin/#/settings/account"
        .takeIf { isDefaultHostedEnvironment(environment, isHostedBrand, hostedOrigin) }

    /**
     * What to tell the user when the server wants a second confirmation, which only the web app
     * can give for now.
     */
    fun stepUpRequiredMessage(
        appName: String = appDisplayName,
    ): String = "$appName asks for a second confirmation before it deletes this for good. " +
        "That isn’t possible in this app yet. Open $appName in your browser to delete it."

    /**
     * Maps an [Environment] to the [Environment.Type] displayed in the server selector UI.
     *
     * In Krotri flavor, the hosted default (`vault.krotri.app`) is represented by
     * [Environment.Type.US] (whose display label is `vault.krotri.app`), while any other
     * self-hosted server remains [Environment.Type.SELF_HOSTED].
     */
    fun selectorTypeFor(
        environment: Environment,
        isHostedBrand: Boolean = isKrotriBrand,
        hostedOrigin: String = hostedVaultOrigin,
    ): Environment.Type = if (
        isDefaultHostedEnvironment(environment, isHostedBrand, hostedOrigin)
    ) {
        Environment.Type.US
    } else {
        environment.type
    }

    /**
     * Returns the display label for [Environment.Type.US] in the server selector.
     */
    fun defaultRegionLabel(
        isHostedBrand: Boolean = isKrotriBrand,
        hostedHost: String = hostedVaultHost,
    ): String = if (isHostedBrand && hostedHost.isNotBlank()) {
        hostedHost
    } else {
        Environment.Prod.Us.label
    }

    /**
     * Resolves an upstream Bitwarden help/product URL to the Krotri equivalent when running
     * in the Krotri flavor, or keeps [upstreamUrl] unchanged in the Ky flavor.
     */
    fun helpUrl(
        upstreamUrl: String,
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) KROTRI_SITE_URL else upstreamUrl

    /**
     * Resolves the privacy policy URL for the active flavor.
     */
    fun privacyPolicyUrl(
        upstreamUrl: String = "https://bitwarden.com/privacy",
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) KROTRI_PRIVACY_URL else upstreamUrl

    /**
     * Resolves the terms of service URL for the active flavor.
     */
    fun termsUrl(
        upstreamUrl: String = "https://bitwarden.com/terms/",
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) KROTRI_TERMS_URL else upstreamUrl

    /**
     * Resolves the email preferences / unsubscribe URL for the active flavor.
     */
    fun unsubscribeUrl(
        upstreamUrl: String = "https://bitwarden.com/email-preferences/",
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) KROTRI_SITE_URL else upstreamUrl

    /**
     * Returns the external domain label displayed in confirmation dialogs.
     */
    fun externalSiteDomainLabel(
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) KROTRI_DOMAIN_LABEL else "bitwarden.com"

    /**
     * Returns the placeholder text for the custom server URL input field.
     */
    fun serverUrlPlaceholder(
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) {
        "ex. https://vault.example.com"
    } else {
        "ex. https://bitwarden.company.com"
    }

    /**
     * Returns the filename prefix used for exported vault files.
     */
    fun exportFilePrefix(
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) "krotri_vault_export" else "bitwarden_export"

    /**
     * Returns the header line used in exported diagnostic settings logs.
     */
    fun settingsLogHeader(
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) "=== Krotri Vault Settings ===" else "=== Bitwarden Settings ==="

    /**
     * Returns autocomplete environment URLs for debug builds.
     */
    fun debugAutocompleteEnvironments(
        isHostedBrand: Boolean = isKrotriBrand,
    ): List<String> = if (isHostedBrand) {
        listOf(
            "https://vault.krotri.app",
            "https://vault.staging.krotri.app",
        )
    } else {
        Environment.DEFAULT_INTERNAL_ENVIRONMENTS
    }

    /**
     * Returns the About screen copyright and GPL-3.0 attribution footer for [year].
     */
    fun copyrightInfo(
        year: Int,
        isHostedBrand: Boolean = isKrotriBrand,
    ): String = if (isHostedBrand) {
        "© $year busnes.app llc\n" +
            "$UPSTREAM_ATTRIBUTION_TEXT\n" +
            "© Bitwarden Inc. 2015-$year\n" +
            "Support: $KROTRI_SUPPORT_EMAIL"
    } else {
        "© Bitwarden Inc. 2015-$year"
    }
}

/**
 * Converts a nullable [EnvironmentUrlDataJson] to an [Environment], falling back to the active
 * flavor's default environment (`https://vault.krotri.app` in Krotri flavor, `bitwarden.com` in
 * Ky flavor).
 */
fun EnvironmentUrlDataJson?.toAppEnvironmentOrDefault(
    isHostedBrand: Boolean = KyBrandConfig.isKrotriBrand,
    hostedOrigin: String = KyBrandConfig.hostedVaultOrigin,
): Environment = this?.toEnvironmentUrls()
    ?: KyBrandConfig.defaultEnvironment(
        isHostedBrand = isHostedBrand,
        hostedOrigin = hostedOrigin,
    )
