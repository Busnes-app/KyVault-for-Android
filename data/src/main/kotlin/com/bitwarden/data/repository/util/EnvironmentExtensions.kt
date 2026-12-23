package com.bitwarden.data.repository.util

import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import java.net.URI

private const val DEFAULT_US_API_URL: String = "https://api.bitwarden.com"
private const val DEFAULT_EU_API_URL: String = "https://api.bitwarden.eu"
private const val DEFAULT_FED_RAMP_API_URL: String = "https://api.bitwarden-gov.com"
private const val DEFAULT_US_EVENTS_URL: String = "https://events.bitwarden.com"
private const val DEFAULT_EU_EVENTS_URL: String = "https://events.bitwarden.eu"
private const val DEFAULT_FED_RAMP_EVENTS_URL: String = "https://events.bitwarden-gov.com"
private const val DEFAULT_US_IDENTITY_URL: String = "https://identity.bitwarden.com"
private const val DEFAULT_EU_IDENTITY_URL: String = "https://identity.bitwarden.eu"
private const val DEFAULT_FED_RAMP_IDENTITY_URL: String = "https://identity.bitwarden-gov.com"
private const val DEFAULT_US_WEB_VAULT_URL: String = "https://vault.bitwarden.com"
private const val DEFAULT_EU_WEB_VAULT_URL: String = "https://vault.bitwarden.eu"
private const val DEFAULT_FED_RAMP_WEB_VAULT_URL: String = "https://vault.bitwarden-gov.com"
private const val DEFAULT_US_WEB_SEND_URL: String = "https://send.bitwarden.com/#"
private const val DEFAULT_FED_RAMP_WEB_SEND_URL: String = "https://send.bitwarden-gov.com/#"
private const val DEFAULT_US_ICON_URL: String = "https://icons.bitwarden.net"
private const val DEFAULT_EU_ICON_URL: String = "https://icons.bitwarden.eu"
private const val DEFAULT_FED_RAMP_ICON_URL: String = "https://icons.bitwarden-gov.com"

/**
 * Returns true when a self-hosted environment specifies either a base server URL or every
 * individual service URL used by the app (web vault, API, identity, and icons).
 */
val EnvironmentUrlDataJson.isCompleteSelfHostedConfiguration: Boolean
    get() = this.base.sanitizeUrl != null || (
        this.webVault.sanitizeUrl != null &&
            this.api.sanitizeUrl != null &&
            this.identity.sanitizeUrl != null &&
            this.icon.sanitizeUrl != null
        )

/**
 * Returns true when this environment has all required URLs configured.
 */
val Environment.isComplete: Boolean
    get() = when (this) {
        is Environment.Prod -> true
        is Environment.SelfHosted -> this.environmentUrlData.isCompleteSelfHostedConfiguration
    }

/**
 * Returns the base api URL, or `null` if a self-hosted environment does not specify an api or base
 * URL.
 */
val Environment.baseApiUrlOrNull: String?
    get() = when (this) {
        is Environment.Prod.Us -> DEFAULT_US_API_URL
        is Environment.Prod.Eu -> DEFAULT_EU_API_URL
        is Environment.Prod.FedRamp -> DEFAULT_FED_RAMP_API_URL
        is Environment.SelfHosted -> {
            this.environmentUrlData.api.sanitizeUrl
                ?: this.environmentUrlData.base.sanitizeUrl?.let { "$it/api" }
        }
    }

/**
 * Returns the base api URL, or an empty string if a self-hosted environment has no api or base URL.
 */
val Environment.baseApiUrl: String
    get() = this.baseApiUrlOrNull.orEmpty()

/**
 * Returns the base events URL, or `null` if a self-hosted environment does not specify an events or
 * base URL.
 */
val Environment.baseEventsUrlOrNull: String?
    get() = when (this) {
        is Environment.Prod.Us -> DEFAULT_US_EVENTS_URL
        is Environment.Prod.Eu -> DEFAULT_EU_EVENTS_URL
        is Environment.Prod.FedRamp -> DEFAULT_FED_RAMP_EVENTS_URL
        is Environment.SelfHosted -> {
            this.environmentUrlData.events.sanitizeUrl
                ?: this.environmentUrlData.base.sanitizeUrl?.let { "$it/events" }
        }
    }

/**
 * Returns the base events URL, or an empty string if a self-hosted environment has no events or
 * base URL.
 */
val Environment.baseEventsUrl: String
    get() = this.baseEventsUrlOrNull.orEmpty()

/**
 * Returns the base identity URL, or `null` if a self-hosted environment does not specify an
 * identity or base URL.
 */
val Environment.baseIdentityUrlOrNull: String?
    get() = when (this) {
        is Environment.Prod.Us -> DEFAULT_US_IDENTITY_URL
        is Environment.Prod.Eu -> DEFAULT_EU_IDENTITY_URL
        is Environment.Prod.FedRamp -> DEFAULT_FED_RAMP_IDENTITY_URL
        is Environment.SelfHosted -> {
            this.environmentUrlData.identity.sanitizeUrl
                ?: this.environmentUrlData.base.sanitizeUrl?.let { "$it/identity" }
        }
    }

/**
 * Returns the base identity URL, or an empty string if a self-hosted environment has no identity or
 * base URL.
 */
val Environment.baseIdentityUrl: String
    get() = this.baseIdentityUrlOrNull.orEmpty()

/**
 * Returns the base web vault URL. This will check for a custom [EnvironmentUrlDataJson.webVault]
 * before falling back to the [EnvironmentUrlDataJson.base]. This can still return null if both are
 * null or blank.
 */
val Environment.baseWebVaultUrlOrNull: String?
    get() = when (this) {
        is Environment.Prod.Us -> DEFAULT_US_WEB_VAULT_URL
        is Environment.Prod.Eu -> DEFAULT_EU_WEB_VAULT_URL
        is Environment.Prod.FedRamp -> DEFAULT_FED_RAMP_WEB_VAULT_URL
        is Environment.SelfHosted -> {
            this.environmentUrlData.webVault.sanitizeUrl ?: this.environmentUrlData.base.sanitizeUrl
        }
    }

/**
 * Returns the base web vault URL, or an empty string if a self-hosted environment has neither a web
 * vault URL nor a base URL.
 *
 * See [baseWebVaultUrlOrNull] for more details.
 */
val Environment.baseWebVaultUrlOrDefault: String
    get() = when (this) {
        is Environment.Prod -> this.baseWebVaultUrlOrNull ?: DEFAULT_US_WEB_VAULT_URL
        is Environment.SelfHosted -> this.baseWebVaultUrlOrNull.orEmpty()
    }

/**
 * Returns the base web send URL, or `null` if a self-hosted environment has neither a web vault URL
 * nor a base URL.
 */
val Environment.baseWebSendUrlOrNull: String?
    get() = when (this) {
        is Environment.Prod.Us -> DEFAULT_US_WEB_SEND_URL
        is Environment.Prod.FedRamp -> DEFAULT_FED_RAMP_WEB_SEND_URL
        is Environment.Prod.Eu -> this.baseWebVaultUrlOrNull?.let { "$it/#/send/" }
            ?: DEFAULT_US_WEB_SEND_URL
        is Environment.SelfHosted -> this.baseWebVaultUrlOrNull?.let { "$it/#/send/" }
    }

/**
 * Returns the base web send URL, or an empty string if a self-hosted environment has neither a web
 * vault URL nor a base URL.
 */
val Environment.baseWebSendUrl: String
    get() = this.baseWebSendUrlOrNull.orEmpty()

/**
 * Returns the base web vault import URL, or an empty string if a self-hosted environment has
 * neither a web vault URL nor a base URL.
 */
val Environment.toBaseWebVaultImportUrl: String
    get() = this
        .baseWebVaultUrlOrNull
        ?.let { "$it/#/tools/import" }
        .orEmpty()

/**
 * Returns a base icon URL based on the environment, or `null` if a self-hosted environment has
 * neither an icon URL nor a base URL.
 */
val Environment.baseIconUrlOrNull: String?
    get() = when (this) {
        is Environment.Prod.Us -> DEFAULT_US_ICON_URL
        is Environment.Prod.Eu -> DEFAULT_EU_ICON_URL
        is Environment.Prod.FedRamp -> DEFAULT_FED_RAMP_ICON_URL
        is Environment.SelfHosted -> {
            this.environmentUrlData.icon.sanitizeUrl
                ?: this.environmentUrlData.base.sanitizeUrl?.let { "$it/icons" }
        }
    }

/**
 * Returns a base icon URL based on the environment, or an empty string if a self-hosted environment
 * has neither an icon URL nor a base URL.
 */
val Environment.baseIconUrl: String
    get() = this.baseIconUrlOrNull.orEmpty()

/**
 * Returns the appropriate pre-defined labels for environments matching the known US/EU values.
 * Otherwise, returns the host of the custom base URL.
 *
 * @see selfHostedUrlOrNull
 */
val Environment.labelOrBaseUrlHost: String
    get() = when (this) {
        is Environment.Prod -> this.label
        is Environment.SelfHosted -> {
            // Grab the domain
            // Ex: "https://www.abc.com/path-1/path-1" -> "www.abc.com"
            URI
                .create(this.environmentUrlData.selfHostedUrlOrNull.orEmpty())
                .host
                .orEmpty()
        }
    }

/**
 * Returns the first self-hosted environment URL from
 * [EnvironmentUrlDataJson.webVault], [EnvironmentUrlDataJson.base],
 * [EnvironmentUrlDataJson.api], and finally [EnvironmentUrlDataJson.identity]. Returns `null` if
 * all self-host environment URLs are null.
 */
private val EnvironmentUrlDataJson.selfHostedUrlOrNull: String?
    get() = this.webVault.sanitizeUrl
        ?: this.base.sanitizeUrl
        ?: this.api.sanitizeUrl
        ?: this.identity.sanitizeUrl

/**
 * A helper method to filter out blank urls and remove any trailing forward slashes.
 */
private val String?.sanitizeUrl: String?
    get() = this?.trimEnd('/').takeIf { !it.isNullOrBlank() }
