package com.x8bit.bitwarden.data.platform.provider

import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.baseApiUrlOrNull
import com.bitwarden.data.repository.util.baseEventsUrlOrNull
import com.bitwarden.data.repository.util.baseIdentityUrlOrNull
import com.bitwarden.data.repository.util.toEnvironmentUrls
import com.bitwarden.network.interceptor.BaseUrlsProvider
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.EnvironmentDiskSource
import com.x8bit.bitwarden.ky.branding.KyBrandConfig

/**
 * The default implementation of [BaseUrlsProvider].
 */
class BaseUrlsProviderImpl(
    private val environmentDiskSource: EnvironmentDiskSource,
    private val authDiskSource: AuthDiskSource? = null,
) : BaseUrlsProvider {

    private fun currentPreAuthEnvironment(): Environment {
        val preAuthUrlData = environmentDiskSource.preAuthEnvironmentUrlData
        return when {
            preAuthUrlData != null -> preAuthUrlData.toEnvironmentUrls()
            // Preserve legacy US host for stored accounts with null environmentUrlData.
            authDiskSource?.userState?.activeAccount != null -> Environment.Prod.Us
            else -> KyBrandConfig.defaultEnvironment()
        }
    }

    private fun accountEnvironmentOrNull(userId: String): Environment? {
        val account = authDiskSource?.userState?.accounts?.get(userId) ?: return null
        return account.settings.environmentUrlData?.toEnvironmentUrls() ?: Environment.Prod.Us
    }

    override fun getBaseApiUrl(): String? = currentPreAuthEnvironment().baseApiUrlOrNull

    override fun getBaseApiUrl(userId: String): String? =
        accountEnvironmentOrNull(userId)?.baseApiUrlOrNull

    override fun getBaseIdentityUrl(): String? = currentPreAuthEnvironment().baseIdentityUrlOrNull

    override fun getBaseIdentityUrl(userId: String): String? =
        accountEnvironmentOrNull(userId)?.baseIdentityUrlOrNull

    override fun getBaseEventsUrl(): String? = currentPreAuthEnvironment().baseEventsUrlOrNull

    override fun getBaseEventsUrl(userId: String): String? =
        accountEnvironmentOrNull(userId)?.baseEventsUrlOrNull

    override fun getBaseFillAssistUrl(): String? = environmentDiskSource.fillAssistRulesUrl
}
