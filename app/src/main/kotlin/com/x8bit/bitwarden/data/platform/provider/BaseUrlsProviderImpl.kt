package com.x8bit.bitwarden.data.platform.provider

import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.baseApiUrl
import com.bitwarden.data.repository.util.baseEventsUrl
import com.bitwarden.data.repository.util.baseIdentityUrl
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

    private fun currentEnvironment(): Environment {
        val preAuthUrlData = environmentDiskSource.preAuthEnvironmentUrlData
        return when {
            preAuthUrlData != null -> preAuthUrlData.toEnvironmentUrls()
            // Preserve legacy US host for existing stored accounts whose environmentUrlData is null.
            authDiskSource?.userState?.activeAccount != null -> Environment.Prod.Us
            else -> KyBrandConfig.defaultEnvironment()
        }
    }

    override fun getBaseApiUrl(): String = currentEnvironment().baseApiUrl

    override fun getBaseIdentityUrl(): String = currentEnvironment().baseIdentityUrl

    override fun getBaseEventsUrl(): String = currentEnvironment().baseEventsUrl

    override fun getBaseFillAssistUrl(): String? = environmentDiskSource.fillAssistRulesUrl
}
