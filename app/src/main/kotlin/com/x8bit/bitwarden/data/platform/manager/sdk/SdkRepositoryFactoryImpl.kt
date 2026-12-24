package com.x8bit.bitwarden.data.platform.manager.sdk

import com.bitwarden.core.ClientManagedTokens
import com.bitwarden.core.ClientSettings
import com.bitwarden.core.DeviceType
import com.bitwarden.core.StateBridgeForeignImpl
import com.bitwarden.data.datasource.disk.ConfigDiskSource
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.baseApiUrlOrNull
import com.bitwarden.data.repository.util.baseIdentityUrlOrNull
import com.bitwarden.network.exception.MissingBaseUrlException
import com.bitwarden.network.model.BitwardenServiceClientConfig
import com.bitwarden.sdk.Repositories
import com.bitwarden.sdk.ServerCommunicationConfigRepository
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.CookieDiskSource
import com.x8bit.bitwarden.data.platform.manager.sdk.repository.SdkCipherRepository
import com.x8bit.bitwarden.data.platform.manager.sdk.repository.SdkLocalUserDataKeyStateRepository
import com.x8bit.bitwarden.data.platform.manager.sdk.repository.SdkTokenRepository
import com.x8bit.bitwarden.data.platform.manager.sdk.repository.ServerCommunicationConfigRepositoryImpl
import com.x8bit.bitwarden.data.platform.manager.sdk.statebridge.SdkStateBridge
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import com.x8bit.bitwarden.ky.keyring.SdkStateWriter
import com.x8bit.bitwarden.ky.keyring.VaultKeyringLifecycleGate

/**
 * The default implementation for the [SdkRepositoryFactory].
 */
class SdkRepositoryFactoryImpl(
    private val vaultDiskSource: VaultDiskSource,
    private val cookieDiskSource: CookieDiskSource,
    private val configDiskSource: ConfigDiskSource,
    private val authDiskSource: AuthDiskSource,
    private val serviceClientConfig: BitwardenServiceClientConfig,
    private val lifecycleGate: VaultKeyringLifecycleGate,
) : SdkRepositoryFactory {
    override fun getStateBridge(
        userId: String,
    ): StateBridgeForeignImpl =
        SdkStateBridge(
            userId = userId,
            authDiskSource = authDiskSource,
            writer = createWriter(userId = userId),
        )

    override fun getRepositories(userId: String?): Repositories =
        Repositories(
            cipher = getSdkCipherRepository(userId = userId),
            folder = null,
            localUserDataKeyState = SdkLocalUserDataKeyStateRepository(
                authDiskSource = authDiskSource,
                lifecycleGate = lifecycleGate,
                userId = userId,
            ),
            organization = null,
            organizationSharedKey = null,
            policy = null,
            send = null,
        )

    override fun getClientManagedTokens(
        userId: String?,
        accessToken: String?,
    ): ClientManagedTokens =
        SdkTokenRepository(
            userId = userId,
            accessToken = accessToken,
            authDiskSource = authDiskSource,
        )

    override fun getClientSettings(
        userId: String?,
        environment: Environment?,
    ): ClientSettings {
        val hasStoredAccount = userId != null &&
            authDiskSource.userState?.accounts?.containsKey(userId) == true
        val identityUrl = if (environment != null) {
            environment.baseIdentityUrlOrNull ?: throw MissingBaseUrlException()
        } else if (hasStoredAccount) {
            serviceClientConfig.baseUrlsProvider.getBaseIdentityUrl(userId = userId)
        } else {
            serviceClientConfig.baseUrlsProvider.getBaseIdentityUrl()
        }
        val apiUrl = if (environment != null) {
            environment.baseApiUrlOrNull ?: throw MissingBaseUrlException()
        } else if (hasStoredAccount) {
            serviceClientConfig.baseUrlsProvider.getBaseApiUrl(userId = userId)
        } else {
            serviceClientConfig.baseUrlsProvider.getBaseApiUrl()
        }
        return ClientSettings(
            identityUrl = identityUrl.orEmpty(),
            apiUrl = apiUrl.orEmpty(),
            userAgent = serviceClientConfig.clientData.userAgent,
            deviceType = DeviceType.ANDROID,
            deviceIdentifier = serviceClientConfig.appIdProvider.uniqueAppId,
            bitwardenClientVersion = serviceClientConfig.clientData.clientVersion,
            bitwardenPackageType = null,
        )
    }

    override fun getServerCommunicationConfigRepository(): ServerCommunicationConfigRepository =
        ServerCommunicationConfigRepositoryImpl(
            cookieDiskSource = cookieDiskSource,
            configDiskSource = configDiskSource,
        )

    private fun createWriter(userId: String): SdkStateWriter = SdkStateWriter(
        userId = userId,
        authDiskSource = authDiskSource,
        lifecycleGate = lifecycleGate,
    )

    private fun getSdkCipherRepository(
        userId: String?,
    ): SdkCipherRepository? = userId?.let {
        SdkCipherRepository(userId = it, vaultDiskSource = vaultDiskSource)
    }
}
