package com.x8bit.bitwarden.data.platform.manager.sdk

import com.bitwarden.core.ClientManagedTokens
import com.bitwarden.core.ClientSettings
import com.bitwarden.core.StateBridgeForeignImpl
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.network.exception.MissingBaseUrlException
import com.bitwarden.sdk.Repositories
import com.bitwarden.sdk.ServerCommunicationConfigRepository

/**
 * Creates and manages sdk repositories.
 */
interface SdkRepositoryFactory {
    /**
     * Creates a [StateBridgeForeignImpl] for use with the Bitwarden SDK.
     */
    fun getStateBridge(userId: String): StateBridgeForeignImpl

    /**
     * Retrieves or creates a [Repositories] for use with the Bitwarden SDK.
     */
    fun getRepositories(userId: String?): Repositories

    /**
     * Retrieves or creates a [ClientManagedTokens] for use with the Bitwarden SDK.
     */
    fun getClientManagedTokens(
        userId: String?,
        accessToken: String?,
    ): ClientManagedTokens

    /**
     * Retrieves or creates a [ClientSettings] for use with the Bitwarden SDK.
     *
     * @param userId The user the client belongs to, or `null` if there is none.
     * @param environment The server a sign-in started on. If `null`, the stored server of [userId]
     * is used, or the currently selected server if there is no such account.
     * @throws MissingBaseUrlException if the [environment] has no API or identity URL.
     */
    fun getClientSettings(userId: String?, environment: Environment?): ClientSettings

    /**
     * Retrieves or creates a [ServerCommunicationConfigRepository] for use with the Bitwarden SDK.
     */
    fun getServerCommunicationConfigRepository(): ServerCommunicationConfigRepository
}
