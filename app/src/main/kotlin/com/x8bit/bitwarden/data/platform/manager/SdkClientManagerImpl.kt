package com.x8bit.bitwarden.data.platform.manager

import android.os.Build
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.util.concurrentMapOf
import com.bitwarden.core.util.isBuildVersionAtLeast
import com.bitwarden.data.manager.NativeLibraryManager
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.sdk.Client
import com.bitwarden.sdk.ManagedSettingsBindingClient
import com.bitwarden.sdk.initLogger
import com.x8bit.bitwarden.data.platform.manager.sdk.SdkPlatformApiFactory
import com.x8bit.bitwarden.data.platform.manager.sdk.SdkRepositoryFactory
import com.x8bit.bitwarden.data.platform.manager.sdk.log.SdkLoggerFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking

/**
 * Primary implementation of [SdkClientManager].
 */
@Suppress("LongParameterList")
internal class SdkClientManagerImpl(
    nativeLibraryManager: NativeLibraryManager,
    dispatcherManager: DispatcherManager,
    private val sdkRepoFactory: SdkRepositoryFactory,
    sdkPlatformApiFactory: SdkPlatformApiFactory,
    sdkLoggerFactory: SdkLoggerFactory,
    private val featureFlagManager: FeatureFlagManager,
    private val clientProvider: suspend (
        userId: String?,
        accessToken: String?,
        environment: Environment?,
    ) -> Client = { userId, accessToken, environment ->
        Client(
            tokenProvider = sdkRepoFactory.getClientManagedTokens(
                userId = userId,
                accessToken = accessToken,
            ),
            settings = sdkRepoFactory.getClientSettings(userId = userId, environment = environment),
            // There is no unified endpoint management source on Android, so a fresh handle is
            // passed here and no setting reads as administrator-forced.
            managedSettings = ManagedSettingsBindingClient(),
        )
            .apply {
                platform().loadFlags(featureFlagManager.sdkFeatureFlags)
                platform().serverCommunicationConfig(
                    repository = sdkRepoFactory.getServerCommunicationConfigRepository(),
                    platformApi = sdkPlatformApiFactory.getServerCommunicationConfigPlatformApi(),
                )
                platform().state().registerClientManagedRepositories(
                    repositories = sdkRepoFactory.getRepositories(userId = userId),
                )
                userId?.let {
                    kmStateBridge().registerBridgeImpl(sdkRepoFactory.getStateBridge(userId = it))
                }
            }
    },
) : SdkClientManager {
    private val userIdToClientMap = concurrentMapOf<String, CachedClient>()
    private val ioScope = CoroutineScope(context = dispatcherManager.io)
    private val globalClientDeferred: Deferred<Client>

    init {
        // The SDK requires access to Android APIs that were not made public until API 31. In order
        // to work around this limitation the SDK must be manually loaded prior to initializing any
        // [Client] instance.
        if (!isBuildVersionAtLeast(Build.VERSION_CODES.S)) {
            nativeLibraryManager.loadLibrary("bitwarden_uniffi")
        }
        initLogger(
            callback = sdkLoggerFactory.getLogCallback(),
            level = sdkLoggerFactory.logLevel,
            platformLogger = false,
        )
        // Initialize this now, so that we can access it synchronously later on.
        globalClientDeferred = ioScope.async { clientProvider(null, null, null) }
    }

    override val globalClient: Client
        get() = runBlocking { globalClientDeferred.await() }

    override suspend fun getOrCreateClient(
        userId: String,
    ): Client = userIdToClientMap
        .getOrPut(key = userId) {
            CachedClient(
                client = clientProvider(userId, null, null),
                servers = getServers(userId = userId, environment = null),
            )
        }
        .client

    override suspend fun prepareClient(
        userId: String,
        environment: Environment,
    ): Boolean {
        val servers = getServers(userId = userId, environment = environment)
        val cachedClient = userIdToClientMap[userId]
        if (cachedClient?.servers == servers) return false
        // A client keeps the servers it was made for, so one made for others is replaced. It is
        // closed only after the new one exists.
        userIdToClientMap[userId] = CachedClient(
            client = clientProvider(userId, null, environment),
            servers = servers,
        )
        cachedClient?.client?.close()
        return true
    }

    override suspend fun <T> singleUseClient(
        userId: String?,
        accessToken: String?,
        environment: Environment?,
        block: suspend Client.() -> T,
    ): T = clientProvider(userId, accessToken, environment).use { it.block() }

    override fun destroyClient(
        userId: String?,
    ) {
        userIdToClientMap
            .remove(key = userId)
            ?.client
            ?.close()
    }

    /**
     * The servers a client for these values uses. Without an [environment] these are the ones
     * stored for the account.
     */
    private fun getServers(userId: String, environment: Environment?): Servers =
        sdkRepoFactory
            .getClientSettings(userId = userId, environment = environment)
            .let { Servers(identityUrl = it.identityUrl, apiUrl = it.apiUrl) }

    /**
     * A [client] and the [servers] it was made for.
     */
    private data class CachedClient(
        val client: Client,
        val servers: Servers,
    )

    /**
     * The addresses a client sends its requests to.
     */
    private data class Servers(
        val identityUrl: String,
        val apiUrl: String,
    )
}
