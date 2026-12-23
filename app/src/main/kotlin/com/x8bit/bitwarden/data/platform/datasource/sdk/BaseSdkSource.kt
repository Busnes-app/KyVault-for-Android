package com.x8bit.bitwarden.data.platform.datasource.sdk

import com.bitwarden.data.repository.model.Environment
import com.bitwarden.sdk.Client
import com.x8bit.bitwarden.data.platform.manager.SdkClientManager
import timber.log.Timber

/**
 * Base class for simplifying sdk interactions.
 */
@Suppress("UnnecessaryAbstractClass")
abstract class BaseSdkSource(
    protected val sdkClientManager: SdkClientManager,
) {
    /**
     * Helper function to retrieve the global [Client] synchronously.
     */
    protected val globalClient get() = sdkClientManager.globalClient

    /**
     * Helper function to retrieve the [Client] associated with the given [userId].
     */
    protected suspend fun getClient(
        userId: String,
    ): Client = sdkClientManager.getOrCreateClient(userId = userId)

    /**
     * Helper function to retrieve a new [Client] and use it in the given [block]. The [block] must
     * not make network requests.
     */
    protected suspend fun <T> useClient(
        block: suspend Client.() -> T,
    ): T = sdkClientManager.singleUseClient(
        environment = null,
        block = block,
    )

    /**
     * Helper function to retrieve a new [Client] for network requests to the given [environment]
     * and use it in the given [block].
     */
    protected suspend fun <T> useClient(
        environment: Environment,
        userId: String? = null,
        accessToken: String? = null,
        block: suspend Client.() -> T,
    ): T = sdkClientManager.singleUseClient(
        userId = userId,
        accessToken = accessToken,
        environment = environment,
        block = block,
    )

    /**
     * Invokes the [block] with `this` value as its receiver and returns its result if it was
     * successful and catches any exception that was thrown from the `block` and wrapping it as a
     * failure.
     */
    protected inline fun <T, R> T.runCatchingWithLogs(
        block: T.() -> R,
    ): Result<R> = runCatching(block = block)
        .onFailure { Timber.w(it) }
}
