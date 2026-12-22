package com.x8bit.bitwarden.data.platform.manager

import com.bitwarden.data.repository.model.Environment
import com.bitwarden.sdk.Client

/**
 * Manages the creation, caching, and destruction of SDK [Client] instances on a per-user basis.
 */
interface SdkClientManager {

    /**
     * Synchronously returns a [Client] that is unassociated with any user. It cannot be used for
     * anything that performs a network requests. If the client is not yet ready, this will block
     * until it is ready.
     */
    val globalClient: Client

    /**
     * Returns the cached [Client] instance for the given [userId], otherwise creates and caches
     * a new one and returns it.
     */
    suspend fun getOrCreateClient(userId: String): Client

    /**
     * Same as [getOrCreateClient], for a [userId] that is signing in and has no stored account yet.
     * A newly created [Client] uses the given [environment], where the sign-in started.
     */
    suspend fun getOrCreateClient(userId: String, environment: Environment): Client

    /**
     * Helper function to retrieve a new instance of the [Client] and use it in the given [block].
     * This client is never persisted after the [block] completes.
     *
     * @param userId The used to create the [Client]. If null, the SDK is unassociated with a user.
     * @param accessToken The access token used in network requests.
     * @param environment The server for network requests. If null, the [block] must not make
     * network requests unless [userId] has a stored account.
     */
    suspend fun <T> singleUseClient(
        userId: String? = null,
        accessToken: String? = null,
        environment: Environment?,
        block: suspend Client.() -> T,
    ): T

    /**
     * Clears any resources from the [Client] associated with the given [userId] and removes it
     * from the internal cache.
     */
    fun destroyClient(userId: String?)
}
