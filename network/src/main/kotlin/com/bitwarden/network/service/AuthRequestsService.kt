package com.bitwarden.network.service

import com.bitwarden.network.model.AuthRequestsResponseJson

/**
 * Provides an API for interacting with login approval / authentication requests.
 */
interface AuthRequestsService {
    /**
     * Gets the list of auth requests of the account [userId], sent as that account and to its
     * server.
     */
    suspend fun getAuthRequests(userId: String): Result<AuthRequestsResponseJson>

    /**
     * Retrieves an existing auth request to see if a device has approved it. When [userId] is set,
     * the request is sent as that account and to its server, whichever account is active.
     */
    suspend fun getAuthRequest(
        requestId: String,
        userId: String? = null,
    ): Result<AuthRequestsResponseJson.AuthRequest>

    /**
     * Updates an approval request of the account [userId], sent as that account and to its server.
     */
    @Suppress("LongParameterList")
    suspend fun updateAuthRequest(
        userId: String,
        requestId: String,
        key: String,
        masterPasswordHash: String?,
        deviceId: String,
        isApproved: Boolean,
    ): Result<AuthRequestsResponseJson.AuthRequest>
}
