package com.bitwarden.network.service

import com.bitwarden.network.model.AuthRequestTypeJson
import com.bitwarden.network.model.AuthRequestsResponseJson

/**
 * Provides an API for creating a new authentication request.
 */
interface NewAuthRequestService {
    /**
     * Informs the server of a new auth request in order to notify approving devices.
     *
     * An unauthenticated request goes to the API server at [baseApiUrl], where the sign-in started.
     * An authenticated request always goes to the server of the account it belongs to.
     */
    @Suppress("LongParameterList")
    suspend fun createAuthRequest(
        email: String,
        publicKey: String,
        deviceId: String,
        accessCode: String,
        fingerprint: String,
        authRequestType: AuthRequestTypeJson,
        baseApiUrl: String?,
    ): Result<AuthRequestsResponseJson.AuthRequest>

    /**
     * Queries for updates to a given auth request. See [createAuthRequest] for the use of
     * [baseApiUrl].
     */
    suspend fun getAuthRequestUpdate(
        requestId: String,
        accessCode: String,
        isSso: Boolean,
        baseApiUrl: String?,
    ): Result<AuthRequestsResponseJson.AuthRequest>
}
