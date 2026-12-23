package com.x8bit.bitwarden.data.auth.manager

import com.bitwarden.data.repository.model.Environment
import com.x8bit.bitwarden.data.auth.manager.model.AuthRequest
import com.x8bit.bitwarden.data.auth.manager.model.AuthRequestResult
import com.x8bit.bitwarden.data.auth.manager.model.AuthRequestType
import com.x8bit.bitwarden.data.auth.manager.model.AuthRequestUpdatesResult
import com.x8bit.bitwarden.data.auth.manager.model.AuthRequestsResult
import com.x8bit.bitwarden.data.auth.manager.model.AuthRequestsUpdatesResult
import com.x8bit.bitwarden.data.auth.manager.model.CreateAuthRequestResult
import kotlinx.coroutines.flow.Flow

/**
 * A manager class for handling authentication for logging in with remote device.
 */
interface AuthRequestManager {
    /**
     * Creates a new authentication request and then continues to emit updates over time. All of it
     * uses the [environment] where the sign-in started, except for the SSO types: these belong to
     * the signed-in account and use the server of that account.
     */
    fun createAuthRequestWithUpdates(
        email: String,
        authRequestType: AuthRequestType,
        environment: Environment,
    ): Flow<CreateAuthRequestResult>

    /**
     * Get an auth request of the account [userId] by its [fingerprint] and emits updates for that
     * request.
     */
    fun getAuthRequestByFingerprintFlow(
        fingerprint: String,
        userId: String,
    ): Flow<AuthRequestUpdatesResult>

    /**
     * Get an auth request of the account [userId] by its request ID and emits updates for that
     * request.
     */
    fun getAuthRequestByIdFlow(
        requestId: String,
        userId: String,
    ): Flow<AuthRequestUpdatesResult>

    /**
     * Get all auth requests of the account [userId] and emits updates over time, including when a
     * passwordless push for that account indicates the list changed.
     */
    fun getAuthRequestsWithUpdates(userId: String): Flow<AuthRequestsUpdatesResult>

    /**
     * Get an [AuthRequest] by its request ID.
     */
    suspend fun getAuthRequestIfApproved(
        requestId: String,
        userId: String,
    ): Result<AuthRequest>

    /**
     * Get a list of the [AuthRequest]s of the account [userId].
     */
    suspend fun getAuthRequests(userId: String): AuthRequestsResult

    /**
     * Approves or declines the request corresponding to this [requestId] based on [publicKey]
     * according to [isApproved]. The request belongs to the account [userId], which answers it
     * whichever account is active.
     */
    suspend fun updateAuthRequest(
        userId: String,
        requestId: String,
        masterPasswordHash: String?,
        publicKey: String,
        isApproved: Boolean,
    ): AuthRequestResult
}
