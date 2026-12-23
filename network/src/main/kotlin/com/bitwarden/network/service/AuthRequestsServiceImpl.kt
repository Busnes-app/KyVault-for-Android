package com.bitwarden.network.service

import com.bitwarden.network.api.AuthenticatedAuthRequestsApi
import com.bitwarden.network.interceptor.AuthenticatedUserIdTag
import com.bitwarden.network.model.AuthRequestUpdateRequestJson
import com.bitwarden.network.model.AuthRequestsResponseJson
import com.bitwarden.network.util.toResult

internal class AuthRequestsServiceImpl(
    private val authenticatedAuthRequestsApi: AuthenticatedAuthRequestsApi,
) : AuthRequestsService {
    override suspend fun getAuthRequests(userId: String): Result<AuthRequestsResponseJson> =
        authenticatedAuthRequestsApi
            .getAuthRequests(userIdTag = AuthenticatedUserIdTag(userId = userId))
            .toResult()

    override suspend fun getAuthRequest(
        requestId: String,
        userId: String?,
    ): Result<AuthRequestsResponseJson.AuthRequest> =
        authenticatedAuthRequestsApi
            .getAuthRequest(
                requestId = requestId,
                userIdTag = userId?.let { AuthenticatedUserIdTag(userId = it) },
            )
            .toResult()

    override suspend fun updateAuthRequest(
        userId: String,
        requestId: String,
        key: String,
        masterPasswordHash: String?,
        deviceId: String,
        isApproved: Boolean,
    ): Result<AuthRequestsResponseJson.AuthRequest> =
        authenticatedAuthRequestsApi
            .updateAuthRequest(
                userId = requestId,
                body = AuthRequestUpdateRequestJson(
                    key = key,
                    masterPasswordHash = masterPasswordHash,
                    deviceId = deviceId,
                    isApproved = isApproved,
                ),
                userIdTag = AuthenticatedUserIdTag(userId = userId),
            )
            .toResult()
}
