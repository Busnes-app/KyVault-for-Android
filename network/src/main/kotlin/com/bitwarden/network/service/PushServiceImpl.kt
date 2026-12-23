package com.bitwarden.network.service

import com.bitwarden.network.api.PushApi
import com.bitwarden.network.interceptor.AuthenticatedUserIdTag
import com.bitwarden.network.model.PushTokenRequest
import com.bitwarden.network.util.toResult

/**
 * Default implementation of [PushService].
 */
internal class PushServiceImpl(
    private val pushApi: PushApi,
    private val appId: String,
) : PushService {
    override suspend fun putDeviceToken(
        userId: String,
        body: PushTokenRequest,
    ): Result<Unit> =
        pushApi
            .putDeviceToken(
                appId = appId,
                body = body,
                userIdTag = AuthenticatedUserIdTag(userId = userId),
            )
            .toResult()
}
