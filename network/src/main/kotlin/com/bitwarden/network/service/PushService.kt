package com.bitwarden.network.service

import com.bitwarden.network.model.PushTokenRequest

/**
 * Provides an API for push tokens.
 */
interface PushService {
    /**
     * Updates the user's push token.
     */
    suspend fun putDeviceToken(
        userId: String,
        body: PushTokenRequest,
    ): Result<Unit>
}
