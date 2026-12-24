package com.x8bit.bitwarden.ky.keyring

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Classifies a failed token refresh of a Krotri keyring account. Only [Tier.ENDED] can delete
 * anything.
 *
 * The Vault server answers every refused refresh with `400 {"error":"invalid_grant"}`, so only
 * that counts as a refusal. Anything else comes from a fault or from something in between.
 */
object VaultRefreshTierClassifier {

    enum class Tier {
        /** `ky_error: "device_revoked"`: the account was disabled or removed. */
        ENDED,

        /** `ky_error: "org_not_active"`: access pauses until the organisation is active again. */
        SUSPENDED,

        /**
         * The server refused the session without those reasons (`signed_out` too): access pauses until a new sign-in.
         */
        REFUSED,

        /**
         * `ky_error: "session_expired"`: the account is in order and cached unlock keeps working,
         * but this is no success, so access pauses 24 hours after the last one.
         */
        EXPIRED,

        /** No usable answer: access pauses 24 hours after the last success. */
        UNAVAILABLE,
    }

    private const val HTTP_BAD_REQUEST = 400

    private val json = Json { ignoreUnknownKeys = true }

    /**
     * Classifies an already-parsed HTTP response from `POST /identity/connect/token`
     * (`grant_type=refresh_token`) without re-encoding fields as JSON.
     */
    fun classifyParsed(
        statusCode: Int?,
        error: String?,
        kyError: String?,
    ): Tier = when {
        statusCode != HTTP_BAD_REQUEST || error != "invalid_grant" -> Tier.UNAVAILABLE
        kyError == "session_expired" -> Tier.EXPIRED
        kyError == "device_revoked" -> Tier.ENDED
        kyError == "org_not_active" -> Tier.SUSPENDED
        else -> Tier.REFUSED
    }

    /**
     * Classifies an HTTP response from `POST /identity/connect/token` (`grant_type=refresh_token`).
     *
     * @param statusCode HTTP status code, or `null` if a transport/TLS/timeout failure occurred before any answer.
     * @param responseBody Raw HTTP response body, if any.
     */
    fun classify(statusCode: Int?, responseBody: String?): Tier {
        val parsed = responseBody
            ?.let { runCatching { json.parseToJsonElement(it) }.getOrNull() } as? JsonObject
        fun field(name: String): String? =
            (parsed?.get(name) as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
        return classifyParsed(
            statusCode = statusCode,
            error = field("error"),
            kyError = field("ky_error"),
        )
    }
}
