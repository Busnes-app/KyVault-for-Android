package com.x8bit.bitwarden.ky.keyring

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Three-tier refresh failure classifier for Krotri Vault Android
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.6 and §7.9 Test A4).
 *
 * Unknown always maps to [Tier.TIER_2_UNKNOWN_OR_REFUSED] (fail closed: wipe cached user key,
 * Keystore alias, and tokens while retaining the encrypted local vault DB).
 */
object VaultRefreshTierClassifier {

    enum class Tier {
        /** Confirmed revocation (`ky_error: "device_revoked"`): wipe key, alias, tokens, and local DB. */
        TIER_1_CONFIRMED_REVOCATION,

        /** Unknown or refused (default): wipe key, alias, and tokens; keep encrypted local DB. */
        TIER_2_UNKNOWN_OR_REFUSED,

        /** Explicitly expired (`ky_error: "session_expired"`) or transient (`5xx`, `429`, no answer): keep cached key. */
        TIER_3_EXPIRED_OR_TRANSIENT,
    }

    private val json = Json { ignoreUnknownKeys = true }

    /**
     * Classifies an HTTP response from `POST /identity/connect/token` (`grant_type=refresh_token`).
     *
     * @param statusCode HTTP status code, or `null` if a transport/TLS/timeout failure occurred before any answer.
     * @param responseBody Raw HTTP response body, if any.
     */
    fun classify(statusCode: Int?, responseBody: String?): Tier {
        // No answer before transport/timeout/DNS/TLS failure -> Tier 3.
        if (statusCode == null) {
            return Tier.TIER_3_EXPIRED_OR_TRANSIENT
        }
        // Any 5xx or 429 -> Tier 3.
        if (statusCode == 429 || statusCode in 500..599) {
            return Tier.TIER_3_EXPIRED_OR_TRANSIENT
        }
        // Only HTTP 400 with exact `ky_error` values can leave Tier 2.
        if (statusCode == 400 && !responseBody.isNullOrEmpty()) {
            val kyError = extractExactKyError(responseBody)
            return when (kyError) {
                "device_revoked" -> Tier.TIER_1_CONFIRMED_REVOCATION
                "session_expired" -> Tier.TIER_3_EXPIRED_OR_TRANSIENT
                else -> Tier.TIER_2_UNKNOWN_OR_REFUSED
            }
        }
        return Tier.TIER_2_UNKNOWN_OR_REFUSED
    }

    private fun extractExactKyError(body: String): String? {
        val parsed = runCatching { json.parseToJsonElement(body) }.getOrNull() as? JsonObject
            ?: return null
        val errorPrim = parsed["error"] as? JsonPrimitive
        if (errorPrim?.isString != true || errorPrim.contentOrNull != "invalid_grant") {
            return null
        }
        val kyPrim = parsed["ky_error"] as? JsonPrimitive ?: return null
        return if (kyPrim.isString) kyPrim.contentOrNull else null
    }
}
