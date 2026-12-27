package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.network.model.AccountKeysJson
import com.bitwarden.network.model.KdfTypeJson
import com.bitwarden.network.model.MasterPasswordPolicyOptionsJson
import com.bitwarden.network.model.UserDecryptionOptionsJson
import com.x8bit.bitwarden.data.platform.datasource.network.util.HEADER_VALUE_CLIENT_NAME
import com.x8bit.bitwarden.data.platform.datasource.network.util.HEADER_VALUE_CLIENT_VERSION
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * HTTP client for KyVault-backend's hosted Android keyring endpoints
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.2–§7.3).
 *
 * Security invariants:
 * - Redirects are disabled (`followRedirects(false)`, `followSslRedirects(false)`) so tokens and
 *   bodies never follow a redirect off the pinned origin.
 * - Never logs request/response bodies, bearer tokens, nonces, or codes.
 */
class VaultKeyringApiClient(
    private val httpClient: OkHttpClient = defaultHttpClient(),
    private val json: Json = defaultJson(),
) {
    @Serializable
    private data class DeviceStatusRequest(
        @SerialName("refresh_token") val refreshToken: String,
    )

    @Serializable
    data class NativeStartRequest(
        @SerialName("keyring_pk") val keyringPk: String,
        @SerialName("code_challenge") val codeChallenge: String,
        @SerialName("vault_code_challenge") val vaultCodeChallenge: String,
        @SerialName("state") val state: String,
        @SerialName("fresh") val fresh: Boolean,
    )

    @Serializable
    data class NativeStartResponse(
        @SerialName("authorize_url") val authorizeUrl: String,
        @SerialName("redirect_uri") val redirectUri: String,
    )

    @Serializable
    data class NativeExchangeRequest(
        @SerialName("code") val code: String,
        @SerialName("state") val state: String,
        @SerialName("code_verifier") val codeVerifier: String,
        @SerialName("keyring_pk") val keyringPk: String,
    )

    @Serializable
    data class NativeExchangeResponse(
        @SerialName("code") val code: String = "",
        @SerialName("state") val state: String? = null,
    )

    @Serializable
    internal data class BindingResponseJson(
        @SerialName("handoff_expected") val handoffExpected: Boolean = false,
        @SerialName("issuer") val issuer: String = "",
        @SerialName("org_id") val orgId: String = "",
        @SerialName("user_id") val userId: String = "",
        @SerialName("client_id") val clientId: String = "",
        @SerialName("redirect_uri") val redirectUri: String = "",
        @SerialName("code") val code: String = "",
        @SerialName("nonce") val nonce: String = "",
        @SerialName("keyring_pk") val keyringPk: String = "",
        @SerialName("delivered") val delivered: Boolean = false,
        @SerialName("allowance") val allowance: Boolean = false,
    )

    @Serializable
    data class KeyringEnvelopeResponse(
        @SerialName("keyVersion") val keyVersion: Int,
        @SerialName("keyringUserKey") val keyringUserKey: String,
        @SerialName("hasMasterPassword") val hasMasterPassword: Boolean = false,
    ) {
        fun decodeEnvelopeBytes(): ByteArray = Base64.getDecoder().decode(keyringUserKey)
    }

    @Serializable
    data class InitializeRequest(
        @SerialName("keyringUserKey") val keyringUserKey: String,
        @SerialName("keyVersion") val keyVersion: Int,
        @SerialName("userKeyId") val userKeyId: String,
        @SerialName("accountKeys") val accountKeys: JsonElement,
    )

    /** Form parameters for `POST /identity/connect/token` authorization-code exchange. */
    data class VaultTokenExchangeRequest(
        val vaultCode: String,
        val vaultCodeVerifier: String,
        val redirectUri: String,
        val deviceIdentifier: String,
        val deviceName: String,
        val deviceType: String = ANDROID_DEVICE_TYPE,
    )

    /** Decoded response from `POST /identity/connect/token`. */
    @Serializable
    data class VaultTokenExchangeResponse(
        @SerialName("access_token") val accessToken: String = "",
        @SerialName("refresh_token") val refreshToken: String? = null,
        @SerialName("token_type") val tokenType: String = "Bearer",
        @SerialName("expires_in") val expiresInSeconds: Int = 3600,
        @SerialName("scope") val scope: String? = null,
        @SerialName("Key") val key: String? = null,
        @SerialName("PrivateKey") val privateKey: String? = null,
        @SerialName("AccountKeys") val accountKeys: AccountKeysJson? = null,
        @SerialName("Kdf") val kdfType: KdfTypeJson = KdfTypeJson.PBKDF2_SHA256,
        @SerialName("KdfIterations") val kdfIterations: Int? = null,
        @SerialName("KdfMemory") val kdfMemory: Int? = null,
        @SerialName("KdfParallelism") val kdfParallelism: Int? = null,
        @SerialName("ForcePasswordReset") val shouldForcePasswordReset: Boolean = false,
        @SerialName("MasterPasswordPolicy")
        val masterPasswordPolicyOptions: MasterPasswordPolicyOptionsJson? = null,
        @SerialName("UserDecryptionOptions")
        val userDecryptionOptions: UserDecryptionOptionsJson? = null,
    ) {
        /** Whether this answer came with account keys, whatever they are worth. */
        val hasAccountKeys: Boolean
            get() = accountKeys != null || !privateKey.isNullOrBlank()

        /** The complete V2 account keys of this answer, or `null`. Never falls back to V1. */
        fun resolveCryptographicStateOrNull(): WrappedAccountCryptographicState.V2? =
            accountKeys.toCompleteV2StateOrNull()
    }

    @Serializable
    private data class AccountKeysResponse(
        @SerialName("accountKeys") val accountKeys: AccountKeysJson? = null,
    )

    sealed class InitializeOutcome {
        data object Initialized : InitializeOutcome()
        /** Another device won the first-open race (`409`); caller must fetch `GET /api/tenancy/keyring`. */
        data object AlreadyInitialized : InitializeOutcome()
        data class Failed(val statusCode: Int, val message: String) : InitializeOutcome()
    }

    sealed class GetKeyringOutcome {
        data class Found(val envelope: KeyringEnvelopeResponse) : GetKeyringOutcome()
        data object NotInitialized : GetKeyringOutcome()
        data class Failed(val statusCode: Int, val message: String) : GetKeyringOutcome()
    }

    /** What the server said about a sign-in. The reasons are `null` if the body can't be read. */
    data class DeviceStatus(
        val statusCode: Int,
        val error: String? = null,
        val kyError: String? = null,
    ) {
        /** Whether this confirms that the account was disabled or removed. */
        val isEnded: Boolean
            get() = statusCode == HTTP_UNAUTHORIZED &&
                error == "invalid_grant" &&
                kyError == "device_revoked"
    }

    /**
     * Asks whether the sign-in with this refresh token still has access, without using the token
     * up. Returns `null` without an answer.
     */
    fun deviceStatus(
        origin: String,
        refreshToken: String,
        limitMs: Long = DEVICE_STATUS_LIMIT_MS,
    ): DeviceStatus? {
        val body = json
            .encodeToString(DeviceStatusRequest.serializer(), DeviceStatusRequest(refreshToken))
            .toRequestBody(JSON_MEDIA_TYPE)
        val req = Request.Builder()
            .url("${origin.trimEnd('/')}/api/tenancy/device-status")
            .header("Cache-Control", "no-store")
            .post(body)
            .build()
        return try {
            httpClient
                .newCall(req)
                .apply { timeout().timeout(limitMs, TimeUnit.MILLISECONDS) }
                .execute()
                .use { it.toDeviceStatus() }
        } catch (_: IOException) {
            null
        }
    }

    private fun Response.toDeviceStatus(): DeviceStatus {
        // The status counts without its reason too. Only a complete, valid body gives one.
        val body = try {
            readBoundedBody(this)
                .also { VaultKeyringJsonGuard.validateJsonPayload(raw = it, json = json) }
                .let { json.parseToJsonElement(it) as? JsonObject }
        } catch (_: IOException) {
            null
        } catch (_: SerializationException) {
            null
        } catch (_: VaultKeyringException) {
            null
        }
        fun field(name: String): String? =
            (body?.get(name) as? JsonPrimitive)?.takeIf { it.isString }?.content
        return DeviceStatus(
            statusCode = code,
            error = field("error"),
            kyError = field("ky_error"),
        )
    }

    fun nativeStart(
        origin: String,
        request: NativeStartRequest,
    ): NativeStartResponse {
        val url = "${origin.trimEnd('/')}/identity/connect/native/start"
        val body = json.encodeToString(NativeStartRequest.serializer(), request)
            .toRequestBody(JSON_MEDIA_TYPE)
        val req = Request.Builder()
            .url(url)
            .header("Cache-Control", "no-store")
            .post(body)
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                val raw = readBoundedBody(resp)
                if (!resp.isSuccessful) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.UNAVAILABLE,
                        "Native start failed with HTTP ${resp.code}.",
                    )
                }
                VaultKeyringJsonGuard.validateJsonPayload(raw = raw, json = json)
                try {
                    json.decodeFromString(NativeStartResponse.serializer(), raw)
                } catch (e: SerializationException) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Native start response was malformed.",
                        e,
                    )
                }
            }
        } catch (e: IOException) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Native start failed due to network error.",
                e,
            )
        }
    }

    fun nativeExchange(
        origin: String,
        request: NativeExchangeRequest,
    ): NativeExchangeResponse {
        val url = "${origin.trimEnd('/')}/identity/connect/native/exchange"
        val body = json.encodeToString(NativeExchangeRequest.serializer(), request)
            .toRequestBody(JSON_MEDIA_TYPE)
        val req = Request.Builder()
            .url(url)
            .header("Cache-Control", "no-store")
            .post(body)
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                val raw = readBoundedBody(resp)
                if (!resp.isSuccessful) {
                    val code = if (resp.code == 400 || resp.code == 404) {
                        VaultKeyringErrorCode.CODE_EXPIRED
                    } else {
                        VaultKeyringErrorCode.UNAVAILABLE
                    }
                    throw VaultKeyringException(code, "Native exchange failed with HTTP ${resp.code}.")
                }
                VaultKeyringJsonGuard.validateJsonPayload(raw = raw, json = json)
                val parsed = try {
                    json.decodeFromString(NativeExchangeResponse.serializer(), raw)
                } catch (e: SerializationException) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Native exchange response was malformed.",
                        e,
                    )
                }
                val returnedState = parsed.state
                val stateMatches = !returnedState.isNullOrBlank() &&
                    MessageDigest.isEqual(
                        returnedState.toByteArray(StandardCharsets.UTF_8),
                        request.state.toByteArray(StandardCharsets.UTF_8),
                    )
                if (parsed.code.isBlank() || !stateMatches) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Native exchange response state mismatch.",
                    )
                }
                parsed
            }
        } catch (e: IOException) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Native exchange failed due to network error.",
                e,
            )
        }
    }

    fun claimBinding(
        origin: String,
        accessToken: String,
    ): VaultKeyringBinding {
        val url = "${origin.trimEnd('/')}/api/tenancy/keyring/binding"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .header("Cache-Control", "no-store")
            .post("".toRequestBody(JSON_MEDIA_TYPE))
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                val raw = readBoundedBody(resp)
                if (resp.code == 404) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.BINDING_EXPIRED,
                        "Keyring sign-in binding expired or already consumed.",
                    )
                }
                if (!resp.isSuccessful) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.UNAVAILABLE,
                        "Claiming keyring binding failed with HTTP ${resp.code}.",
                    )
                }
                VaultKeyringJsonGuard.validateJsonPayload(raw = raw, json = json)
                val parsed = try {
                    json.decodeFromString(BindingResponseJson.serializer(), raw)
                } catch (e: SerializationException) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Keyring binding response was malformed.",
                        e,
                    )
                }
                val requiredBindingFields = listOf(
                    parsed.issuer,
                    parsed.orgId,
                    parsed.userId,
                    parsed.clientId,
                    parsed.redirectUri,
                    parsed.code,
                    parsed.nonce,
                    parsed.keyringPk,
                )
                if (parsed.handoffExpected && requiredBindingFields.any { it.isBlank() }) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Keyring binding response is missing required fields.",
                    )
                }
                VaultKeyringBinding(
                    handoffExpected = parsed.handoffExpected,
                    issuer = parsed.issuer,
                    orgId = parsed.orgId,
                    userId = parsed.userId,
                    clientId = parsed.clientId,
                    redirectUri = parsed.redirectUri,
                    code = parsed.code,
                    nonce = parsed.nonce,
                    keyringPk = parsed.keyringPk,
                    delivered = parsed.delivered,
                    allowance = parsed.allowance,
                )
            }
        } catch (e: IOException) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Claiming keyring binding failed due to network error.",
                e,
            )
        }
    }

    fun getKeyring(
        origin: String,
        accessToken: String,
    ): GetKeyringOutcome {
        val url = "${origin.trimEnd('/')}/api/tenancy/keyring"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .header("Cache-Control", "no-store")
            .get()
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                val raw = readBoundedBody(resp)
                when {
                    resp.isSuccessful -> {
                        VaultKeyringJsonGuard.validateJsonPayload(raw = raw, json = json)
                        GetKeyringOutcome.Found(
                            json.decodeFromString(KeyringEnvelopeResponse.serializer(), raw),
                        )
                    }
                    resp.code == 404 -> GetKeyringOutcome.NotInitialized
                    else -> GetKeyringOutcome.Failed(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: VaultKeyringException) {
            GetKeyringOutcome.Failed(0, e.message ?: "Invalid keyring response")
        } catch (e: SerializationException) {
            GetKeyringOutcome.Failed(0, "Malformed keyring response")
        } catch (e: IOException) {
            GetKeyringOutcome.Failed(0, e.message ?: "Network error")
        }
    }

    /**
     * Exchanges the one-time `vault_code` and `vault_code_verifier` for a Vault OAuth token
     * against `POST /identity/connect/token` (`application/x-www-form-urlencoded`, redirects
     * disabled). Names the client and its version, as every other sign-in does.
     */
    @Suppress("ThrowsCount")
    fun exchangeVaultCode(
        origin: String,
        request: VaultTokenExchangeRequest,
    ): VaultTokenExchangeResponse {
        val url = "${origin.trimEnd('/')}/identity/connect/token"
        val formBody = FormBody.Builder()
            .add("grant_type", "authorization_code")
            .add("scope", "api offline_access")
            .add("client_id", "mobile")
            .add("code", request.vaultCode)
            .add("code_verifier", request.vaultCodeVerifier)
            .add("redirect_uri", request.redirectUri)
            .add("device_identifier", request.deviceIdentifier)
            .add("device_name", request.deviceName)
            .add("device_type", request.deviceType)
            .build()
        val req = Request.Builder()
            .url(url)
            .header("Cache-Control", "no-store")
            .header("Accept", "application/json")
            .header("Bitwarden-Client-Name", HEADER_VALUE_CLIENT_NAME)
            .header("Bitwarden-Client-Version", HEADER_VALUE_CLIENT_VERSION)
            .post(formBody)
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                parseTokenExchangeResponse(resp)
            }
        } catch (e: IOException) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Vault token exchange failed due to network error.",
                e,
            )
        }
    }

    private fun parseTokenExchangeResponse(resp: Response): VaultTokenExchangeResponse {
        val raw = readBoundedBody(resp)
        if (!resp.isSuccessful) {
            val code = if (resp.code == HTTP_BAD_REQUEST || resp.code == HTTP_UNAUTHORIZED) {
                VaultKeyringErrorCode.CODE_EXPIRED
            } else {
                VaultKeyringErrorCode.UNAVAILABLE
            }
            throw VaultKeyringException(
                code,
                "Vault token exchange failed with HTTP ${resp.code}.",
            )
        }
        VaultKeyringJsonGuard.validateJsonPayload(raw = raw, json = json)
        val parsed = try {
            json.decodeFromString(VaultTokenExchangeResponse.serializer(), raw)
        } catch (e: SerializationException) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "Vault token exchange response was malformed.",
                e,
            )
        }
        if (parsed.accessToken.isBlank()) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "Vault token exchange response missing access_token.",
            )
        }
        return parsed
    }

    /**
     * Fetches the account's keys from `GET /api/accounts/keys`, for a sign-in that began before
     * another device set the vault up. Returns `null` unless the answer has complete V2 keys, and
     * throws [VaultKeyringErrorCode.UNAVAILABLE] without a usable answer.
     */
    fun fetchAccountCryptographicState(
        origin: String,
        accessToken: String,
    ): WrappedAccountCryptographicState.V2? {
        val req = Request.Builder()
            .url("${origin.trimEnd('/')}/api/accounts/keys")
            .header("Authorization", "Bearer $accessToken")
            .header("Cache-Control", "no-store")
            .get()
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                when {
                    resp.isSuccessful -> resp.toCompleteV2StateOrNull()
                    resp.code == HTTP_NOT_FOUND -> null
                    else -> throw VaultKeyringException(
                        VaultKeyringErrorCode.UNAVAILABLE,
                        "Fetching the account keys failed with HTTP ${resp.code}.",
                    )
                }
            }
        } catch (e: IOException) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Fetching the account keys failed due to network error.",
                e,
            )
        }
    }

    private fun Response.toCompleteV2StateOrNull(): WrappedAccountCryptographicState.V2? = try {
        val raw = readBoundedBody(this)
        VaultKeyringJsonGuard.validateJsonPayload(raw = raw, json = json)
        json
            .decodeFromString(AccountKeysResponse.serializer(), raw)
            .accountKeys
            .toCompleteV2StateOrNull()
    } catch (_: VaultKeyringException) {
        null
    } catch (_: SerializationException) {
        null
    }

    fun initialize(
        origin: String,
        accessToken: String,
        request: InitializeRequest,
    ): InitializeOutcome {
        val url = "${origin.trimEnd('/')}/api/tenancy/keyring/initialize"
        val body = json.encodeToString(InitializeRequest.serializer(), request)
            .toRequestBody(JSON_MEDIA_TYPE)
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .header("Cache-Control", "no-store")
            .post(body)
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                when {
                    resp.isSuccessful -> InitializeOutcome.Initialized
                    resp.code == 409 -> InitializeOutcome.AlreadyInitialized
                    else -> InitializeOutcome.Failed(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: IOException) {
            InitializeOutcome.Failed(0, e.message ?: "Network error")
        }
    }

    private fun readBoundedBody(resp: Response): String {
        val maxBytes = VaultKeyringJsonGuard.MAX_API_JSON_BYTES.toLong()
        val source = resp.body.source()
        if (source.request(maxBytes + 1L)) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "Response body exceeds maximum allowed size.",
            )
        }
        return source.readString(StandardCharsets.UTF_8)
    }

    companion object {
        private const val ANDROID_DEVICE_TYPE = "0"
        internal const val DEVICE_STATUS_LIMIT_MS: Long = 30_000L
        private const val HTTP_BAD_REQUEST = 400
        private const val HTTP_UNAUTHORIZED = 401
        private const val HTTP_NOT_FOUND = 404
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()

        @OptIn(ExperimentalSerializationApi::class)
        fun defaultJson(): Json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
            explicitNulls = false
        }
    }
}
