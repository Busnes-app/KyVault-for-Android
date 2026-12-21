package com.x8bit.bitwarden.ky.keyring

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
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
    data class NativeStartRequest(
        @SerialName("keyring_pk") val keyringPk: String,
        @SerialName("code_challenge") val codeChallenge: String,
        @SerialName("vault_code_challenge") val vaultCodeChallenge: String,
        @SerialName("state") val state: String,
        @SerialName("fresh") val fresh: Boolean = false,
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
        @SerialName("publicKey") val publicKey: String,
        @SerialName("encryptedPrivateKey") val encryptedPrivateKey: String,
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
                val raw = resp.body.string()
                if (!resp.isSuccessful) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.UNAVAILABLE,
                        "Native start failed with HTTP ${resp.code}.",
                    )
                }
                if (VaultKeyringProtocol.hasDuplicateJsonObjectKeys(raw, json)) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Native start response contains duplicate JSON keys.",
                    )
                }
                json.decodeFromString(NativeStartResponse.serializer(), raw)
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
                val raw = resp.body.string()
                if (!resp.isSuccessful) {
                    val code = if (resp.code == 400 || resp.code == 404) {
                        VaultKeyringErrorCode.CODE_EXPIRED
                    } else {
                        VaultKeyringErrorCode.UNAVAILABLE
                    }
                    throw VaultKeyringException(code, "Native exchange failed with HTTP ${resp.code}.")
                }
                if (VaultKeyringProtocol.hasDuplicateJsonObjectKeys(raw, json)) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Native exchange response contains duplicate JSON keys.",
                    )
                }
                val parsed = json.decodeFromString(NativeExchangeResponse.serializer(), raw)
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
                val raw = resp.body.string()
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
                if (VaultKeyringProtocol.hasDuplicateJsonObjectKeys(raw, json)) {
                    throw VaultKeyringException(
                        VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Keyring binding response contains duplicate JSON keys.",
                    )
                }
                val parsed = json.decodeFromString(BindingResponseJson.serializer(), raw)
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
                val raw = resp.body.string()
                when {
                    resp.isSuccessful -> {
                        if (VaultKeyringProtocol.hasDuplicateJsonObjectKeys(raw, json)) {
                            GetKeyringOutcome.Failed(resp.code, "Duplicate JSON keys in keyring response")
                        } else {
                            GetKeyringOutcome.Found(
                                json.decodeFromString(KeyringEnvelopeResponse.serializer(), raw),
                            )
                        }
                    }
                    resp.code == 404 -> GetKeyringOutcome.NotInitialized
                    else -> GetKeyringOutcome.Failed(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: IOException) {
            GetKeyringOutcome.Failed(0, e.message ?: "Network error")
        }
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

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        fun defaultHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()

        fun defaultJson(): Json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }
    }
}
