package com.x8bit.bitwarden.ky.keyring

import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

data class VaultKeyringBinding(
    val handoffExpected: Boolean,
    val issuer: String,
    val orgId: String,
    val userId: String,
    val clientId: String,
    val redirectUri: String,
    val code: String,
    val nonce: String,
    val keyringPk: String,
    val delivered: Boolean = false,
    val allowance: Boolean = false,
)

data class VaultHandoffFragment(
    val kh: ByteArray,
    val khPk: String,
    val keyVersion: Int,
    val keyringVersion: String,
) {
    fun wipe() {
        kh.fill(0)
    }
}

data class PendingVaultNativeFlow(
    val vaultOrigin: String,
    val expectedVaultHost: String,
    val expectedIssuer: String,
    val expectedClientId: String,
    val redirectUri: String,
    val state: String,
    val keyringPk: String,
    val seed: ByteArray,
    val idpCodeVerifier: String,
    val idpCodeChallenge: String,
    val vaultCodeVerifier: String,
    val vaultCodeChallenge: String,
    val expiresAtMonotonicMs: Long,
    val fresh: Boolean = false,
) {
    fun wipe() {
        seed.fill(0)
    }
}

sealed class VaultCallbackParseResult {
    /** Missing/mismatched state or wrong scheme/host/path: MUST NOT touch live pending seed. */
    data object Ignored : VaultCallbackParseResult()

    data class OAuthError(
        val state: String,
        val error: String,
        val errorDescription: String,
    ) : VaultCallbackParseResult()

    data class Success(
        val state: String,
        val code: String,
        val fragment: VaultHandoffFragment?,
    ) : VaultCallbackParseResult()

    data class FragmentRejected(
        val state: String,
        val code: VaultKeyringErrorCode,
        val message: String,
    ) : VaultCallbackParseResult()
}

/**
 * Pure-JVM Wave 3 native Android keyring handoff protocol for Krotri Vault
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.1–§7.3).
 */
object VaultKeyringProtocol {
    const val CALLBACK_PATH = "/auth/android/callback"
    const val XWING_MARKER = "xwing:1"
    const val XWING_PK_B64_LEN = 1622
    const val XWING_PACKET_BYTES = 1 + VaultXWing.ENCAPSULATION_BYTES + 32 + 16 // 1169
    const val SUBKEY_BYTES = 32

    /** Matches `KyVault-backend` `NATIVE_FLOW_TTL = 18 min` (Spec §7.2). */
    const val SEED_TTL_MS = 18L * 60L * 1000L

    private val UUID_RE = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    private val B64URL_RE = Regex("^[A-Za-z0-9_-]+$")
    private val random = SecureRandom()

    data class EphemeralCredentials(
        val seed: ByteArray,
        val keyringPk: String,
        val state: String,
        val idpCodeVerifier: String,
        val idpCodeChallenge: String,
        val vaultCodeVerifier: String,
        val vaultCodeChallenge: String,
    ) {
        fun wipe() {
            seed.fill(0)
        }
    }

    fun generateEphemeralCredentials(): EphemeralCredentials {
        val seed = ByteArray(VaultXWing.SEED_BYTES)
        random.nextBytes(seed)
        val priv = VaultXWing.fromSeed(seed)
        val keyringPk = try {
            encodeBase64UrlNoPad(priv.publicKey.bytes)
        } finally {
            priv.wipe()
        }
        require(keyringPk.length == XWING_PK_B64_LEN) { "Unexpected X-Wing public key length: ${keyringPk.length}" }

        val stateBytes = ByteArray(32).also { random.nextBytes(it) }
        val state = encodeBase64UrlNoPad(stateBytes)
        stateBytes.fill(0)

        val (idpVerifier, idpChallenge) = generatePkcePair()
        val (vaultVerifier, vaultChallenge) = generatePkcePair()

        return EphemeralCredentials(
            seed = seed,
            keyringPk = keyringPk,
            state = state,
            idpCodeVerifier = idpVerifier,
            idpCodeChallenge = idpChallenge,
            vaultCodeVerifier = vaultVerifier,
            vaultCodeChallenge = vaultChallenge,
        )
    }

    private fun generatePkcePair(): Pair<String, String> {
        val verifierBytes = ByteArray(32).also { random.nextBytes(it) }
        val verifier = encodeBase64UrlNoPad(verifierBytes)
        verifierBytes.fill(0)
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(verifier.toByteArray(StandardCharsets.US_ASCII))
        return verifier to encodeBase64UrlNoPad(digest)
    }

    /**
     * Validates an `authorize_url` returned by `POST /identity/connect/native/start` before
     * storing the pending flow or opening Custom Tabs (Spec §7.1–§7.2).
     */
    fun assertNativeAuthorizeUrl(
        rawUrl: String,
        expectedIssuerOrigin: String,
        expectedRedirectUri: String,
        expectedKeyringPk: String,
        expectedCodeChallenge: String,
        expectedState: String,
        allowLoopbackHttp: Boolean = false,
    ): String {
        val uri = try {
            URI(rawUrl)
        } catch (e: Exception) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Malformed authorize URL.", e)
        }
        val issuer = try {
            URI(expectedIssuerOrigin)
        } catch (e: Exception) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Malformed issuer origin.", e)
        }
        val scheme = uri.scheme?.lowercase() ?: ""
        val issuerScheme = issuer.scheme?.lowercase() ?: ""
        val allowedScheme = scheme == "https" || (allowLoopbackHttp && scheme == "http" && isLoopback(uri.host))
        if (!allowedScheme || scheme != issuerScheme) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL scheme rejected.")
        }
        if (uri.userInfo != null || uri.rawFragment != null) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_AUTHORIZE_URL,
                "Authorize URL must not contain credentials or fragment.",
            )
        }
        if (!originEquals(uri, issuer)) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_AUTHORIZE_URL,
                "Authorize URL origin does not match issuer.",
            )
        }
        val params = try {
            parseQueryMulti(uri.rawQuery)
        } catch (e: IllegalArgumentException) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_AUTHORIZE_URL,
                "Malformed query encoding in authorize URL.",
                e,
            )
        }
        fun single(name: String): String {
            val values = params[name]
            if (values == null || values.size != 1 || values[0].isEmpty()) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.INVALID_AUTHORIZE_URL,
                    "Authorize URL missing single $name.",
                )
            }
            return values[0]
        }
        if (single("keyring_pk") != expectedKeyringPk) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL keyring_pk mismatch.")
        }
        if (single("code_challenge") != expectedCodeChallenge) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL code_challenge mismatch.")
        }
        if (single("code_challenge_method") != "S256") {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL must use S256 PKCE.")
        }
        if (single("redirect_uri") != expectedRedirectUri) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL redirect_uri mismatch.")
        }
        if (single("state") != expectedState) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL state mismatch.")
        }
        val prompts = params["prompt"].orEmpty()
        if (prompts.any { p -> p.split(' ').any { it.equals("none", ignoreCase = true) } }) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL must not use prompt=none.")
        }
        return rawUrl
    }

    /**
     * Parses an App Link callback URI delivered to `VaultKeyringCallbackActivity`.
     * Validates scheme/host/path AND constant-time `state` equality BEFORE returning anything
     * other than [VaultCallbackParseResult.Ignored], so a forged Intent cannot wipe a live seed.
     */
    fun parseCallbackUri(
        rawUri: String?,
        expectedHost: String,
        expectedPath: String = CALLBACK_PATH,
        expectedState: String?,
        allowLoopbackHttp: Boolean = false,
    ): VaultCallbackParseResult {
        if (rawUri.isNullOrBlank() || expectedState.isNullOrBlank()) return VaultCallbackParseResult.Ignored
        val hashIdx = rawUri.indexOf('#')
        val basePart = if (hashIdx >= 0) rawUri.substring(0, hashIdx) else rawUri
        val rawFragment = if (hashIdx >= 0) rawUri.substring(hashIdx + 1) else null
        val uri = try {
            URI(basePart)
        } catch (_: Exception) {
            return VaultCallbackParseResult.Ignored
        }
        val scheme = uri.scheme?.lowercase() ?: return VaultCallbackParseResult.Ignored
        val schemeOk = scheme == "https" || (allowLoopbackHttp && scheme == "http" && isLoopback(uri.host))
        if (!schemeOk) return VaultCallbackParseResult.Ignored
        if (!uri.host.equals(expectedHost, ignoreCase = true)) return VaultCallbackParseResult.Ignored
        if (uri.rawPath != expectedPath) return VaultCallbackParseResult.Ignored

        val query = try {
            parseQueryMulti(uri.rawQuery)
        } catch (_: IllegalArgumentException) {
            return VaultCallbackParseResult.Ignored
        }
        val states = query["state"]
        if (states == null || states.size != 1) return VaultCallbackParseResult.Ignored
        val gotState = states[0]
        if (!MessageDigest.isEqual(
                gotState.toByteArray(StandardCharsets.UTF_8),
                expectedState.toByteArray(StandardCharsets.UTF_8),
            )
        ) {
            return VaultCallbackParseResult.Ignored
        }

        val errors = query["error"]
        if (errors != null && errors.isNotEmpty()) {
            val err = errors.firstOrNull().orEmpty().ifBlank { "access_denied" }
            val desc = query["error_description"]?.firstOrNull().orEmpty()
            return VaultCallbackParseResult.OAuthError(gotState, err, desc)
        }

        val codes = query["code"]
        if (codes == null || codes.size != 1 || codes[0].isBlank()) {
            return VaultCallbackParseResult.FragmentRejected(
                gotState,
                VaultKeyringErrorCode.INVALID_FRAGMENT,
                "Missing authorization code in callback.",
            )
        }
        val code = codes[0]
        if (rawFragment.isNullOrEmpty()) {
            return VaultCallbackParseResult.Success(gotState, code, fragment = null)
        }

        val fragParams = try {
            parseQueryMulti(rawFragment)
        } catch (_: IllegalArgumentException) {
            return VaultCallbackParseResult.FragmentRejected(
                gotState,
                VaultKeyringErrorCode.INVALID_FRAGMENT,
                "Malformed percent-encoding in keyring fragment.",
            )
        }
        val khValues = fragParams["kh"]
        val pkValues = fragParams["kh_pk"]
        val kvValues = fragParams["kh_kv"]
        val rvValues = fragParams["kh_rv"]
        if (khValues == null && pkValues == null && kvValues == null && rvValues == null) {
            return VaultCallbackParseResult.Success(gotState, code, fragment = null)
        }
        if (khValues?.size != 1 || pkValues?.size != 1 || kvValues?.size != 1 || rvValues?.size != 1) {
            return VaultCallbackParseResult.FragmentRejected(
                gotState,
                VaultKeyringErrorCode.INVALID_FRAGMENT,
                "Incomplete or duplicate keyring fragment parameters.",
            )
        }
        val khPk = pkValues[0]
        if (khPk != XWING_MARKER) {
            return VaultCallbackParseResult.FragmentRejected(
                gotState,
                VaultKeyringErrorCode.DOWNGRADE_REFUSED,
                "Refusing non-X-Wing keyring handoff ($khPk).",
            )
        }
        val kv = kvValues[0].toIntOrNull()
        if (kv == null || kv < 1) {
            return VaultCallbackParseResult.FragmentRejected(
                gotState,
                VaultKeyringErrorCode.INVALID_FRAGMENT,
                "Invalid keyring key version.",
            )
        }
        val rv = rvValues[0]
        if (!UUID_RE.matches(rv)) {
            return VaultCallbackParseResult.FragmentRejected(
                gotState,
                VaultKeyringErrorCode.INVALID_FRAGMENT,
                "Invalid keyring version identifier.",
            )
        }
        val khRaw = decodeStrictBase64UrlNoPad(khValues[0])
            ?: return VaultCallbackParseResult.FragmentRejected(
                gotState,
                VaultKeyringErrorCode.INVALID_FRAGMENT,
                "Malformed base64url keyring packet.",
            )
        if (khRaw.size != XWING_PACKET_BYTES || khRaw[0] != VaultXWing.VERSION) {
            khRaw.fill(0)
            return VaultCallbackParseResult.FragmentRejected(
                gotState,
                VaultKeyringErrorCode.DOWNGRADE_REFUSED,
                "Unexpected keyring packet length or version.",
            )
        }
        return VaultCallbackParseResult.Success(
            state = gotState,
            code = code,
            fragment = VaultHandoffFragment(
                kh = khRaw,
                khPk = khPk,
                keyVersion = kv,
                keyringVersion = rv,
            ),
        )
    }

    /**
     * Verifies server-claimed binding coordinates against local expectations, builds canonical `H`,
     * and opens the X-Wing `#kh=` packet into the 32-byte Vault app subkey.
     */
    fun openHandoffPacket(
        seed: ByteArray,
        binding: VaultKeyringBinding,
        fragment: VaultHandoffFragment,
        expectedIssuer: String,
        expectedClientId: String,
        expectedRedirectUri: String,
        expectedKeyringPk: String,
    ): ByteArray {
        if (binding.issuer != expectedIssuer ||
            binding.clientId != expectedClientId ||
            binding.redirectUri != expectedRedirectUri ||
            binding.keyringPk != expectedKeyringPk
        ) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.DECRYPT_FAILED,
                "Keyring binding coordinates do not match.",
            )
        }
        if (fragment.khPk != XWING_MARKER ||
            fragment.kh.size != XWING_PACKET_BYTES ||
            fragment.kh[0] != VaultXWing.VERSION
        ) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.DOWNGRADE_REFUSED,
                "Refusing non-X-Wing handoff packet.",
            )
        }
        val (info, aad) = VaultCanonicalTranscript.handoffTranscript(
            binding = binding,
            keyVersion = fragment.keyVersion,
            keyringVersion = fragment.keyringVersion,
        )
        val priv = try {
            VaultXWing.fromSeed(seed)
        } catch (e: Exception) {
            throw VaultKeyringException(VaultKeyringErrorCode.SEED_MISSING, "Invalid X-Wing seed.", e)
        }
        val subkey = try {
            VaultXWing.open(priv, info, aad, fragment.kh)
        } catch (e: Exception) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.DECRYPT_FAILED,
                "Could not open keyring handoff packet.",
                e,
            )
        } finally {
            priv.wipe()
        }
        if (subkey.size != SUBKEY_BYTES) {
            subkey.fill(0)
            throw VaultKeyringException(
                VaultKeyringErrorCode.DECRYPT_FAILED,
                "Unexpected subkey length: ${subkey.size}",
            )
        }
        return subkey
    }

    /** Encodes a raw 64-byte user key to the standard Base64 string Bitwarden SDK expects. */
    fun encodeSdkDecryptedUserKey(userKey: ByteArray): String {
        require(userKey.size == KeyringUserKeyEnvelope.USER_KEY_BYTES) {
            "User key must be ${KeyringUserKeyEnvelope.USER_KEY_BYTES} bytes"
        }
        return Base64.getEncoder().encodeToString(userKey)
    }

    /** Decodes a Base64-encoded 64-byte Bitwarden user key from the SDK or envelope flow. */
    fun decodeSdkDecryptedUserKey(encoded: String): ByteArray {
        val raw = Base64.getDecoder().decode(encoded)
        require(raw.size == KeyringUserKeyEnvelope.USER_KEY_BYTES) {
            "Decoded user key must be ${KeyringUserKeyEnvelope.USER_KEY_BYTES} bytes"
        }
        return raw
    }

    fun encodeBase64UrlNoPad(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeStrictBase64UrlNoPad(s: String): ByteArray? {
        if (s.isEmpty() || !B64URL_RE.matches(s) || s.length % 4 == 1) return null
        return try {
            val decoded = Base64.getUrlDecoder().decode(s)
            if (encodeBase64UrlNoPad(decoded) != s) null else decoded
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Extracts the non-blank `"sub"` claim from a JWT access token payload, rejecting malformed
     * tokens, non-string subjects, and payloads containing duplicate JSON object keys.
     */
    fun extractJwtSubjectOrNull(accessToken: String): String? {
        val parts = accessToken.split('.')
        if (parts.size != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
            return null
        }
        val payloadBytes = try {
            Base64.getUrlDecoder().decode(parts[1])
        } catch (_: IllegalArgumentException) {
            return null
        }
        val payloadJson = String(payloadBytes, StandardCharsets.UTF_8)
        if (hasDuplicateJsonObjectKeys(payloadJson)) {
            return null
        }
        return try {
            val obj = Json.parseToJsonElement(payloadJson) as? JsonObject ?: return null
            val sub = obj["sub"] as? JsonPrimitive ?: return null
            if (!sub.isString) return null
            sub.contentOrNull?.takeIf { it.isNotBlank() }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Returns `true` if [raw] contains duplicate keys within the same JSON object (top-level or
     * nested), decoding JSON string escapes (including `\uXXXX`) so escaped key aliases are
     * detected as duplicates.
     */
    fun hasDuplicateJsonObjectKeys(raw: String, json: Json = Json): Boolean {
        var i = 0
        val n = raw.length

        fun skipWhitespace() {
            while (i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n')) {
                i++
            }
        }

        fun readQuotedString(): String? {
            if (i >= n || raw[i] != '"') return null
            val start = i
            i++
            while (i < n) {
                val c = raw[i]
                if (c == '\\') {
                    i += 2
                } else if (c == '"') {
                    i++
                    val token = raw.substring(start, i)
                    return runCatching {
                        json.decodeFromString(String.serializer(), token)
                    }.getOrNull()
                } else {
                    i++
                }
            }
            return null
        }

        fun scanValue(): Boolean {
            skipWhitespace()
            if (i >= n) return false
            return when (raw[i]) {
                '{' -> {
                    i++
                    val seenKeys = HashSet<String>()
                    skipWhitespace()
                    if (i < n && raw[i] == '}') {
                        i++
                        return false
                    }
                    while (i < n) {
                        skipWhitespace()
                        val key = readQuotedString() ?: return false
                        if (!seenKeys.add(key)) {
                            return true
                        }
                        skipWhitespace()
                        if (i >= n || raw[i] != ':') return false
                        i++
                        if (scanValue()) return true
                        skipWhitespace()
                        if (i < n && raw[i] == ',') {
                            i++
                        } else if (i < n && raw[i] == '}') {
                            i++
                            return false
                        } else {
                            return false
                        }
                    }
                    false
                }
                '[' -> {
                    i++
                    skipWhitespace()
                    if (i < n && raw[i] == ']') {
                        i++
                        return false
                    }
                    while (i < n) {
                        if (scanValue()) return true
                        skipWhitespace()
                        if (i < n && raw[i] == ',') {
                            i++
                        } else if (i < n && raw[i] == ']') {
                            i++
                            return false
                        } else {
                            return false
                        }
                    }
                    false
                }
                '"' -> {
                    readQuotedString()
                    false
                }
                else -> {
                    while (i < n && raw[i] !in ",]} \t\r\n") i++
                    false
                }
            }
        }

        return scanValue()
    }

    private fun originEquals(a: URI, b: URI): Boolean {
        val hostA = a.host?.lowercase() ?: return false
        val hostB = b.host?.lowercase() ?: return false
        return hostA == hostB && effectivePort(a.scheme, a.port) == effectivePort(b.scheme, b.port)
    }

    private fun effectivePort(scheme: String?, port: Int): Int = when {
        port != -1 -> port
        scheme.equals("https", ignoreCase = true) -> 443
        scheme.equals("http", ignoreCase = true) -> 80
        else -> -1
    }

    private fun isLoopback(host: String?): Boolean {
        val normalized = host?.lowercase() ?: return false
        return normalized == "127.0.0.1" || normalized == "localhost" || normalized == "[::1]"
    }

    private fun parseQueryMulti(raw: String?): Map<String, List<String>> {
        if (raw.isNullOrEmpty()) return emptyMap()
        val out = LinkedHashMap<String, MutableList<String>>()
        for (pair in raw.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val rawKey = if (eq >= 0) pair.substring(0, eq) else pair
            val rawVal = if (eq >= 0) pair.substring(eq + 1) else ""
            val key = decodeUrlComponent(rawKey)
            val value = decodeUrlComponent(rawVal)
            out.getOrPut(key) { mutableListOf() }.add(value)
        }
        return out
    }

    private fun decodeUrlComponent(raw: String): String =
        URLDecoder.decode(raw.replace("+", "%2B"), StandardCharsets.UTF_8.name())
}
