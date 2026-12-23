package com.x8bit.bitwarden.ky.keyring

import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Enforces bounded size, bounded nesting depth, and duplicate-key rejection on keyring JSON
 * payloads and JWT access token payloads before deserialization.
 */
object VaultKeyringJsonGuard {
    /** Maximum allowed UTF-8 byte length for keyring HTTP JSON responses (256 KiB). */
    const val MAX_API_JSON_BYTES: Int = 256 * 1024

    /** Maximum allowed UTF-8 byte length for a JWT access token or decoded payload (64 KiB). */
    const val MAX_JWT_PAYLOAD_BYTES: Int = 64 * 1024

    /** Maximum allowed JSON object/array nesting depth. */
    const val MAX_JSON_NESTING_DEPTH: Int = 32

    private enum class ContainerKind {
        OBJECT,
        ARRAY,
    }

    private enum class Expect {
        VALUE,
        KEY_OR_END,
        COLON,
        COMMA_OR_END,
    }

    private class Frame(
        val kind: ContainerKind,
        val seenKeys: HashSet<String>? = if (kind == ContainerKind.OBJECT) HashSet() else null,
    )

    /**
     * Validates that [raw] fits within [maxBytes] UTF-8 bytes, does not exceed [maxDepth] levels
     * of JSON nesting, and contains no duplicate keys in any JSON object.
     *
     * Throws [VaultKeyringException] with [VaultKeyringErrorCode.INVALID_TRANSCRIPT] on violation.
     */
    fun validateJsonPayload(
        raw: String,
        maxBytes: Int = MAX_API_JSON_BYTES,
        maxDepth: Int = MAX_JSON_NESTING_DEPTH,
        json: Json = Json,
    ) {
        if (raw.length > maxBytes || raw.toByteArray(StandardCharsets.UTF_8).size > maxBytes) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "JSON payload exceeds maximum allowed size.",
            )
        }
        val violation = scanJson(raw = raw, maxDepth = maxDepth, json = json)
        if (violation != null) {
            throw VaultKeyringException(VaultKeyringErrorCode.INVALID_TRANSCRIPT, violation)
        }
    }

    /**
     * Validated account identity claims extracted from a Vault JWT access token payload.
     */
    data class JwtAccountClaims(
        val userId: String,
        val email: String,
        val isEmailVerified: Boolean?,
        val name: String?,
        val hasPremium: Boolean?,
    )

    /**
     * Extracts the non-blank `"sub"` string claim from a JWT [accessToken], enforcing payload
     * size limits, nesting depth limits, and duplicate-key rejection. Returns `null` if invalid.
     */
    fun extractJwtSubjectOrNull(accessToken: String): String? =
        parseJwtPayloadObjectOrNull(accessToken)?.let { obj ->
            val sub = obj["sub"] as? JsonPrimitive ?: return null
            if (!sub.isString) return null
            sub.contentOrNull?.takeIf { it.isNotBlank() }
        }

    /**
     * Parses validated [JwtAccountClaims] from a Vault JWT [accessToken], enforcing size limits,
     * nesting depth limits, and duplicate-key rejection. Returns `null` if invalid or missing
     * non-blank `"sub"` or `"email"`.
     */
    fun parseJwtAccountClaimsOrNull(accessToken: String): JwtAccountClaims? {
        val obj = parseJwtPayloadObjectOrNull(accessToken) ?: return null
        val userId = (obj["sub"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.contentOrNull
            ?.takeIf { it.isNotBlank() }
            ?: return null
        val email = (obj["email"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.contentOrNull
            ?.takeIf { it.isNotBlank() }
            ?: return null
        val isEmailVerified = (obj["email_verified"] as? JsonPrimitive)?.booleanOrNull
        val name = (obj["name"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.contentOrNull
        val hasPremium = (obj["premium"] as? JsonPrimitive)?.booleanOrNull
        return JwtAccountClaims(
            userId = userId,
            email = email,
            isEmailVerified = isEmailVerified,
            name = name,
            hasPremium = hasPremium,
        )
    }

    @Suppress("ReturnCount", "TooGenericExceptionCaught")
    private fun parseJwtPayloadObjectOrNull(accessToken: String): JsonObject? {
        if (accessToken.length > MAX_JWT_PAYLOAD_BYTES) return null
        val parts = accessToken.split('.')
        if (parts.size != JWT_SEGMENT_COUNT || parts.any { it.isEmpty() }) return null
        val payloadBytes = try {
            Base64.getUrlDecoder().decode(parts[1])
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (payloadBytes.size > MAX_JWT_PAYLOAD_BYTES) return null
        val payloadJson = String(payloadBytes, StandardCharsets.UTF_8)
        if (scanJson(payloadJson, MAX_JSON_NESTING_DEPTH, Json) != null) return null
        return try {
            Json.parseToJsonElement(payloadJson) as? JsonObject
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Iterative RFC 8259 scanner enforcing maximum container nesting depth and unique object keys
     * (decoding JSON string escapes including `\uXXXX`). Returns an error message or `null` if ok.
     */
    @Suppress("CyclomaticComplexMethod", "LongMethod", "NestedBlockDepth", "ReturnCount")
    private fun scanJson(raw: String, maxDepth: Int, json: Json): String? {
        val stack = ArrayDeque<Frame>()
        var expect = Expect.VALUE
        var i = 0
        val n = raw.length

        while (true) {
            i = skipWhitespace(raw, i)
            if (i >= n) {
                return if (stack.isNotEmpty()) "Truncated JSON payload." else null
            }
            val c = raw[i]
            when (expect) {
                Expect.VALUE -> {
                    when (c) {
                        '{' -> {
                            if (stack.size + 1 > maxDepth) {
                                return "JSON nesting depth exceeds maximum ($maxDepth)."
                            }
                            stack.addLast(Frame(ContainerKind.OBJECT))
                            i++
                            expect = Expect.KEY_OR_END
                        }
                        '[' -> {
                            if (stack.size + 1 > maxDepth) {
                                return "JSON nesting depth exceeds maximum ($maxDepth)."
                            }
                            stack.addLast(Frame(ContainerKind.ARRAY))
                            i++
                            val nextIdx = skipWhitespace(raw, i)
                            if (nextIdx < n && raw[nextIdx] == ']') {
                                stack.removeLast()
                                i = nextIdx + 1
                                expect = if (stack.isEmpty()) Expect.VALUE else Expect.COMMA_OR_END
                            } else {
                                i = nextIdx
                                expect = Expect.VALUE
                            }
                        }
                        '"' -> {
                            val end = findStringEnd(raw, i)
                                ?: return "Unterminated JSON string."
                            i = end
                            expect = if (stack.isEmpty()) Expect.VALUE else Expect.COMMA_OR_END
                        }
                        else -> {
                            val start = i
                            while (i < n && !isDelimiter(raw[i])) i++
                            if (i == start) return "Malformed JSON value."
                            expect = if (stack.isEmpty()) Expect.VALUE else Expect.COMMA_OR_END
                        }
                    }
                }
                Expect.KEY_OR_END -> {
                    if (c == '}') {
                        stack.removeLastOrNull() ?: return "Malformed JSON object."
                        i++
                        expect = if (stack.isEmpty()) Expect.VALUE else Expect.COMMA_OR_END
                    } else if (c == '"') {
                        val end = findStringEnd(raw, i)
                            ?: return "Unterminated JSON key string."
                        val token = raw.substring(i, end)
                        val key = runCatching {
                            json.decodeFromString(String.serializer(), token)
                        }.getOrNull() ?: return "Malformed JSON key string."
                        val seen = stack.lastOrNull()?.seenKeys ?: return "Malformed JSON object."
                        if (!seen.add(key)) {
                            return "JSON payload contains duplicate key."
                        }
                        i = end
                        expect = Expect.COLON
                    } else {
                        return "Malformed JSON object."
                    }
                }
                Expect.COLON -> {
                    if (c != ':') return "Expected ':' in JSON object."
                    i++
                    expect = Expect.VALUE
                }
                Expect.COMMA_OR_END -> {
                    val top = stack.lastOrNull() ?: return "Malformed JSON structure."
                    when {
                        c == ',' -> {
                            i++
                            expect = if (top.kind == ContainerKind.OBJECT) {
                                Expect.KEY_OR_END
                            } else {
                                Expect.VALUE
                            }
                        }
                        c == '}' && top.kind == ContainerKind.OBJECT -> {
                            stack.removeLast()
                            i++
                            expect = if (stack.isEmpty()) Expect.VALUE else Expect.COMMA_OR_END
                        }
                        c == ']' && top.kind == ContainerKind.ARRAY -> {
                            stack.removeLast()
                            i++
                            expect = if (stack.isEmpty()) Expect.VALUE else Expect.COMMA_OR_END
                        }
                        else -> return "Malformed JSON structure."
                    }
                }
            }
        }
    }

    private fun skipWhitespace(raw: String, start: Int): Int {
        var idx = start
        val n = raw.length
        while (idx < n && isWhitespace(raw[idx])) idx++
        return idx
    }

    private fun findStringEnd(raw: String, openQuoteIdx: Int): Int? {
        var idx = openQuoteIdx + 1
        val n = raw.length
        while (idx < n) {
            val ch = raw[idx]
            if (ch == '\\') {
                idx += 2
            } else if (ch == '"') {
                return idx + 1
            } else {
                idx++
            }
        }
        return null
    }

    private fun isWhitespace(c: Char): Boolean =
        c == ' ' || c == '\t' || c == '\r' || c == '\n'

    private fun isDelimiter(c: Char): Boolean =
        c == ',' || c == ']' || c == '}' || isWhitespace(c)

    private const val JWT_SEGMENT_COUNT = 3
}
