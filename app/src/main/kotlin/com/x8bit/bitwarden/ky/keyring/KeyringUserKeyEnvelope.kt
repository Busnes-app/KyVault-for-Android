package com.x8bit.bitwarden.ky.keyring

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Seals and opens the 102-byte `ky-ui` `keyring/1` vault user-key envelope
 * (`ky-ui/src/keyring.js`, `KyVault-web/apps/web/src/app/tenancy/keyring/vault-keyring.service.ts`,
 * `2026-12-10-vault-keyring-unlock-design.md` §2.2 & §7.3):
 *
 * - Wire format, 102 bytes:
 *   `0x01 (1) || key_version (4, BE u32) || nonce (12) || AES-256-GCM(user_key) (69) || tag (16)`
 * - Info & AAD: UTF-8 of `"vault/keyring-wrap/v1\0<orgId>\0<userId>\0user-key\0<keyVersion>"`.
 * - Key derivation: `HKDF-SHA256(ikm = subkey[32], salt = 0x00[32], info = info, len = 32)`.
 */
object KeyringUserKeyEnvelope {

    const val VERSION: Byte = 0x01
    const val SUBKEY_BYTES: Int = 32
    const val USER_KEY_BYTES: Int = 69
    const val KEY_VERSION_BYTES: Int = 4
    const val NONCE_BYTES: Int = 12
    const val TAG_BYTES: Int = 16
    const val HEADER_BYTES: Int = 1 + KEY_VERSION_BYTES + NONCE_BYTES // 17
    const val ENVELOPE_BYTES: Int = HEADER_BYTES + USER_KEY_BYTES + TAG_BYTES // 102

    private const val APP: String = "vault"
    private const val PURPOSE: String = "user-key"
    private val HKDF_ZERO_SALT = ByteArray(32)

    fun wrapInfo(orgId: String, userId: String, keyVersion: Int): ByteArray {
        require(orgId.isNotEmpty() && '\u0000' !in orgId && !hasLoneSurrogate(orgId)) {
            "Invalid orgId in keyring/1 context"
        }
        require(userId.isNotEmpty() && '\u0000' !in userId && !hasLoneSurrogate(userId)) {
            "Invalid userId in keyring/1 context"
        }
        require(keyVersion > 0) { "keyVersion must be positive" }
        return "$APP/keyring-wrap/v1\u0000$orgId\u0000$userId\u0000$PURPOSE\u0000$keyVersion"
            .toByteArray(Charsets.UTF_8)
    }

    fun seal(
        subkey: ByteArray,
        userKey: ByteArray,
        orgId: String,
        userId: String,
        keyVersion: Int,
        random: SecureRandom = SecureRandom(),
    ): ByteArray {
        require(subkey.size == SUBKEY_BYTES) { "subkey must be $SUBKEY_BYTES bytes" }
        require(userKey.size == USER_KEY_BYTES) { "userKey must be $USER_KEY_BYTES bytes" }
        val info = wrapInfo(orgId, userId, keyVersion)
        val kek = hkdfSha256(ikm = subkey, salt = HKDF_ZERO_SALT, info = info, length = 32)
        val nonce = ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(kek, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
            cipher.updateAAD(info)
            val ctAndTag = cipher.doFinal(userKey)
            require(ctAndTag.size == USER_KEY_BYTES + TAG_BYTES)
            return ByteBuffer.allocate(ENVELOPE_BYTES)
                .order(ByteOrder.BIG_ENDIAN)
                .put(VERSION)
                .putInt(keyVersion)
                .put(nonce)
                .put(ctAndTag)
                .array()
        } finally {
            kek.fill(0)
        }
    }

    @Throws(GeneralSecurityException::class)
    fun open(
        subkey: ByteArray,
        envelope: ByteArray,
        orgId: String,
        userId: String,
        keyVersion: Int,
    ): ByteArray {
        if (subkey.size != SUBKEY_BYTES) {
            throw GeneralSecurityException("Invalid subkey length")
        }
        if (envelope.size != ENVELOPE_BYTES || envelope[0] != VERSION) {
            throw GeneralSecurityException("Invalid keyring/1 envelope")
        }
        val headerVersion = ByteBuffer.wrap(envelope, 1, KEY_VERSION_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .int
        if (headerVersion != keyVersion) {
            throw GeneralSecurityException("Envelope key version mismatch")
        }
        val info = wrapInfo(orgId, userId, keyVersion)
        val kek = hkdfSha256(ikm = subkey, salt = HKDF_ZERO_SALT, info = info, length = 32)
        val nonce = envelope.copyOfRange(1 + KEY_VERSION_BYTES, HEADER_BYTES)
        val ctAndTag = envelope.copyOfRange(HEADER_BYTES, ENVELOPE_BYTES)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(kek, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
            cipher.updateAAD(info)
            val plain = cipher.doFinal(ctAndTag)
            if (plain.size != USER_KEY_BYTES) {
                plain.fill(0)
                throw GeneralSecurityException("Unexpected plaintext user key length")
            }
            return plain
        } finally {
            kek.fill(0)
        }
    }

    internal fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32)
        val prk = hmacSha256(key = salt, data = ikm)
        val out = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter: Byte = 1
        try {
            while (offset < length) {
                val input = ByteArray(t.size + info.size + 1)
                System.arraycopy(t, 0, input, 0, t.size)
                System.arraycopy(info, 0, input, t.size, info.size)
                input[input.size - 1] = counter
                t = hmacSha256(key = prk, data = input)
                val toCopy = minOf(t.size, length - offset)
                System.arraycopy(t, 0, out, offset, toCopy)
                offset += toCopy
                counter = (counter + 1).toByte()
            }
            return out
        } finally {
            prk.fill(0)
            t.fill(0)
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun hasLoneSurrogate(s: String): Boolean {
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c.isHighSurrogate()) {
                if (i + 1 >= s.length || !s[i + 1].isLowSurrogate()) return true
                i += 2
            } else if (c.isLowSurrogate()) {
                return true
            } else {
                i += 1
            }
        }
        return false
    }

    internal fun StringBuilder.appendJsonString(value: String) {
        require(!hasLoneSurrogate(value)) { "Lone UTF-16 surrogate rejected in canonical JSON AAD" }
        append('"')
        for (ch in value) {
            when (ch) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch.code < 0x20) {
                    append("\\u")
                    append(ch.code.toString(16).padStart(4, '0'))
                } else {
                    append(ch)
                }
            }
        }
        append('"')
    }
}
