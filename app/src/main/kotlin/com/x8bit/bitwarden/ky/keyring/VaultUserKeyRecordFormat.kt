package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.ky.keyring.KeyringUserKeyEnvelope.appendJsonString
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Stored record format and canonical AAD for the per-use Android Keystore cached user key
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.4):
 *
 * - Alias: `org.kysecurity.vault.user_key.v1`
 * - File: `noBackupFilesDir/vault-user-key.bin`
 * - Wire format: `0x02 || iv[12] || AES-256-GCM(user_key[69]) || tag[16]` (98 bytes)
 * - AAD: `["ky-android-vault-user-key/2", packageName, issuer, org_id, user_id, vault_user_uuid,
 *   key_version]`
 */
object VaultUserKeyRecordFormat {

    const val KEYSTORE_ALIAS: String = "org.kysecurity.vault.user_key.v1"
    const val RECORD_FILENAME: String = "vault-user-key.bin"
    const val VERSION: Byte = 0x02
    const val IV_BYTES: Int = 12
    const val USER_KEY_BYTES: Int = 69
    const val TAG_BYTES: Int = 16
    const val RECORD_BYTES: Int = 1 + IV_BYTES + USER_KEY_BYTES + TAG_BYTES // 98

    data class Scope(
        val packageName: String,
        val issuer: String,
        val orgId: String,
        val userId: String,
        val vaultUserUuid: String,
        val keyVersion: Int,
    ) {
        init {
            require(packageName.isNotEmpty())
            require(issuer.isNotEmpty())
            require(orgId.isNotEmpty())
            require(userId.isNotEmpty())
            require(vaultUserUuid.isNotEmpty())
            require(keyVersion > 0)
        }

        fun canonicalAad(): ByteArray = buildString {
            append("[\"ky-android-vault-user-key/2\",")
            appendJsonString(packageName)
            append(',')
            appendJsonString(issuer)
            append(',')
            appendJsonString(orgId)
            append(',')
            appendJsonString(userId)
            append(',')
            appendJsonString(vaultUserUuid)
            append(',')
            append(keyVersion)
            append(']')
        }.toByteArray(Charsets.UTF_8)
    }

    data class ParsedRecord(
        val iv: ByteArray,
        val ciphertextAndTag: ByteArray,
    )

    fun encode(iv: ByteArray, ciphertextAndTag: ByteArray): ByteArray {
        require(iv.size == IV_BYTES) { "IV must be $IV_BYTES bytes" }
        require(ciphertextAndTag.size == USER_KEY_BYTES + TAG_BYTES) {
            "Ciphertext + tag must be ${USER_KEY_BYTES + TAG_BYTES} bytes"
        }
        return ByteBuffer.allocate(RECORD_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .put(VERSION)
            .put(iv)
            .put(ciphertextAndTag)
            .array()
    }

    fun decode(bytes: ByteArray): ParsedRecord? {
        if (bytes.size != RECORD_BYTES || bytes[0] != VERSION) {
            return null
        }
        return ParsedRecord(
            iv = bytes.copyOfRange(1, 1 + IV_BYTES),
            ciphertextAndTag = bytes.copyOfRange(1 + IV_BYTES, RECORD_BYTES),
        )
    }
}
