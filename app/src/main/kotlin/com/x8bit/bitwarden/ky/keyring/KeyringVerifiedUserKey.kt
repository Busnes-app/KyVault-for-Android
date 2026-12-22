package com.x8bit.bitwarden.ky.keyring

import java.io.Closeable

/**
 * Verified holder for a 64-byte Bitwarden user key belonging to [vaultUserUuid] under [issuer].
 *
 * This sealed hierarchy restricts construction to the `com.x8bit.bitwarden.ky.keyring` package
 * ([VaultKeyringFlowManager] and [VaultUserKeyStore]), preventing callers outside the keyring
 * layer from synthesizing an unlock credential from raw decrypted key strings.
 */
sealed class KeyringVerifiedUserKey(
    val vaultUserUuid: String,
    val issuer: String,
    private val rawKey: ByteArray,
) : Closeable {
    @Volatile
    private var isWiped: Boolean = false

    init {
        require(vaultUserUuid.isNotBlank()) { "vaultUserUuid must not be blank" }
        require(issuer.isNotBlank()) { "issuer must not be blank" }
        require(rawKey.size == KeyringUserKeyEnvelope.USER_KEY_BYTES) {
            "User key must be ${KeyringUserKeyEnvelope.USER_KEY_BYTES} bytes"
        }
    }

    /**
     * Internal verified subclass constructible only inside `com.x8bit.bitwarden.ky.keyring`.
     */
    internal class Verified internal constructor(
        vaultUserUuid: String,
        issuer: String,
        rawKey: ByteArray,
    ) : KeyringVerifiedUserKey(
        vaultUserUuid = vaultUserUuid,
        issuer = issuer,
        rawKey = rawKey,
    )

    /**
     * Returns the Base64 representation expected by the Bitwarden SDK for vault initialization.
     */
    internal fun encodeForSdk(): String {
        check(!isWiped) { "KeyringVerifiedUserKey has already been wiped" }
        return VaultKeyringProtocol.encodeSdkDecryptedUserKey(rawKey)
    }

    /**
     * Returns a defensive copy of the raw 64-byte user key for caching in [VaultUserKeyStore].
     */
    fun copyRawKeyBytes(): ByteArray {
        check(!isWiped) { "KeyringVerifiedUserKey has already been wiped" }
        return rawKey.clone()
    }

    /**
     * Zeroes the underlying user key bytes in memory.
     */
    fun wipe() {
        isWiped = true
        rawKey.fill(0)
    }

    override fun close() {
        wipe()
    }
}
