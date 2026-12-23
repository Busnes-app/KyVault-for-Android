package com.x8bit.bitwarden.ky.crypto

import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.crypto.Kdf

private val ARGON2_MEMORY_MIB: UIntRange = 16u..1024u
private val ARGON2_PARALLELISM: UIntRange = 1u..16u
private const val ARGON2_MIN_ITERATIONS: UInt = 2u

/**
 * The account's key settings are outside what this app derives a key with. This is found out
 * before the SDK is called, so the person reads what to change.
 */
class UnsupportedKeySettingsException : IllegalArgumentException(MESSAGE) {
    @Suppress("UndocumentedPublicClass")
    companion object {
        /** Names every limit, so one visit to the web vault is enough. */
        const val MESSAGE: String =
            "This app can't open an account with these encryption key settings. In the web " +
                "vault, open Settings, Security, Keys and choose 16 to 1024 MB of memory, at " +
                "least 2 iterations and a parallelism of 1 to 16."
    }
}

/**
 * Returns why no key can be derived with these settings, or `null` if one can. There is no upper
 * limit for iterations, because the server has none either.
 */
fun Kdf.unsupportedOrNull(): UnsupportedKeySettingsException? = when (this) {
    is Kdf.Argon2id -> UnsupportedKeySettingsException().takeUnless {
        memory in ARGON2_MEMORY_MIB &&
            parallelism in ARGON2_PARALLELISM &&
            iterations >= ARGON2_MIN_ITERATIONS
    }

    is Kdf.Pbkdf2 -> null
}

/** Throws [UnsupportedKeySettingsException] if no key can be derived with these settings. */
fun Kdf.requireSupported() {
    unsupportedOrNull()?.let { throw it }
}

/**
 * Returns why this way to unlock can't work, or `null` if it can. Only a master password and the
 * older PIN derive a key with the account's settings, which are [accountKdf] for the PIN.
 */
fun InitUserCryptoMethod.unsupportedOrNull(
    accountKdf: Kdf,
): UnsupportedKeySettingsException? = when (this) {
    is InitUserCryptoMethod.MasterPasswordUnlock -> masterPasswordUnlock.kdf.unsupportedOrNull()
    is InitUserCryptoMethod.Pin -> accountKdf.unsupportedOrNull()
    is InitUserCryptoMethod.AuthRequest,
    is InitUserCryptoMethod.DecryptedKey,
    is InitUserCryptoMethod.DeviceKey,
    is InitUserCryptoMethod.KeyConnector,
    is InitUserCryptoMethod.KeyConnectorUrl,
    is InitUserCryptoMethod.PinEnvelope,
    is InitUserCryptoMethod.PinState,
        -> null
}
