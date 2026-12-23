package com.x8bit.bitwarden.ky.crypto

import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.crypto.Kdf

private val ARGON2_MEMORY_MIB: UIntRange = 16u..1024u
private val ARGON2_ITERATIONS: UIntRange = 2u..10u
private val ARGON2_PARALLELISM: UIntRange = 1u..16u
private val PBKDF2_ITERATIONS: UIntRange = 5_000u..2_000_000u

/**
 * The account's key settings are outside what this app derives a key with. This is found out
 * before the SDK is called, so the person reads what to change.
 */
class UnsupportedKeySettingsException(message: String) : IllegalArgumentException(message) {
    /** The messages name every limit, so one visit to the web vault is enough. */
    @Suppress("UndocumentedPublicClass")
    companion object {
        private const val START: String =
            "This app can't open an account with these encryption key settings. In the web " +
                "vault, open Settings, Security, Keys and choose "

        /** For an account that uses Argon2id. */
        const val ARGON2_MESSAGE: String =
            START + "16 to 1024 MB of memory, 2 to 10 iterations and a parallelism of 1 to 16."

        /** For PBKDF2. Names what the web vault offers now; older accounts have fewer iterations. */
        const val PBKDF2_MESSAGE: String = START + "600,000 to 2,000,000 iterations."
    }
}

/**
 * Returns why no key is derived with these settings, or `null` if one can be. All Krotri apps use
 * the same limits.
 */
fun Kdf.unsupportedOrNull(): UnsupportedKeySettingsException? = when (this) {
    is Kdf.Argon2id ->
        UnsupportedKeySettingsException(UnsupportedKeySettingsException.ARGON2_MESSAGE)
            .takeUnless {
                memory in ARGON2_MEMORY_MIB &&
                    iterations in ARGON2_ITERATIONS &&
                    parallelism in ARGON2_PARALLELISM
            }

    is Kdf.Pbkdf2 ->
        UnsupportedKeySettingsException(UnsupportedKeySettingsException.PBKDF2_MESSAGE)
            .takeUnless { iterations in PBKDF2_ITERATIONS }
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
