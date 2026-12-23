package com.x8bit.bitwarden.ky.crypto

import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.MasterPasswordUnlockData
import com.bitwarden.crypto.Kdf
import com.x8bit.bitwarden.data.auth.datasource.sdk.AuthSdkSourceImpl
import com.x8bit.bitwarden.data.platform.manager.SdkClientManager
import com.x8bit.bitwarden.data.platform.util.userFriendlyMessage
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSourceImpl
import io.mockk.mockk
import io.mockk.verify
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class KeySettingsLimitsTest {
    @Test
    fun `settings on each limit are supported`() {
        listOf(
            argon2(memory = 16u, iterations = 2u, parallelism = 1u),
            argon2(memory = 1024u, iterations = 10u, parallelism = 16u),
            Kdf.Pbkdf2(iterations = 5_000u),
            Kdf.Pbkdf2(iterations = 2_000_000u),
        ).forEach { assertNull(it.unsupportedOrNull(), it.toString()) }
    }

    @Test
    fun `settings past each limit are not supported and the message says what to do`() {
        val argon2 = listOf(
            argon2(memory = 15u),
            argon2(memory = 1025u),
            argon2(memory = UInt.MAX_VALUE),
            argon2(iterations = 1u),
            argon2(iterations = 11u),
            argon2(iterations = UInt.MAX_VALUE),
            argon2(parallelism = 0u),
            argon2(parallelism = 17u),
        ).associateWith { UnsupportedKeySettingsException.ARGON2_MESSAGE }
        val pbkdf2 = listOf(0u, 4_999u, 2_000_001u, UInt.MAX_VALUE)
            .associate { Kdf.Pbkdf2(it) to UnsupportedKeySettingsException.PBKDF2_MESSAGE }
        (argon2 + pbkdf2).forEach { (kdf, message) ->
            assertEquals(message, kdf.unsupportedOrNull()?.userFriendlyMessage, kdf.toString())
        }
    }

    @Test
    fun `only ways to unlock that derive a key are checked, each with its own settings`() {
        val good = argon2()
        val bad = argon2(memory = 15u)
        fun password(kdf: Kdf) = InitUserCryptoMethod.MasterPasswordUnlock(
            password = "password",
            masterPasswordUnlock = MasterPasswordUnlockData(
                kdf = kdf,
                masterKeyWrappedUserKey = "key",
                salt = "salt",
                containedKeyId = null,
            ),
        )
        assertNotNull(password(bad).unsupportedOrNull(accountKdf = good))
        assertNull(password(good).unsupportedOrNull(accountKdf = bad))
        val pin = InitUserCryptoMethod.Pin(pin = "1234", pinProtectedUserKey = "key")
        assertNotNull(pin.unsupportedOrNull(accountKdf = bad))
        val biometrics = InitUserCryptoMethod.DecryptedKey(decryptedUserKey = "key")
        assertNull(biometrics.unsupportedOrNull(accountKdf = bad))
    }

    @Test
    fun `no key is derived in the SDK with unsupported settings`() = runTest {
        val sdkClientManager = mockk<SdkClientManager>()
        val authSource = AuthSdkSourceImpl(
            dispatcherManager = mockk(),
            sdkClientManager = sdkClientManager,
        )
        val vaultSource = VaultSdkSourceImpl(
            sdkClientManager = sdkClientManager,
            dispatcherManager = mockk(),
        )

        listOf(argon2(memory = 1025u), Kdf.Pbkdf2(iterations = 2_000_001u)).forEach { bad ->
            listOf(
                authSource.hashPassword("salt", "password", bad, mockk()),
                authSource.makeRegisterKeys("email", "password", bad),
                vaultSource.deriveKeyConnector("userId", "key", "salt", "password", bad),
            ).forEach { result ->
                assertTrue(result.exceptionOrNull() is UnsupportedKeySettingsException, "$result")
            }
        }
        verify { sdkClientManager wasNot io.mockk.Called }
    }

    private fun argon2(
        memory: UInt = 64u,
        iterations: UInt = 3u,
        parallelism: UInt = 4u,
    ): Kdf = Kdf.Argon2id(iterations = iterations, memory = memory, parallelism = parallelism)
}
