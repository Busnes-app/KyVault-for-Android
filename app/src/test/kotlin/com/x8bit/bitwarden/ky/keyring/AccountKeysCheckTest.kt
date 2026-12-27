package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.InitUserCryptoRequest
import com.bitwarden.core.MakeAccountKeysResponse
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.crypto.Kdf
import com.bitwarden.data.manager.NativeLibraryManager
import com.bitwarden.network.model.BitwardenServiceClientConfig
import com.bitwarden.sdk.LogCallback
import com.bitwarden.sdk.LogLevel
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.sdk.AuthSdkSourceImpl
import com.x8bit.bitwarden.data.platform.manager.FeatureFlagManager
import com.x8bit.bitwarden.data.platform.manager.SdkClientManagerImpl
import com.x8bit.bitwarden.data.platform.manager.sdk.SdkRepositoryFactoryImpl
import com.x8bit.bitwarden.data.platform.manager.sdk.log.SdkLoggerFactory
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSourceImpl
import com.x8bit.bitwarden.data.vault.datasource.sdk.model.InitializeCryptoResult
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.UUID

/**
 * Runs the real SDK, which `scripts/build-sdk.sh --host-only` builds for this computer. A mock
 * can't tell whether the SDK takes what the app gives it.
 */
class AccountKeysCheckTest {
    private val dispatcherManager = FakeDispatcherManager()
    private val authDiskSource = FakeAuthDiskSource()
    private val sdkClientManager = createSdkClientManager()
    private val authSdkSource = AuthSdkSourceImpl(
        dispatcherManager = dispatcherManager,
        sdkClientManager = sdkClientManager,
    )
    private val check = SdkAccountKeysCheck(dispatcherManager = dispatcherManager)

    @Test
    fun `keys made by the SDK open with their own user key and no other`() = runBlocking {
        val made = makeKeys()
        val other = makeKeys()

        assertTrue(check.opens(made.rawUserKey(), made.v2State(), EMAIL))
        assertTrue(check.opens(other.rawUserKey(), other.v2State(), EMAIL))
        assertFalse(check.opens(other.rawUserKey(), made.v2State(), EMAIL))
        assertFalse(check.opens(made.rawUserKey(), other.v2State(), EMAIL))
    }

    @Test
    fun `account keys put together from two accounts do not open`() = runBlocking {
        val made = makeKeys()
        val other = makeKeys().v2State()
        val state = made.v2State()

        listOf(
            state.copy(privateKey = other.privateKey),
            state.copy(signingKey = other.signingKey),
            state.copy(securityState = other.securityState),
            state.copy(signedPublicKey = other.signedPublicKey),
        ).forEach { assertFalse(check.opens(made.rawUserKey(), it, EMAIL), "$it") }
    }

    @Test
    fun `the SDK takes only a UUID as the ID of the user`() = runBlocking {
        val made = makeKeys()
        val withOtherId = SdkAccountKeysCheck(
            dispatcherManager = dispatcherManager,
            userIdProvider = { "check-${UUID.randomUUID()}" },
        )

        assertFalse(withOtherId.opens(made.rawUserKey(), made.v2State(), EMAIL))
        assertTrue(check.opens(made.rawUserKey(), made.v2State(), EMAIL))
    }

    @Test
    fun `the check stores nothing and the vault then opens with the same keys`() = runBlocking {
        val userId = UUID.randomUUID().toString()
        val made = makeKeys()
        // The same ID for the check and the vault, so a key that the check left would show here.
        val checkWithId = SdkAccountKeysCheck(
            dispatcherManager = dispatcherManager,
            userIdProvider = { userId },
        )
        assertTrue(checkWithId.opens(made.rawUserKey(), made.v2State(), EMAIL))
        assertNull(authDiskSource.getLocalUserDataKey(userId = userId))

        val vaultSdkSource = VaultSdkSourceImpl(
            sdkClientManager = sdkClientManager,
            dispatcherManager = dispatcherManager,
        )
        val request = InitUserCryptoRequest(
            userId = userId,
            accountCryptographicState = made.v2State(),
            kdfParams = Kdf.Pbkdf2(iterations = 600_000u),
            email = EMAIL,
            method = InitUserCryptoMethod.DecryptedKey(decryptedUserKey = made.userKey),
            upgradeToken = null,
        )

        assertEquals(
            InitializeCryptoResult.Success.asSuccess(),
            vaultSdkSource.initializeCrypto(userId = userId, request = request),
        )
        assertEquals(
            made.userKey.asSuccess(),
            vaultSdkSource.getUserEncryptionKey(userId = userId),
        )
        assertNotNull(authDiskSource.getLocalUserDataKey(userId = userId))
        vaultSdkSource.clearCrypto(userId = userId)
    }

    private suspend fun makeKeys(): MakeAccountKeysResponse =
        authSdkSource.makeAccountKeys().getOrThrow()

    private fun MakeAccountKeysResponse.rawUserKey(): ByteArray =
        VaultKeyringProtocol.decodeSdkDecryptedUserKey(userKey)

    private fun MakeAccountKeysResponse.v2State(): WrappedAccountCryptographicState.V2 =
        accountCryptographicState as WrappedAccountCryptographicState.V2

    private fun createSdkClientManager() = SdkClientManagerImpl(
        nativeLibraryManager = mockk<NativeLibraryManager> {
            every { loadLibrary(any()) } returns Unit.asSuccess()
        },
        dispatcherManager = dispatcherManager,
        sdkRepoFactory = SdkRepositoryFactoryImpl(
            vaultDiskSource = mockk(),
            cookieDiskSource = mockk(),
            configDiskSource = mockk(),
            authDiskSource = authDiskSource,
            serviceClientConfig = mockk {
                every { baseUrlsProvider.getBaseApiUrl() } returns "https://vault.example/api"
                every { baseUrlsProvider.getBaseIdentityUrl() } returns
                    "https://vault.example/identity"
                every { clientData } returns BitwardenServiceClientConfig.ClientData(
                    userAgent = "test",
                    clientName = "mobile",
                    clientVersion = "2026.4.1",
                )
                every { appIdProvider.uniqueAppId } returns "test"
            },
            lifecycleGate = VaultKeyringLifecycleGate(),
        ),
        sdkPlatformApiFactory = mockk {
            every { getServerCommunicationConfigPlatformApi() } returns mockk()
        },
        sdkLoggerFactory = object : SdkLoggerFactory {
            override val logLevel: LogLevel = LogLevel.ERROR
            override fun getLogCallback(): LogCallback = object : LogCallback {
                override fun onLog(level: LogLevel, target: String, message: String) = Unit
            }
        },
        featureFlagManager = mockk<FeatureFlagManager> {
            every { sdkFeatureFlags } returns emptyMap()
        },
    )
}

private const val EMAIL = "user@example.com"
