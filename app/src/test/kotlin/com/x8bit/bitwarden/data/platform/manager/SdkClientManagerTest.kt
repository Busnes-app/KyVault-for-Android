package com.x8bit.bitwarden.data.platform.manager

import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.core.util.isBuildVersionAtLeast
import com.bitwarden.data.manager.NativeLibraryManager
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.network.exception.MissingBaseUrlException
import com.bitwarden.sdk.LogLevel
import com.bitwarden.sdk.initLogger
import com.x8bit.bitwarden.data.platform.manager.sdk.SdkPlatformApiFactory
import com.x8bit.bitwarden.data.platform.manager.sdk.SdkRepositoryFactory
import com.x8bit.bitwarden.data.platform.manager.sdk.log.SdkLoggerFactory
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.runs
import io.mockk.unmockkStatic
import io.mockk.verify
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

class SdkClientManagerTest {

    private val clientEnvironments = mutableListOf<Environment?>()
    private val mockNativeLibraryManager = mockk<NativeLibraryManager> {
        every { loadLibrary(any()) } returns Result.success(Unit)
    }
    private val sdkRepoFactory: SdkRepositoryFactory = mockk {
        every { getRepositories(userId = any()) } returns mockk()
        // Without an environment the client uses the stored server of the account: US.
        every { getClientSettings(userId = any(), environment = any()) } answers {
            val urls = (secondArg<Environment?>() ?: Environment.Prod.Us).environmentUrlData
            mockk {
                every { identityUrl } returns urls.base
                every { apiUrl } returns urls.base
            }
        }
    }
    private val sdkPlatformApiFactory: SdkPlatformApiFactory = mockk {
        every { getServerCommunicationConfigPlatformApi() } returns mockk()
    }
    private val sdkLoggerFactory: SdkLoggerFactory = mockk {
        every { logLevel } returns LogLevel.INFO
        every { getLogCallback() } returns mockk()
    }

    @BeforeEach
    fun setUp() {
        mockkStatic(::isBuildVersionAtLeast, ::initLogger)
        every { isBuildVersionAtLeast(version = any()) } returns true
        every { initLogger(callback = any(), level = any(), platformLogger = any()) } just runs
    }

    @AfterEach
    fun tearDown() {
        unmockkStatic(::isBuildVersionAtLeast, ::initLogger)
    }

    @Test
    fun `init should load the bitwarden_uniffi library when build version is below 31`() = runTest {
        every { isBuildVersionAtLeast(31) } returns false
        createSdkClientManager()
        verify { mockNativeLibraryManager.loadLibrary("bitwarden_uniffi") }
    }

    @Test
    fun `init should not load the bitwarden_uniffi library when build version is 31 or above`() =
        runTest {
            every { isBuildVersionAtLeast(31) } returns true
            createSdkClientManager()
            verify(exactly = 0) { mockNativeLibraryManager.loadLibrary("bitwarden_uniffi") }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `getOrCreateClient should create a new client for each userId and return a cached client for subsequent calls`() =
        runTest {
            val sdkClientManager = createSdkClientManager()
            val userId = "userId"
            val firstClient = sdkClientManager.getOrCreateClient(userId = userId)

            // Additional calls for the same userId return the same value
            val secondClient = sdkClientManager.getOrCreateClient(userId = userId)
            assertEquals(firstClient, secondClient)

            // Additional calls for different userIds should return different values
            val otherUserId = "otherUserId"
            val thirdClient = sdkClientManager.getOrCreateClient(userId = otherUserId)
            assertNotEquals(firstClient, thirdClient)
        }

    @Test
    fun `singleUseClient should create a new client everytime and run the lambda with it`() =
        runTest {
            val sdkClientManager = createSdkClientManager()
            val firstClient = sdkClientManager.singleUseClient(environment = null) { this }

            // Additional calls should always create a new client
            val secondClient = sdkClientManager.singleUseClient(environment = null) { this }
            assertNotEquals(firstClient, secondClient)
        }

    @Test
    fun `clients for a sign-in should be created with the given environment`() = runTest {
        val sdkClientManager = createSdkClientManager()

        assertTrue(sdkClientManager.prepareClient("userId", Environment.Prod.Eu))
        // The client is cached for the user, so it keeps that server.
        sdkClientManager.getOrCreateClient(userId = "userId")
        sdkClientManager.singleUseClient(environment = Environment.Prod.Us) { }

        assertEquals(
            listOf(null, Environment.Prod.Eu, Environment.Prod.Us),
            clientEnvironments,
        )
    }

    @Test
    fun `a sign-in on another server should replace the cached client`() = runTest {
        val sdkClientManager = createSdkClientManager()
        val first = sdkClientManager.getOrCreateClient(userId = "userId")

        assertTrue(sdkClientManager.prepareClient("userId", Environment.Prod.Eu))

        val second = sdkClientManager.getOrCreateClient(userId = "userId")
        assertNotEquals(first, second)
        verify(exactly = 1) { first.close() }
        assertEquals(listOf(null, null, Environment.Prod.Eu), clientEnvironments)
    }

    @Test
    fun `a sign-in on the same server should keep the open client`() = runTest {
        val sdkClientManager = createSdkClientManager()
        val stored = sdkClientManager.getOrCreateClient(userId = "userId")

        assertFalse(sdkClientManager.prepareClient("userId", Environment.Prod.Us))
        assertFalse(sdkClientManager.prepareClient("userId", Environment.Prod.Us))

        assertEquals(stored, sdkClientManager.getOrCreateClient(userId = "userId"))
        verify(exactly = 0) { stored.close() }
    }

    @Test
    fun `a sign-in without server addresses should keep the open client`() = runTest {
        val sdkClientManager = createSdkClientManager()
        val stored = sdkClientManager.getOrCreateClient(userId = "userId")
        every {
            sdkRepoFactory.getClientSettings("userId", Environment.Prod.Eu)
        } throws MissingBaseUrlException()

        assertThrows<MissingBaseUrlException> {
            sdkClientManager.prepareClient("userId", Environment.Prod.Eu)
        }

        assertEquals(stored, sdkClientManager.getOrCreateClient(userId = "userId"))
        verify(exactly = 0) { stored.close() }
    }

    @Test
    fun `destroyClient should call close on the Client and remove it from the cache`() = runTest {
        val sdkClientManager = createSdkClientManager()
        val userId = "userId"
        val firstClient = sdkClientManager.getOrCreateClient(userId = userId)

        sdkClientManager.destroyClient(userId = userId)

        verify { firstClient.close() }

        // New calls for the same userId should return different values
        val secondClient = sdkClientManager.getOrCreateClient(userId = userId)
        assertNotEquals(firstClient, secondClient)
    }

    private fun createSdkClientManager(): SdkClientManagerImpl = SdkClientManagerImpl(
        dispatcherManager = FakeDispatcherManager(),
        clientProvider = { _, _, environment ->
            clientEnvironments.add(environment)
            mockk(relaxed = true)
        },
        nativeLibraryManager = mockNativeLibraryManager,
        featureFlagManager = mockk(),
        sdkRepoFactory = sdkRepoFactory,
        sdkPlatformApiFactory = sdkPlatformApiFactory,
        sdkLoggerFactory = sdkLoggerFactory,
    )
}
