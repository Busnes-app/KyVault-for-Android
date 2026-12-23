package com.x8bit.bitwarden.data.platform.repository

import app.cash.turbine.test
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.toEnvironmentUrls
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.FakeEnvironmentDiskSource
import com.x8bit.bitwarden.ky.branding.KyBrandConfig
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

class EnvironmentRepositoryTest {

    private val dispatcherManager: DispatcherManager = FakeDispatcherManager()

    private val fakeEnvironmentDiskSource = FakeEnvironmentDiskSource()
    private val fakeAuthDiskSource = FakeAuthDiskSource()

    private val repository: EnvironmentRepository = EnvironmentRepositoryImpl(
        environmentDiskSource = fakeEnvironmentDiskSource,
        authDiskSource = fakeAuthDiskSource,
        dispatcherManager = dispatcherManager,
    )

    @BeforeEach
    fun setUp() {
        mockkStatic(EnvironmentUrlDataJson::toEnvironmentUrls)
    }

    @AfterEach
    fun tearDown() {
        unmockkStatic(EnvironmentUrlDataJson::toEnvironmentUrls)
    }

    @Test
    fun `after initialize changes to the active user should update the environment if necessary`() {
        assertEquals(
            KyBrandConfig.defaultEnvironment(),
            repository.environment,
        )
        assertEquals(
            null,
            fakeEnvironmentDiskSource.preAuthEnvironmentUrlData,
        )

        repository.initialize()

        // Updating the environment for the active user to a non-null value triggers an update
        // in the saved environment.
        fakeAuthDiskSource.userState = getMockUserState(
            environmentForActiveUser = EnvironmentUrlDataJson.DEFAULT_EU,
        )
        assertEquals(
            Environment.Prod.Eu,
            repository.environment,
        )
        assertEquals(
            EnvironmentUrlDataJson.DEFAULT_EU,
            fakeEnvironmentDiskSource.preAuthEnvironmentUrlData,
        )

        // Updating the environment for the active user to a null value leaves the current
        // environment unchanged.
        fakeAuthDiskSource.userState = getMockUserState(
            environmentForActiveUser = null,
        )
        assertEquals(
            Environment.Prod.Eu,
            repository.environment,
        )
        assertEquals(
            EnvironmentUrlDataJson.DEFAULT_EU,
            fakeEnvironmentDiskSource.preAuthEnvironmentUrlData,
        )
    }

    @Test
    fun `updates to the same active account keep the server selected for adding another account`() {
        repository.initialize()
        val activeAccountState = getMockUserState(
            environmentForActiveUser = EnvironmentUrlDataJson.DEFAULT_EU,
        )
        fakeAuthDiskSource.userState = activeAccountState
        val selected = Environment.SelfHosted(
            environmentUrlData = EnvironmentUrlDataJson(base = "https://vault.example.com"),
        )
        repository.environment = selected

        // A background sync writes the active account again without changing its server.
        fakeAuthDiskSource.userState = activeAccountState.copy(
            accounts = activeAccountState.accounts.mapValues { (_, account) ->
                account.copy(profile = mockk())
            },
        )
        assertEquals(selected, repository.environment)

        // A real server change of the active account is still picked up.
        fakeAuthDiskSource.userState = getMockUserState(
            environmentForActiveUser = EnvironmentUrlDataJson.DEFAULT_US,
        )
        assertEquals(Environment.Prod.Us, repository.environment)
    }

    @Test
    fun `an app start with a signed-out account keeps the server selected for signing in`() {
        val selected = EnvironmentUrlDataJson(base = "https://vault.example.com")
        fakeAuthDiskSource.userState = getMockUserState(
            environmentForActiveUser = EnvironmentUrlDataJson.DEFAULT_EU,
        )
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = selected

        repository.initialize()

        assertEquals(selected, fakeEnvironmentDiskSource.preAuthEnvironmentUrlData)
    }

    @Test
    fun `an app start with a signed-in account selects the server of that account`() {
        val userState = getMockUserState(
            environmentForActiveUser = EnvironmentUrlDataJson.DEFAULT_EU,
        )
        fakeAuthDiskSource.userState = userState
        fakeAuthDiskSource.storeAccountTokens(
            userId = userState.activeUserId,
            accountTokens = AccountTokensJson(accessToken = "access", refreshToken = "refresh"),
        )
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData =
            EnvironmentUrlDataJson(base = "https://vault.example.com")

        repository.initialize()

        assertEquals(
            EnvironmentUrlDataJson.DEFAULT_EU,
            fakeEnvironmentDiskSource.preAuthEnvironmentUrlData,
        )
    }

    @Test
    fun `environment should pull from and update EnvironmentDiskSource`() {
        val environmentUrlDataJson = mockk<EnvironmentUrlDataJson>()
        val environment = mockk<Environment> {
            every { environmentUrlData } returns environmentUrlDataJson
        }
        every { environmentUrlDataJson.toEnvironmentUrls() } returns environment

        // The repository exposes a non-null default value when the disk source is empty
        assertNull(fakeEnvironmentDiskSource.preAuthEnvironmentUrlData)
        assertEquals(
            KyBrandConfig.defaultEnvironment(),
            repository.environment,
        )

        // Updating the repository updates the disk source
        repository.environment = environment
        assertEquals(
            environmentUrlDataJson,
            fakeEnvironmentDiskSource.preAuthEnvironmentUrlData,
        )

        // Updating the disk source updates the repository
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = null
        assertEquals(
            KyBrandConfig.defaultEnvironment(),
            repository.environment,
        )
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = environmentUrlDataJson
        assertEquals(
            environment,
            repository.environment,
        )
    }

    @Test
    fun `environmentStateFow should react to changes in environment`() = runTest {
        val environmentUrlDataJson = mockk<EnvironmentUrlDataJson>()
        val environment = mockk<Environment> {
            every { environmentUrlData } returns environmentUrlDataJson
            every { type } returns Environment.Type.US
        }
        every { environmentUrlDataJson.toEnvironmentUrls() } returns environment

        repository.environmentStateFlow.test {
            // The initial values of the Flow and the property are in sync
            assertEquals(
                KyBrandConfig.defaultEnvironment(),
                repository.environment,
            )
            assertEquals(
                KyBrandConfig.defaultEnvironment(),
                awaitItem(),
            )

            // Updating the property causes a flow emissions
            repository.environment = environment
            assertEquals(environment, awaitItem())
        }
    }

    @Test
    fun `loadEnvironmentForEmail should update the environment`() = runTest {
        val environmentUrlDataJson = mockk<EnvironmentUrlDataJson>()
        val environment = mockk<Environment> {
            every { environmentUrlData } returns environmentUrlDataJson
        }
        every { environmentUrlDataJson.toEnvironmentUrls() } returns environment

        fakeEnvironmentDiskSource.storePreAuthEnvironmentUrlDataForEmail(
            userEmail = EMAIL,
            environmentUrlDataJson,
        )

        repository.loadEnvironmentForEmail(userEmail = EMAIL)

        assertEquals(
            environment,
            repository.environment,
        )
    }

    @Test
    fun `loadEnvironmentForEmail returns false on fail`() = runTest {
        val result = repository.loadEnvironmentForEmail(userEmail = EMAIL)
        assertFalse(result)
    }

    @Test
    fun `saveEnvironmentForEmail should save the given environment`() = runTest {
        val environmentUrlDataJson = mockk<EnvironmentUrlDataJson>()
        val environment = mockk<Environment> {
            every { environmentUrlData } returns environmentUrlDataJson
        }
        every { environmentUrlDataJson.toEnvironmentUrls() } returns environment

        // Another server is selected by the time the registration is confirmed.
        repository.environment = Environment.Prod.Us
        fakeEnvironmentDiskSource.storePreAuthEnvironmentUrlDataForEmail(
            userEmail = EMAIL,
            environmentUrlDataJson,
        )

        repository.saveEnvironmentForEmail(
            userEmail = EMAIL,
            environment = Environment.Prod.Eu,
        )

        assertEquals(
            Environment.Prod.Eu.environmentUrlData,
            fakeEnvironmentDiskSource
                .getPreAuthEnvironmentUrlDataForEmail(
                    userEmail = EMAIL,
                ),
        )
    }

    @Test
    fun `switching to a stored account with null environmentUrlData preserves legacy US server`() {
        repository.initialize()
        val krotriEnv = EnvironmentUrlDataJson(base = "https://vault.krotri.app")
        fakeAuthDiskSource.userState = UserStateJson(
            activeUserId = "krotriUser",
            accounts = mapOf(
                "krotriUser" to AccountJson(
                    profile = mockk(),
                    tokens = mockk(),
                    settings = AccountJson.Settings(environmentUrlData = krotriEnv),
                ),
                "legacyUser" to AccountJson(
                    profile = mockk(),
                    tokens = mockk(),
                    settings = AccountJson.Settings(environmentUrlData = null),
                ),
            ),
        )
        assertEquals(krotriEnv, fakeEnvironmentDiskSource.preAuthEnvironmentUrlData)

        fakeAuthDiskSource.userState =
            fakeAuthDiskSource.userState!!.copy(activeUserId = "legacyUser")
        assertEquals(Environment.Prod.Us, repository.environment)
        assertEquals(
            EnvironmentUrlDataJson.DEFAULT_US,
            fakeEnvironmentDiskSource.preAuthEnvironmentUrlData,
        )

        // Logging out the last account resets the legacy US fallback in Krotri flavor without
        // altering upstream behavior in Ky flavor.
        fakeAuthDiskSource.userState = null
        if (KyBrandConfig.isKrotriBrand) {
            assertNull(fakeEnvironmentDiskSource.preAuthEnvironmentUrlData)
        } else {
            assertEquals(
                EnvironmentUrlDataJson.DEFAULT_US,
                fakeEnvironmentDiskSource.preAuthEnvironmentUrlData,
            )
        }
        assertEquals(KyBrandConfig.defaultEnvironment(), repository.environment)
    }

    @Test
    fun `logging out a custom self-hosted account preserves the custom server URL`() {
        repository.initialize()
        val customEnv = EnvironmentUrlDataJson(base = "https://vault.example.com")
        fakeAuthDiskSource.userState = getMockUserState(environmentForActiveUser = customEnv)
        assertEquals(customEnv, fakeEnvironmentDiskSource.preAuthEnvironmentUrlData)

        fakeAuthDiskSource.userState = null
        assertEquals(customEnv, fakeEnvironmentDiskSource.preAuthEnvironmentUrlData)
        assertEquals(Environment.SelfHosted(customEnv), repository.environment)
    }

    @Test
    fun `activeAccountEnvironment is the stored server while another one is selected`() {
        assertEquals(repository.environment, repository.activeAccountEnvironment)

        repository.initialize()
        fakeAuthDiskSource.userState = getMockUserState(
            environmentForActiveUser = EnvironmentUrlDataJson.DEFAULT_EU,
        )
        repository.environment = Environment.Prod.Us

        assertEquals(Environment.Prod.Us, repository.environment)
        assertEquals(Environment.Prod.Eu, repository.activeAccountEnvironment)

        // An account without server data belongs to the legacy US server.
        fakeAuthDiskSource.userState = getMockUserState(environmentForActiveUser = null)
        repository.environment = Environment.Prod.Eu
        assertEquals(Environment.Prod.Us, repository.activeAccountEnvironment)
    }

    private fun getMockUserState(
        environmentForActiveUser: EnvironmentUrlDataJson?,
    ): UserStateJson =
        UserStateJson(
            activeUserId = "activeUserId",
            accounts = mapOf(
                "activeUserId" to AccountJson(
                    profile = mockk(),
                    tokens = mockk(),
                    settings = AccountJson.Settings(
                        environmentUrlData = environmentForActiveUser,
                    ),
                ),
            ),
        )
}

private const val EMAIL = "email@example.com"
