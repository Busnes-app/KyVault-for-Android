package com.x8bit.bitwarden.ky.keyring

import androidx.work.BackoffPolicy
import androidx.work.NetworkType
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.core.data.manager.toast.ToastManager
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.data.manager.appstate.AppStateManager
import com.bitwarden.data.manager.appstate.model.AppForegroundState
import com.bitwarden.ui.platform.base.MainDispatcherExtension
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.verify
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import java.util.concurrent.TimeUnit

@ExtendWith(MainDispatcherExtension::class)
@OptIn(ExperimentalCoroutinesApi::class)
class VaultAccessCheckTest {
    private val userStateFlow = MutableStateFlow<UserStateJson?>(null)
    private val foregroundFlow = MutableStateFlow(AppForegroundState.BACKGROUNDED)
    private val finishedSignOutFlow = MutableSharedFlow<Unit>(extraBufferCapacity = 1)
    private val authDiskSource = mockk<AuthDiskSource> {
        every { userState } answers { this@VaultAccessCheckTest.userStateFlow.value }
        every { this@mockk.userStateFlow } returns this@VaultAccessCheckTest.userStateFlow
        every { hasKeyringAccountProvenance(any()) } returns false
        every { getAccountTokens(any()) } answers {
            AccountTokensJson(accessToken = null, refreshToken = "token of ${firstArg<String>()}")
        }
    }
    private val authRepository = mockk<AuthRepository> {
        every { refreshAccessTokenSynchronously(any()) } returns "token".asSuccess()
    }
    private val accountStore = mockk<VaultKeyringAccountStore> {
        every { isKeyringAccount(any()) } answers { firstArg<String>().startsWith("krotri") }
        every { isSignOutPending(any()) } returns false
        every { isRefreshDue(any()) } returns false
        every { takeEndedNotice() } returns null
        every { finishedSignOutFlow } returns this@VaultAccessCheckTest.finishedSignOutFlow
    }
    private val toastManager = mockk<ToastManager> {
        every { show(message = any()) } just runs
    }
    private val askedAbout = mutableListOf<String>()
    private val statuses = mutableMapOf<String, Int?>()
    private val schedule = mockk<VaultAccessCheck.Schedule>(relaxed = true)

    @Test
    fun `timetable exists for as long as a keyring account is on the phone`() {
        createCheck().initialize()
        verify(exactly = 1) { schedule.stop() }
        verify(exactly = 0) { schedule.start() }

        setAccounts("other")
        verify(exactly = 0) { schedule.start() }

        // A lock, a pause or another active account changes the state, not the timetable.
        setAccounts("other", "krotri-1")
        setAccounts("krotri-1")
        verify(exactly = 1) { schedule.start() }
        verify(exactly = 1) { schedule.stop() }

        setAccounts("other")
        verify(exactly = 2) { schedule.stop() }
    }

    @Test
    fun `only keyring accounts are asked about, also one whose record is lost`() = runTest {
        setAccounts("other", "krotri-1", "lost")
        every { authDiskSource.hasKeyringAccountProvenance("lost") } returns true

        assertEquals(VaultAccessCheck.Outcome.DONE, createCheck(testDispatchers()).run())

        assertEquals(listOf("token of krotri-1", "token of lost"), askedAbout)
    }

    @Test
    fun `account without a token is not asked about`() = runTest {
        setAccounts("krotri-1")
        every { authDiskSource.getAccountTokens(any()) } returns null

        assertEquals(VaultAccessCheck.Outcome.DONE, createCheck(testDispatchers()).run())

        assertEquals(emptyList<String>(), askedAbout)
        verify(exactly = 0) { authRepository.refreshAccessTokenSynchronously(any()) }
    }

    @Test
    fun `only a 401 leads to a refresh, once and for that account only`() = runTest {
        setAccounts("krotri-1", "krotri-2")
        for (status in listOf(null, 200, 204, 302, 400, 403, 404, 429, 500, 502, 503)) {
            statuses["token of krotri-1"] = status
            createCheck(testDispatchers()).run()
        }
        verify(exactly = 0) { authRepository.refreshAccessTokenSynchronously(any()) }

        statuses["token of krotri-1"] = 401
        assertEquals(VaultAccessCheck.Outcome.DONE, createCheck(testDispatchers()).run())
        verify(exactly = 1) { authRepository.refreshAccessTokenSynchronously(any()) }
        verify(exactly = 1) { authRepository.refreshAccessTokenSynchronously("krotri-1") }
    }

    @Test
    fun `live sign-in is refreshed before the server ends it as unused`() =
        runTest {
            setAccounts("krotri-1", "krotri-2")
            every { accountStore.isRefreshDue("krotri-1") } returns true
            for (status in listOf(null, 200, 400, 403, 404, 429, 500, 503)) {
                statuses["token of krotri-1"] = status
                createCheck(testDispatchers()).run()
            }
            verify(exactly = 0) { authRepository.refreshAccessTokenSynchronously(any()) }

            statuses["token of krotri-1"] = 204
            createCheck(testDispatchers()).run()
            verify(exactly = 1) { authRepository.refreshAccessTokenSynchronously(any()) }
            verify(exactly = 1) { authRepository.refreshAccessTokenSynchronously("krotri-1") }
        }

    @Test
    fun `only a busy server slows the check down, and every account is still asked about`() =
        runTest {
            setAccounts("krotri-1", "krotri-2")
            for (status in listOf(null, 204, 400, 401, 404, 429, 500, 503)) {
                statuses["token of krotri-1"] = status
                val expected = if (status == 429 || status == 503) {
                    VaultAccessCheck.Outcome.BUSY
                } else {
                    VaultAccessCheck.Outcome.DONE
                }
                assertEquals(expected, createCheck(testDispatchers()).run(), "HTTP $status")
            }
            assertEquals(8, askedAbout.count { it == "token of krotri-2" })
        }

    @Test
    fun `check ends only after a deletion has ended, but not later than a minute`() = runTest {
        setAccounts("krotri-1")
        every { accountStore.isSignOutPending("krotri-1") } returns true
        val check = createCheck(testDispatchers())

        val first = async { check.run() }
        advanceTimeBy(5_000L)
        runCurrent()
        assertFalse(first.isCompleted)
        every { accountStore.isSignOutPending("krotri-1") } returns false
        advanceTimeBy(1_000L)
        assertTrue(first.isCompleted)

        every { accountStore.isSignOutPending("krotri-1") } returns true
        val second = async { check.run() }
        delay(61_000L)
        assertTrue(second.isCompleted)
    }

    @Test
    fun `deleted account is mentioned once, when the app is opened`() {
        every { accountStore.takeEndedNotice() } returnsMany
            listOf(VaultKeyringAccountStore.EndedNotice.DELETED, null)
        createCheck().initialize()
        verify(exactly = 0) { toastManager.show(message = any()) }

        foregroundFlow.value = AppForegroundState.FOREGROUNDED
        foregroundFlow.value = AppForegroundState.BACKGROUNDED
        foregroundFlow.value = AppForegroundState.FOREGROUNDED
        verify(exactly = 1) { toastManager.show(message = any()) }
    }

    @Test
    fun `user is told the truth when an account ends while the app is open`() {
        val messages = mutableListOf<String>()
        every { toastManager.show(message = capture(messages)) } just runs
        createCheck().initialize()
        // Not while the app is closed: nobody would see it.
        finishedSignOutFlow.tryEmit(Unit)
        verify(exactly = 0) { accountStore.takeEndedNotice() }

        every { accountStore.takeEndedNotice() } returns
            VaultKeyringAccountStore.EndedNotice.INCOMPLETE
        foregroundFlow.value = AppForegroundState.FOREGROUNDED
        every { accountStore.takeEndedNotice() } returns
            VaultKeyringAccountStore.EndedNotice.DELETED
        finishedSignOutFlow.tryEmit(Unit)

        assertEquals(2, messages.size)
        assertTrue(messages[0].endsWith("Not all of its data is deleted yet."))
        assertTrue(messages[1].endsWith("Its vault was deleted from this phone."))
    }

    @Test
    fun `request runs hourly with a network, starts at different times and backs off`() {
        val specs = List(20) { accessCheckRequest().workSpec }
        specs.forEach {
            assertEquals(TimeUnit.HOURS.toMillis(1), it.intervalDuration)
            assertEquals(NetworkType.CONNECTED, it.constraints.requiredNetworkType)
            assertEquals(BackoffPolicy.EXPONENTIAL, it.backoffPolicy)
            assertEquals(TimeUnit.HOURS.toMillis(1), it.backoffDelayDuration)
            assertTrue(it.initialDelay in 0L until TimeUnit.HOURS.toMillis(1))
        }
        assertTrue(specs.map { it.initialDelay }.distinct().size > 1)
    }

    /** The time limit in the check needs the clock of the running test. */
    private fun TestScope.testDispatchers() =
        FakeDispatcherManager(io = StandardTestDispatcher(testScheduler))

    private fun setAccounts(vararg userIds: String) {
        userStateFlow.value = UserStateJson(
            activeUserId = userIds.first(),
            accounts = userIds.associateWith { mockk() },
        )
    }

    private fun createCheck(
        dispatcherManager: FakeDispatcherManager = FakeDispatcherManager(),
    ) = VaultAccessCheck(
        authDiskSource = authDiskSource,
        authRepository = authRepository,
        accountStore = accountStore,
        appStateManager = mockk<AppStateManager> {
            every { appForegroundStateFlow } returns foregroundFlow
        },
        toastManager = toastManager,
        schedule = schedule,
        dispatcherManager = dispatcherManager,
        requestStatus = { refreshToken ->
            askedAbout += refreshToken
            statuses.getOrDefault(refreshToken, 204)?.let {
                VaultKeyringApiClient.DeviceStatus(statusCode = it)
            }
        },
    )
}
