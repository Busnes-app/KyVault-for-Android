package com.x8bit.bitwarden.data.vault.manager

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.cash.turbine.test
import com.bitwarden.core.InitOrgCryptoRequest
import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.InitUserCryptoRequest
import com.bitwarden.core.MasterPasswordUnlockData
import com.bitwarden.core.V2UpgradeToken
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.core.data.manager.realtime.RealtimeManager
import com.bitwarden.core.data.util.asFailure
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.crypto.HashPurpose
import com.bitwarden.crypto.Kdf
import com.bitwarden.data.datasource.disk.base.FakeSharedPreferences
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.manager.appstate.FakeAppStateManager
import com.bitwarden.data.manager.appstate.model.AppCreationState
import com.bitwarden.data.manager.appstate.model.AppForegroundState
import com.bitwarden.network.model.V2UpgradeTokenJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.ForcePasswordResetReason
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.sdk.AuthSdkSource
import com.x8bit.bitwarden.data.auth.manager.KdfManager
import com.x8bit.bitwarden.data.auth.manager.TrustedDeviceManager
import com.x8bit.bitwarden.data.auth.manager.UserLogoutManager
import com.x8bit.bitwarden.data.auth.manager.model.LogoutEvent
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import com.x8bit.bitwarden.data.auth.repository.model.UpdateKdfMinimumsResult
import com.x8bit.bitwarden.data.auth.repository.model.createMockWrappedAccountCryptographicState
import com.x8bit.bitwarden.data.auth.repository.util.toSdkParams
import com.x8bit.bitwarden.data.auth.repository.util.updateForcePasswordReset
import com.x8bit.bitwarden.data.platform.manager.keyrotation.KeyRotationManager
import com.x8bit.bitwarden.data.platform.manager.policy.PasswordPolicyManager
import com.x8bit.bitwarden.data.platform.repository.SettingsRepository
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeout
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeoutAction
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.model.InitializeCryptoResult
import com.x8bit.bitwarden.data.vault.manager.model.VaultStateEvent
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockData
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockResult
import com.x8bit.bitwarden.data.vault.repository.util.statusFor
import com.x8bit.bitwarden.data.vault.repository.util.toV2UpgradeTokenJson
import com.x8bit.bitwarden.ky.branding.KyBrandConfig
import com.x8bit.bitwarden.ky.keyring.VaultAccessClock
import com.x8bit.bitwarden.ky.crypto.UnsupportedKeySettingsException
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringLifecycleGate
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyRecordFormat
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyStore
import io.mockk.clearMocks
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.runs
import io.mockk.slot
import io.mockk.spyk
import io.mockk.unmockkObject
import io.mockk.verify
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.security.SecureRandom
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import com.x8bit.bitwarden.ky.keyring.acceptNow
import com.x8bit.bitwarden.ky.keyring.completeSignIn

@OptIn(ExperimentalCoroutinesApi::class)
@Suppress("LargeClass")
class VaultLockManagerTest {
    @TempDir
    lateinit var tempDir: File

    private val broadcastReceiver = slot<BroadcastReceiver>()
    private val context: Context = mockk {
        @SuppressLint("UnspecifiedRegisterReceiverFlag")
        every { registerReceiver(capture(broadcastReceiver), any()) } returns null
    }
    private val fakeAuthDiskSource = spyk(FakeAuthDiskSource())
    private val fakeAppStateManager = FakeAppStateManager()
    private val authSdkSource: AuthSdkSource = mockk {
        coEvery {
            hashPassword(
                salt = MOCK_MASTER_PASSWORD_UNLOCK_DATA.salt,
                password = "mockValue",
                kdf = MOCK_MASTER_PASSWORD_UNLOCK_DATA.kdf,
                purpose = HashPurpose.LOCAL_AUTHORIZATION,
            )
        } returns "hashedPassword".asSuccess()
    }
    private val vaultSdkSource: VaultSdkSource = mockk {
        every { clearCrypto(userId = any()) } just runs
    }

    private val mutableLogoutResultFlow = MutableSharedFlow<LogoutEvent>()
    private val userLogoutManager: UserLogoutManager = mockk {
        every { logout(userId = any(), reason = any()) } just runs
        every { softLogout(userId = any(), reason = any()) } just runs
        every { logoutEventFlow } returns mutableLogoutResultFlow.asSharedFlow()
    }
    private val trustedDeviceManager: TrustedDeviceManager = mockk()
    private val mutableVaultTimeoutStateFlow =
        MutableStateFlow<VaultTimeout>(VaultTimeout.ThirtyMinutes)
    private val mutableVaultTimeoutActionStateFlow = MutableStateFlow(VaultTimeoutAction.LOCK)
    private val settingsRepository: SettingsRepository = mockk {
        every { getVaultTimeoutStateFlow(any()) } returns mutableVaultTimeoutStateFlow
        every { getVaultTimeoutActionStateFlow(any()) } returns mutableVaultTimeoutActionStateFlow
    }
    private val testDispatcher = UnconfinedTestDispatcher()
    private val fakeDispatcherManager = FakeDispatcherManager(unconfined = testDispatcher)
    private val realtimeManager: RealtimeManager = mockk {
        every { elapsedRealtimeMs } returns FIXED_CLOCK.millis()
    }
    private val kdfManager: KdfManager = mockk {
        every { needsKdfUpdateToMinimums(userId = any()) } returns false
        coEvery {
            updateKdfToMinimumsIfNeeded(userId = any(), password = any())
        } returns UpdateKdfMinimumsResult.Success
    }
    private val pinProtectedUserKeyManager: PinProtectedUserKeyManager = mockk {
        coEvery { migratePinProtectedUserKeyIfNeeded(userId = any()) } just runs
    }
    private val passwordPolicyManager: PasswordPolicyManager = mockk {
        every { validatePasswordAgainstPolicies(password = any(), isCreation = any()) } returns true
    }
    private val keyRotationManager: KeyRotationManager = mockk {
        coEvery { rotateAutoUnlockKey(userId = any()) } just runs
        coEvery { rotateAuthenticatorSyncKey(userId = any()) } just runs
    }

    private val lifecycleGate = VaultKeyringLifecycleGate()

    private val vaultLockManager: VaultLockManager = VaultLockManagerImpl(
        lifecycleGate = lifecycleGate,
        context = context,
        clock = FIXED_CLOCK,
        realtimeManager = realtimeManager,
        authDiskSource = fakeAuthDiskSource,
        authSdkSource = authSdkSource,
        vaultSdkSource = vaultSdkSource,
        settingsRepository = settingsRepository,
        appStateManager = fakeAppStateManager,
        userLogoutManager = userLogoutManager,
        trustedDeviceManager = trustedDeviceManager,
        dispatcherManager = fakeDispatcherManager,
        kdfManager = kdfManager,
        pinProtectedUserKeyManager = pinProtectedUserKeyManager,
        passwordPolicyManager = passwordPolicyManager,
        keyRotationManager = keyRotationManager,
    )

    @Test
    fun `broadcast receiver should be registered on initialization`() {
        verify(exactly = 1) {
            @SuppressLint("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(any(), any())
        }
    }

    @Test
    fun `first creation should sign out on timeout although the tokens cannot be opened yet`() {
        setAccountTokens()
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        fakeAuthDiskSource.areAccountTokensUnreadable = true
        mutableVaultTimeoutStateFlow.value = VaultTimeout.FifteenMinutes
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOGOUT

        fakeAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = false)
        fakeAuthDiskSource.areAccountTokensUnreadable = false
        fakeAppStateManager.appForegroundState = AppForegroundState.FOREGROUNDED

        verify(exactly = 1) {
            userLogoutManager.softLogout(userId = USER_ID, reason = LogoutReason.Timeout)
        }
    }

    @Test
    fun `first creation should not sign out an account without stored tokens`() {
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOGOUT

        fakeAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = false)

        verify(exactly = 0) { userLogoutManager.softLogout(userId = any(), reason = any()) }
    }

    @Test
    fun `tokens should be read again on the IO dispatcher only`() {
        val io = StandardTestDispatcher()
        val appStateManager = FakeAppStateManager()
        VaultLockManagerImpl(
            lifecycleGate = VaultKeyringLifecycleGate(),
            context = mockk { every { registerReceiver(any(), any()) } returns null },
            clock = FIXED_CLOCK,
            realtimeManager = realtimeManager,
            authDiskSource = fakeAuthDiskSource,
            authSdkSource = authSdkSource,
            vaultSdkSource = vaultSdkSource,
            settingsRepository = settingsRepository,
            appStateManager = appStateManager,
            userLogoutManager = userLogoutManager,
            trustedDeviceManager = trustedDeviceManager,
            dispatcherManager = FakeDispatcherManager(io = io, unconfined = testDispatcher),
            kdfManager = kdfManager,
            pinProtectedUserKeyManager = pinProtectedUserKeyManager,
            passwordPolicyManager = passwordPolicyManager,
            keyRotationManager = keyRotationManager,
        )
        io.scheduler.runCurrent()
        val previousCount = fakeAuthDiskSource.rereadAccountTokensCount

        appStateManager.appCreationState = AppCreationState.Created(isAutoFill = false)
        assertEquals(previousCount, fakeAuthDiskSource.rereadAccountTokensCount)
        io.scheduler.runCurrent()
        assertEquals(previousCount + 1, fakeAuthDiskSource.rereadAccountTokensCount)

        appStateManager.appForegroundState = AppForegroundState.FOREGROUNDED
        assertEquals(previousCount + 1, fakeAuthDiskSource.rereadAccountTokensCount)
        io.scheduler.runCurrent()
        assertEquals(previousCount + 2, fakeAuthDiskSource.rereadAccountTokensCount)
    }

    @Test
    fun `return to the foreground should read tokens again`() {
        fakeAppStateManager.appForegroundState = AppForegroundState.BACKGROUNDED
        val previousCount = fakeAuthDiskSource.rereadAccountTokensCount

        fakeAppStateManager.appForegroundState = AppForegroundState.FOREGROUNDED

        assertEquals(previousCount + 1, fakeAuthDiskSource.rereadAccountTokensCount)
    }

    @Test
    fun `broadcast intent should reset active job`() {
        setAccountTokens()
        fakeAuthDiskSource.userState = MOCK_USER_STATE

        // Setup state as unlocked
        mutableVaultTimeoutStateFlow.value = VaultTimeout.OneMinute
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOCK
        fakeAppStateManager.appForegroundState = AppForegroundState.FOREGROUNDED
        verifyUnlockedVaultBlocking(userId = USER_ID)
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        // Background the app
        fakeAppStateManager.appForegroundState = AppForegroundState.BACKGROUNDED

        // Advance by 30 seconds (half of what is required to lock the app)
        testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 30 * 1000L)

        // Still unlocked
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        // Receive the screen on event
        broadcastReceiver.captured.onReceive(context, Intent())

        // Still unlocked
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        // Because the test clock is fixed, this should mean that we need to advance the clock a
        // full minute to get the vault to lock.
        testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 30 * 1000L)

        // Still unlocked
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 31 * 1000L)

        // Finally locked
        assertFalse(vaultLockManager.isVaultUnlocked(USER_ID))
    }

    @Test
    fun `vaultStateEventFlow should emit Locked event when vault state changes to locked`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            // Ensure the vault is unlocked
            verifyUnlockedVault(userId = USER_ID)

            vaultLockManager.vaultStateEventFlow.test {
                vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)
                assertEquals(VaultStateEvent.Locked(userId = USER_ID), awaitItem())
                fakeAuthDiskSource.assertLastLockTimestamp(
                    userId = USER_ID,
                    expectedValue = FIXED_CLOCK.instant(),
                )
            }
        }

    @Test
    fun `lock that comes after a sign-out keeps no time and leaves no auto-unlock key`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            verifyUnlockedVault(userId = USER_ID)
            fakeAuthDiskSource.userState = null
            fakeAuthDiskSource.storeUserAutoUnlockKey(USER_ID, "key")

            vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)

            fakeAuthDiskSource.assertLastLockTimestamp(userId = USER_ID, expectedValue = null)
            assertNull(fakeAuthDiskSource.getUserAutoUnlockKey(userId = USER_ID))
        }

    @Test
    fun `lock stores its time and drops the auto-unlock key while no sign-out can begin`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            verifyUnlockedVault(userId = USER_ID)
            val isGateFree = mutableListOf<Boolean>()
            fun noteGate() {
                val other = Thread { lifecycleGate.withGate { } }.apply { isDaemon = true }
                other.start()
                other.join(200L)
                isGateFree += !other.isAlive
            }
            every { fakeAuthDiskSource.storeUserAutoUnlockKey(USER_ID, null) } answers {
                noteGate()
                callOriginal()
            }
            every { fakeAuthDiskSource.storeLastLockTimestamp(USER_ID, any()) } answers {
                noteGate()
                callOriginal()
            }

            vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)

            assertEquals(listOf(false, false), isGateFree)
        }

    @Test
    fun `failed unlocks that end after a sign-out count for nothing`() = runTest {
        fakeAuthDiskSource.userState = null
        coEvery { vaultSdkSource.initializeCrypto(userId = USER_ID, request = any()) } returns
            InitializeCryptoResult.AuthenticationError(error = Throwable("Fail")).asSuccess()

        repeat(6) {
            vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = "wrong",
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = null,
            )
        }

        fakeAuthDiskSource.assertInvalidUnlockAttempts(
            userId = USER_ID,
            invalidUnlockAttempts = null,
        )
        verify(exactly = 0) { userLogoutManager.logout(userId = any(), reason = any()) }
    }

    @Test
    fun `vaultStateEventFlow should not emit Locked event when vault state remains locked`() =
        runTest {
            // Ensure the vault is locked
            vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)

            vaultLockManager.vaultStateEventFlow.test {
                vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)
                expectNoEvents()
            }
        }

    @Test
    fun `vaultStateEventFlow should emit Unlocked event when vault state changes to unlocked`() =
        runTest {
            // Ensure the vault is locked
            vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)

            vaultLockManager.vaultStateEventFlow.test {
                verifyUnlockedVault(userId = USER_ID)
                assertEquals(VaultStateEvent.Unlocked(userId = USER_ID), awaitItem())
            }
        }

    @Test
    fun `vaultStateEventFlow should not emit Unlocked event when vault state remains unlocked`() =
        runTest {
            // Ensure the vault is unlocked
            verifyUnlockedVault(userId = USER_ID)

            vaultLockManager.vaultStateEventFlow.test {
                // There is no great way to directly call the internal setVaultToUnlocked
                // but that will be called internally again when syncing.
                vaultLockManager.syncVaultState(userId = USER_ID)
                expectNoEvents()
            }
        }

    @Test
    fun `open keyring vault is locked at the moment its time without the server ends`() = runTest {
        var nowMs = 0L
        val store = createTimedKeyringStore { testDispatcher.scheduler.currentTime + nowMs }
        val manager = createKeyringLockManager(store)
        manager.syncVaultState(userId = USER_ID)
        testDispatcher.scheduler.advanceTimeBy(VaultAccessClock.LIMIT_MS - 1L)
        // A success in the meantime gives more time.
        store.acceptNow(USER_ID)
        testDispatcher.scheduler.advanceTimeBy(VaultAccessClock.LIMIT_MS - 1L)
        assertEquals(
            VaultUnlockData.Status.UNLOCKED,
            manager.vaultUnlockDataStateFlow.value.statusFor(USER_ID),
        )

        testDispatcher.scheduler.advanceTimeBy(2L)
        assertNull(manager.vaultUnlockDataStateFlow.value.statusFor(USER_ID))

        // Nothing opens it again before the next success.
        manager.syncVaultState(userId = USER_ID)
        assertNull(manager.vaultUnlockDataStateFlow.value.statusFor(USER_ID))
        nowMs = 1L
        store.acceptNow(USER_ID)
        manager.syncVaultState(userId = USER_ID)
        assertTrue(manager.isVaultUnlocked(USER_ID))
    }

    @Test
    fun `every way into an open vault locks it when its time ended while the phone slept`() =
        runTest {
            // The timer never runs here, as on a sleeping phone.
            val waysIn = mapOf<String, (VaultLockManager) -> Unit>(
                "query" to { assertFalse(it.isVaultUnlocked(USER_ID)) },
                "foreground" to {
                    fakeAppStateManager.appForegroundState = AppForegroundState.FOREGROUNDED
                },
                "screen on" to { broadcastReceiver.captured.onReceive(context, Intent()) },
            )
            for ((name, wayIn) in waysIn) {
                fakeAppStateManager.appForegroundState = AppForegroundState.BACKGROUNDED
                var nowMs = 0L
                val store = createTimedKeyringStore { nowMs }
                broadcastReceiver.clear()
                val manager = createKeyringLockManager(store)
                manager.syncVaultState(userId = USER_ID)
                assertTrue(manager.isVaultUnlocked(USER_ID), name)

                nowMs = VaultAccessClock.LIMIT_MS
                wayIn(manager)

                assertNull(manager.vaultUnlockDataStateFlow.value.statusFor(USER_ID), name)
            }
        }

    private fun createTimedKeyringStore(nowMs: () -> Long): VaultKeyringAccountStore =
        VaultKeyringAccountStore(
            prefs = FakeSharedPreferences(),
            packageName = "org.kysecurity.vault",
            accessClock = VaultAccessClock(
                dir = tempDir,
                now = { VaultAccessClock.PhoneTime(elapsedMs = nowMs(), boot = 1) },
            ),
        ).apply {
            registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID,
                    issuer = "https://id.krotri.app",
                    orgId = "org-1",
                    kyUserId = "ky-1",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            completeSignIn(USER_ID)
        }

    private fun createKeyringLockManager(store: VaultKeyringAccountStore): VaultLockManager {
        coEvery {
            vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
        } returns "UserEncryptionKey".asSuccess()
        return VaultLockManagerImpl(
            lifecycleGate = VaultKeyringLifecycleGate(),
            context = context,
            clock = FIXED_CLOCK,
            realtimeManager = realtimeManager,
            authDiskSource = fakeAuthDiskSource,
            authSdkSource = authSdkSource,
            vaultSdkSource = vaultSdkSource,
            settingsRepository = settingsRepository,
            appStateManager = fakeAppStateManager,
            userLogoutManager = userLogoutManager,
            trustedDeviceManager = trustedDeviceManager,
            dispatcherManager = fakeDispatcherManager,
            kdfManager = kdfManager,
            pinProtectedUserKeyManager = pinProtectedUserKeyManager,
            passwordPolicyManager = passwordPolicyManager,
            keyRotationManager = keyRotationManager,
            vaultKeyringAccountStore = store,
        )
    }

    @Test
    fun `isActiveUserUnlockingFlow should emit according to the current lock state`() = runTest {
        // Ensure the vault is unlocked
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        vaultLockManager.isActiveUserUnlockingFlow.test {
            assertFalse(awaitItem())
            verifyUnlockedVault(userId = USER_ID)
            assertTrue(awaitItem())
            assertFalse(awaitItem())
            vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)
            expectNoEvents()
        }
    }

    @Test
    fun `app coming into background subsequent times should perform timeout action if necessary`() {
        setAccountTokens()
        fakeAuthDiskSource.userState = MOCK_USER_STATE

        // Start in a foregrounded state.
        fakeAppStateManager.appForegroundState = AppForegroundState.FOREGROUNDED

        // Will be used within each loop to reset the test to a suitable initial state.
        fun resetTest(vaultTimeout: VaultTimeout) {
            clearVerifications(userLogoutManager)
            mutableVaultTimeoutStateFlow.value = vaultTimeout
            fakeAppStateManager.appForegroundState = AppForegroundState.FOREGROUNDED
            verifyUnlockedVaultBlocking(userId = USER_ID)
            assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
        }

        // Test Lock action
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOCK
        MOCK_TIMEOUTS.forEach { vaultTimeout ->
            resetTest(vaultTimeout = vaultTimeout)

            fakeAppStateManager.appForegroundState = AppForegroundState.BACKGROUNDED
            // Advance by 6 minutes. Only actions with a timeout less than this will be triggered.
            testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 6 * 60 * 1000L)

            when (vaultTimeout) {
                // After 6 minutes (or action should not be performed)
                VaultTimeout.Never,
                VaultTimeout.OnAppRestart,
                VaultTimeout.FifteenMinutes,
                VaultTimeout.ThirtyMinutes,
                VaultTimeout.OneHour,
                VaultTimeout.FourHours,
                is VaultTimeout.Custom,
                    -> {
                    assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
                }

                // Before 6 minutes
                VaultTimeout.Immediately,
                VaultTimeout.OneMinute,
                VaultTimeout.FiveMinutes,
                    -> {
                    assertFalse(vaultLockManager.isVaultUnlocked(USER_ID))
                }
            }

            verify(exactly = 0) {
                userLogoutManager.softLogout(userId = any(), reason = any())
            }
        }

        // Test Logout action
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOGOUT
        MOCK_TIMEOUTS.forEach { vaultTimeout ->
            resetTest(vaultTimeout = vaultTimeout)
            fakeAppStateManager.appForegroundState = AppForegroundState.BACKGROUNDED
            // Advance by 6 minutes. Only actions with a timeout less than this will be triggered.
            testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 6 * 60 * 1000L)

            when (vaultTimeout) {
                // After 6 minutes (or action should not be performed)
                VaultTimeout.Never,
                VaultTimeout.OnAppRestart,
                VaultTimeout.FifteenMinutes,
                VaultTimeout.ThirtyMinutes,
                VaultTimeout.OneHour,
                VaultTimeout.FourHours,
                is VaultTimeout.Custom,
                    -> {
                    verify(exactly = 0) {
                        userLogoutManager.softLogout(userId = any(), reason = any())
                    }
                }

                // Before 6 minutes
                VaultTimeout.Immediately,
                VaultTimeout.OneMinute,
                VaultTimeout.FiveMinutes,
                    -> {
                    verify(exactly = 1) {
                        userLogoutManager.softLogout(
                            userId = USER_ID,
                            reason = LogoutReason.Timeout,
                        )
                    }
                }
            }
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `app being created for the first time for Never timeout should not perform timeout action`() {
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOCK
        mutableVaultTimeoutStateFlow.value = VaultTimeout.Never

        fakeAppStateManager.appCreationState = AppCreationState.Destroyed
        verifyUnlockedVaultBlocking(userId = USER_ID)
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        fakeAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = true)

        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
    }

    @Suppress("MaxLineLength")
    @Test
    fun `app being created for the first time for OnAppRestart timeout should lock vaults if necessary`() {
        setAccountTokens()
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOCK
        mutableVaultTimeoutStateFlow.value = VaultTimeout.OnAppRestart

        fakeAppStateManager.appCreationState = AppCreationState.Destroyed
        verifyUnlockedVaultBlocking(userId = USER_ID)
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        fakeAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = false)

        assertFalse(vaultLockManager.isVaultUnlocked(USER_ID))
    }

    @Suppress("MaxLineLength")
    @Test
    fun `app being created for the first time for other timeouts should check timeout action `() {
        setAccountTokens()
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOCK
        mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes

        fakeAppStateManager.appCreationState = AppCreationState.Destroyed
        verifyUnlockedVaultBlocking(userId = USER_ID)
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        fakeAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = true)

        assertFalse(vaultLockManager.isVaultUnlocked(USER_ID))
    }

    @Test
    fun `Verify Checking for timeout should take place for a user with logged in state`() {
        setAccountTokens()
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOGOUT
        mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes

        fakeAppStateManager.appCreationState = AppCreationState.Destroyed
        verifyUnlockedVaultBlocking(userId = USER_ID)
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        fakeAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = false)

        verify(exactly = 1) { settingsRepository.getVaultTimeoutActionStateFlow(USER_ID) }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `Verify Checking for timeout should not take place for a user who is already in the soft logged out state`() {
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOGOUT
        mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes

        fakeAppStateManager.appForegroundState = AppForegroundState.BACKGROUNDED
        verifyUnlockedVaultBlocking(userId = USER_ID)
        assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))

        fakeAppStateManager.appForegroundState = AppForegroundState.FOREGROUNDED

        verify(exactly = 0) { settingsRepository.getVaultTimeoutActionStateFlow(USER_ID) }
    }

    @Test
    fun `app being created subsequent times should do nothing except for OnAppRestart`() {
        setAccountTokens()
        fakeAuthDiskSource.userState = MOCK_USER_STATE

        // We want to skip the first time since that is different from subsequent creations
        fakeAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = false)

        // Will be used within each loop to reset the test to a suitable initial state.
        fun resetTest(vaultTimeout: VaultTimeout) {
            mutableVaultTimeoutStateFlow.value = vaultTimeout
            fakeAppStateManager.appCreationState = AppCreationState.Destroyed
            clearVerifications(userLogoutManager)
            verifyUnlockedVaultBlocking(userId = USER_ID)
            assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
        }

        // Test Lock action
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOCK
        MOCK_TIMEOUTS.forEach { vaultTimeout ->
            resetTest(vaultTimeout = vaultTimeout)

            fakeAppStateManager.appCreationState =
                AppCreationState.Created(isAutoFill = false)
            // Advance by 6 minutes. Only actions with a timeout less than this will be triggered.
            testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 6 * 60 * 1000L)

            when (vaultTimeout) {
                VaultTimeout.OnAppRestart -> assertFalse(vaultLockManager.isVaultUnlocked(USER_ID))
                is VaultTimeout.Custom,
                VaultTimeout.FifteenMinutes,
                VaultTimeout.FiveMinutes,
                VaultTimeout.FourHours,
                VaultTimeout.Immediately,
                VaultTimeout.Never,
                VaultTimeout.OneHour,
                VaultTimeout.OneMinute,
                VaultTimeout.ThirtyMinutes,
                    -> {
                    assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
                }
            }
            verify(exactly = 0) { userLogoutManager.softLogout(userId = any(), reason = any()) }
        }

        // Test Logout action
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOGOUT
        MOCK_TIMEOUTS.forEach { vaultTimeout ->
            resetTest(vaultTimeout = vaultTimeout)

            fakeAppStateManager.appCreationState =
                AppCreationState.Created(isAutoFill = false)
            // Advance by 6 minutes. Only actions with a timeout less than this will be triggered.
            testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 6 * 60 * 1000L)

            assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
            when (vaultTimeout) {
                VaultTimeout.OnAppRestart -> {
                    verify(exactly = 1) {
                        userLogoutManager.softLogout(userId = any(), reason = LogoutReason.Timeout)
                    }
                }

                is VaultTimeout.Custom,
                VaultTimeout.FifteenMinutes,
                VaultTimeout.FiveMinutes,
                VaultTimeout.FourHours,
                VaultTimeout.Immediately,
                VaultTimeout.Never,
                VaultTimeout.OneHour,
                VaultTimeout.OneMinute,
                VaultTimeout.ThirtyMinutes,
                    -> {
                    verify(exactly = 0) {
                        userLogoutManager.softLogout(userId = any(), reason = any())
                    }
                }
            }
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `app being created subsequent times for AutoFill should do nothing regardless of timeout`() {
        setAccountTokens()
        fakeAuthDiskSource.userState = MOCK_USER_STATE

        // We want to skip the first time since that is different from subsequent foregrounds
        fakeAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = false)

        // Will be used within each loop to reset the test to a suitable initial state.
        fun resetTest(vaultTimeout: VaultTimeout) {
            mutableVaultTimeoutStateFlow.value = vaultTimeout
            fakeAppStateManager.appCreationState = AppCreationState.Destroyed
            clearVerifications(userLogoutManager)
            verifyUnlockedVaultBlocking(userId = USER_ID)
            assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
        }

        // Test Lock action
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOCK
        MOCK_TIMEOUTS.forEach { vaultTimeout ->
            resetTest(vaultTimeout = vaultTimeout)

            fakeAppStateManager.appCreationState =
                AppCreationState.Created(isAutoFill = true)
            // Advance by 6 minutes. Only actions with a timeout less than this will be triggered.
            testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 6 * 60 * 1000L)

            assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
            verify(exactly = 0) { userLogoutManager.softLogout(userId = any(), reason = any()) }
        }

        // Test Logout action
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOGOUT
        MOCK_TIMEOUTS.forEach { vaultTimeout ->
            resetTest(vaultTimeout = vaultTimeout)

            fakeAppStateManager.appCreationState =
                AppCreationState.Created(isAutoFill = true)
            // Advance by 6 minutes. Only actions with a timeout less than this will be triggered.
            testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 6 * 60 * 1000L)

            assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
            verify(exactly = 0) { userLogoutManager.softLogout(userId = any(), reason = any()) }
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `switching users should perform lock actions or start a timer for each user if necessary`() {
        val userId2 = "mockId-2"
        setAccountTokens(listOf(USER_ID, userId2))
        fakeAppStateManager.appForegroundState = AppForegroundState.FOREGROUNDED
        fakeAuthDiskSource.userState = UserStateJson(
            activeUserId = USER_ID,
            accounts = mapOf(
                USER_ID to MOCK_ACCOUNT,
                userId2 to MOCK_ACCOUNT.copy(profile = MOCK_PROFILE.copy(userId = userId2)),
            ),
        )

        // Will be used within each loop to reset the test to a suitable initial state.
        fun resetTest(vaultTimeout: VaultTimeout) {
            clearVerifications(userLogoutManager)
            mutableVaultTimeoutStateFlow.value = vaultTimeout
            verifyUnlockedVaultBlocking(userId = USER_ID)
            verifyUnlockedVaultBlocking(userId = userId2)
            assertTrue(vaultLockManager.isVaultUnlocked(USER_ID))
            assertTrue(vaultLockManager.isVaultUnlocked(userId2))
        }

        // Test Lock action
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOCK
        MOCK_TIMEOUTS.forEach { vaultTimeout ->
            resetTest(vaultTimeout = vaultTimeout)

            val activeUserCheck = fakeAuthDiskSource.userState?.activeUserId == USER_ID
            val activeUserId = if (activeUserCheck) userId2 else USER_ID
            val inactiveUserId = if (activeUserCheck) USER_ID else userId2
            fakeAuthDiskSource.userState = fakeAuthDiskSource.userState?.copy(
                activeUserId = activeUserId,
            )
            // Advance by 6 minutes. Only actions with a timeout less than this will be triggered.
            testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 6 * 60 * 1000L)

            when (vaultTimeout) {
                // After 6 minutes (or action should not be performed)
                VaultTimeout.Never,
                VaultTimeout.OnAppRestart,
                VaultTimeout.FifteenMinutes,
                VaultTimeout.ThirtyMinutes,
                VaultTimeout.OneHour,
                VaultTimeout.FourHours,
                is VaultTimeout.Custom,
                    -> {
                    assertTrue(vaultLockManager.isVaultUnlocked(activeUserId))
                    assertTrue(vaultLockManager.isVaultUnlocked(inactiveUserId))
                }

                // Before 6 minutes
                VaultTimeout.Immediately,
                VaultTimeout.OneMinute,
                VaultTimeout.FiveMinutes,
                    -> {
                    assertTrue(vaultLockManager.isVaultUnlocked(activeUserId))
                    assertFalse(vaultLockManager.isVaultUnlocked(inactiveUserId))
                }
            }

            verify(exactly = 0) { userLogoutManager.softLogout(userId = any(), reason = any()) }
        }

        // Test Logout action
        mutableVaultTimeoutActionStateFlow.value = VaultTimeoutAction.LOGOUT
        MOCK_TIMEOUTS.forEach { vaultTimeout ->
            resetTest(vaultTimeout = vaultTimeout)

            val activeUserCheck = fakeAuthDiskSource.userState?.activeUserId == USER_ID
            val activeUserId = if (activeUserCheck) userId2 else USER_ID
            val inactiveUserId = if (activeUserCheck) USER_ID else userId2
            fakeAuthDiskSource.userState = fakeAuthDiskSource.userState?.copy(
                activeUserId = activeUserId,
            )
            // Advance by 6 minutes. Only actions with a timeout less than this will be triggered.
            testDispatcher.scheduler.advanceTimeBy(delayTimeMillis = 6 * 60 * 1000L)

            when (vaultTimeout) {
                // After 6 minutes (or action should not be performed)
                VaultTimeout.Never,
                VaultTimeout.OnAppRestart,
                VaultTimeout.FifteenMinutes,
                VaultTimeout.ThirtyMinutes,
                VaultTimeout.OneHour,
                VaultTimeout.FourHours,
                is VaultTimeout.Custom,
                    -> {
                    verify(exactly = 0) {
                        userLogoutManager.softLogout(userId = any(), reason = any())
                    }
                }

                // Before 6 minutes
                VaultTimeout.Immediately,
                VaultTimeout.OneMinute,
                VaultTimeout.FiveMinutes,
                    -> {
                    verify(exactly = 0) {
                        userLogoutManager.softLogout(userId = activeUserId, reason = any())
                    }
                    verify(exactly = 1) {
                        userLogoutManager.softLogout(userId = inactiveUserId, reason = any())
                    }
                }
            }
        }
    }

    @Test
    fun `vaultTimeout updates to non-Never should clear the user's auto-unlock key`() = runTest {
        val userAutoUnlockKey = "userAutoUnlockKey"

        // Initialize Never state
        coEvery {
            vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
        } returns userAutoUnlockKey.asSuccess()
        verifyUnlockedVault(userId = USER_ID)
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        mutableVaultTimeoutStateFlow.value = VaultTimeout.Never

        fakeAuthDiskSource.assertUserAutoUnlockKey(
            userId = USER_ID,
            userAutoUnlockKey = userAutoUnlockKey,
        )

        mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes

        fakeAuthDiskSource.assertUserAutoUnlockKey(
            userId = USER_ID,
            userAutoUnlockKey = null,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `vaultTimeout update to Never for an unlocked account should store the user's encrypted key`() =
        runTest {
            val userAutoUnlockKey = "userAutoUnlockKey"
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            coEvery {
                vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
            } returns userAutoUnlockKey.asSuccess()

            verifyUnlockedVault(userId = USER_ID)

            fakeAuthDiskSource.assertUserAutoUnlockKey(
                userId = USER_ID,
                userAutoUnlockKey = null,
            )

            mutableVaultTimeoutStateFlow.value = VaultTimeout.Never

            fakeAuthDiskSource.assertUserAutoUnlockKey(
                userId = USER_ID,
                userAutoUnlockKey = userAutoUnlockKey,
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `vaultTimeout update to Never for a locked account when there is no stored private key should do nothing`() {
        fakeAuthDiskSource.userState = MOCK_USER_STATE
        assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))

        mutableVaultTimeoutStateFlow.value = VaultTimeout.Never

        assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))
    }

    @Suppress("MaxLineLength")
    @Test
    fun `vaultTimeout update to Never for a locked account when there is no stored auto-unlock key should do nothing`() {
        val accountCryptographicState = WrappedAccountCryptographicState.V1("privateKey")
        fakeAuthDiskSource.apply {
            userState = MOCK_USER_STATE
            storeAccountCryptographicState(
                userId = USER_ID,
                accountCryptographicState = accountCryptographicState,
            )
        }
        assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))

        mutableVaultTimeoutStateFlow.value = VaultTimeout.Never

        assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))
    }

    @Suppress("MaxLineLength")
    @Test
    fun `vaultTimeout update to Never for a locked account when there is a stored auto-unlock key should unlock the vault`() {
        val accountCryptographicState = WrappedAccountCryptographicState.V1("privateKey")
        val userAutoUnlockKey = "userAutoUnlockKey"
        fakeAuthDiskSource.apply {
            userState = MOCK_USER_STATE
            storeAccountCryptographicState(
                userId = USER_ID,
                accountCryptographicState = accountCryptographicState,
            )
            storeUserAutoUnlockKey(
                userId = USER_ID,
                userAutoUnlockKey = userAutoUnlockKey,
            )
        }
        coEvery {
            vaultSdkSource.initializeCrypto(
                userId = USER_ID,
                request = InitUserCryptoRequest(
                    accountCryptographicState = accountCryptographicState,
                    userId = USER_ID,
                    kdfParams = MOCK_PROFILE.toSdkParams(),
                    email = MOCK_PROFILE.email,
                    method = InitUserCryptoMethod.DecryptedKey(
                        decryptedUserKey = userAutoUnlockKey,
                    ),
                    upgradeToken = null,
                ),
            )
        } returns InitializeCryptoResult.Success.asSuccess()
        coEvery {
            trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
        } returns true.asSuccess()

        assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))

        mutableVaultTimeoutStateFlow.value = VaultTimeout.Never

        assertTrue(vaultLockManager.isVaultUnlocked(userId = USER_ID))

        coVerify {
            vaultSdkSource.initializeCrypto(
                userId = USER_ID,
                request = InitUserCryptoRequest(
                    accountCryptographicState = accountCryptographicState,
                    userId = USER_ID,
                    kdfParams = MOCK_PROFILE.toSdkParams(),
                    email = MOCK_PROFILE.email,
                    method = InitUserCryptoMethod.DecryptedKey(
                        decryptedUserKey = userAutoUnlockKey,
                    ),
                    upgradeToken = null,
                ),
            )
            trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
        }
    }

    @Test
    fun `isVaultUnlocked should return the correct value based on the vault lock state`() =
        runTest {
            assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))

            verifyUnlockedVault(userId = USER_ID)

            assertTrue(vaultLockManager.isVaultUnlocked(userId = USER_ID))
        }

    @Test
    fun `isVaultLocking should return the correct value based on the vault unlocking state`() =
        runTest {
            assertFalse(vaultLockManager.isVaultUnlocking(userId = USER_ID))

            // The async call will hang for 500ms
            async { verifyUnlockingVault(userId = USER_ID) }

            // We fast-forward 300ms, enough that the vault should be unlocking
            this.testScheduler.advanceTimeBy(delayTimeMillis = 300L)
            assertTrue(vaultLockManager.isVaultUnlocking(userId = USER_ID))

            // We fast-forward another 300ms, enough that the vault should be done unlocking
            this.testScheduler.advanceTimeBy(delayTimeMillis = 300L)
            assertFalse(vaultLockManager.isVaultUnlocking(userId = USER_ID))
        }

    @Suppress("MaxLineLength")
    @Test
    fun `lockVault when non-Never timeout should lock the given account if it is currently unlocked`() =
        runTest {
            verifyUnlockedVault(userId = USER_ID)
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes

            assertEquals(
                listOf(
                    VaultUnlockData(
                        userId = USER_ID,
                        status = VaultUnlockData.Status.UNLOCKED,
                    ),
                ),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )

            vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)

            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            verify { vaultSdkSource.clearCrypto(userId = USER_ID) }
        }

    @Test
    fun `lockVault when Never timeout should lock the given account if it is currently unlocked`() =
        runTest {
            verifyUnlockedVault(userId = USER_ID)
            mutableVaultTimeoutStateFlow.value = VaultTimeout.Never

            assertEquals(
                listOf(
                    VaultUnlockData(
                        userId = USER_ID,
                        status = VaultUnlockData.Status.UNLOCKED,
                    ),
                ),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )

            vaultLockManager.lockVault(userId = USER_ID, isUserInitiated = false)

            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            verify { vaultSdkSource.clearCrypto(userId = USER_ID) }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `lockVaultForCurrentUser should lock the vault for the current user if it is currently unlocked`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            verifyUnlockedVault(userId = USER_ID)

            assertEquals(
                listOf(
                    VaultUnlockData(
                        userId = USER_ID,
                        status = VaultUnlockData.Status.UNLOCKED,
                    ),
                ),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )

            vaultLockManager.lockVaultForCurrentUser(isUserInitiated = true)

            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            verify { vaultSdkSource.clearCrypto(userId = USER_ID) }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initializeCrypto success for a non-Never VaultTimeout should return Success`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes
            fakeAuthDiskSource.storeUserAutoUnlockKey(
                userId = USER_ID,
                userAutoUnlockKey = null,
            )

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.Success, result)
            assertEquals(
                listOf(
                    VaultUnlockData(
                        userId = USER_ID,
                        status = VaultUnlockData.Status.UNLOCKED,
                    ),
                ),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )

            fakeAuthDiskSource.assertUserAutoUnlockKey(
                userId = USER_ID,
                userAutoUnlockKey = null,
            )
            fakeAuthDiskSource.assertMasterPasswordHash(
                userId = USER_ID,
                passwordHash = "hashedPassword",
            )
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
                kdfManager.updateKdfToMinimumsIfNeeded(userId = USER_ID, password = masterPassword)
                keyRotationManager.rotateAutoUnlockKey(userId = USER_ID)
                keyRotationManager.rotateAuthenticatorSyncKey(userId = USER_ID)
            }
        }

    @Test
    fun `unlockVault refuses V1 keys on the hosted server even with a custom API URL`() = runTest {
        mockkObject(KyBrandConfig)
        try {
            every { KyBrandConfig.isKrotriBrand } returns true
            every { KyBrandConfig.hostedVaultOrigin } returns "https://vault.krotri.app"
            fakeAuthDiskSource.userState = MOCK_USER_STATE.copy(
                accounts = mapOf(
                    USER_ID to MOCK_ACCOUNT.copy(
                        settings = AccountJson.Settings(
                            environmentUrlData = EnvironmentUrlDataJson(
                                base = "https://vault.krotri.app",
                                api = "https://vault.krotri.app/api",
                            ),
                        ),
                    ),
                ),
            )

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey("key"),
                organizationKeys = null,
            )

            assertTrue(result is VaultUnlockResult.InvalidStateError, "$result")
            assertFalse(vaultLockManager.isVaultUnlocked(USER_ID))
            coVerify(exactly = 0) {
                vaultSdkSource.initializeCrypto(userId = any(), request = any())
            }
        } finally {
            unmockkObject(KyBrandConfig)
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with a stored V2 upgrade token should pass the mapped token to initializeCrypto`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val v2UpgradeToken = V2UpgradeToken(
                wrappedUserKey1 = "wrappedUserKey1",
                wrappedUserKey2 = "wrappedUserKey2",
            )
            fakeAuthDiskSource.storeV2UpgradeToken(
                userId = USER_ID,
                v2UpgradeToken = v2UpgradeToken.toV2UpgradeTokenJson(),
            )
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = v2UpgradeToken,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = null,
            )

            assertEquals(VaultUnlockResult.Success, result)
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = v2UpgradeToken,
                    ),
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initializeCrypto success for a Never VaultTimeout should return Success, save the auto-unlock key, and clear invalid unlock attempts`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            val userAutoUnlockKey = "userAutoUnlockKey"
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
            } returns userAutoUnlockKey.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns true.asSuccess()
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            mutableVaultTimeoutStateFlow.value = VaultTimeout.Never
            fakeAuthDiskSource.apply {
                storeUserAutoUnlockKey(
                    userId = USER_ID,
                    userAutoUnlockKey = null,
                )
                storeInvalidUnlockAttempts(
                    userId = USER_ID,
                    invalidUnlockAttempts = 4,
                )
            }

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.Success, result)
            assertEquals(
                listOf(
                    VaultUnlockData(
                        userId = USER_ID,
                        status = VaultUnlockData.Status.UNLOCKED,
                    ),
                ),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )

            fakeAuthDiskSource.apply {
                assertUserAutoUnlockKey(
                    userId = USER_ID,
                    userAutoUnlockKey = userAutoUnlockKey,
                )
                assertInvalidUnlockAttempts(
                    userId = USER_ID,
                    invalidUnlockAttempts = null,
                )
            }
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
                vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
                keyRotationManager.rotateAutoUnlockKey(userId = USER_ID)
                keyRotationManager.rotateAuthenticatorSyncKey(userId = USER_ID)
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initializeCrypto authentication failure for users should return AuthenticationError and increment invalid unlock attempts`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            val error = Throwable("Fail")
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.AuthenticationError(error = error).asSuccess()

            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.storeInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 1,
            )

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.AuthenticationError(error = error), result)
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.assertInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 2,
            )
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initializeCrypto authentication failure for orgs should return AuthenticationError and increment invalid unlock attempts`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            val error = Throwable("Fail")
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns InitializeCryptoResult.AuthenticationError(error = error).asSuccess()

            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.storeInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 1,
            )

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.AuthenticationError(error = error), result)
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.assertInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 2,
            )
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            }
            coVerify(exactly = 1) {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initializeCrypto failure for users should return GenericError and increment invalid unlock attempts`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            val error = Throwable("Fail")
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            } returns error.asFailure()
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.storeInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 1,
            )

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.GenericError(error = error), result)
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.assertInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 2,
            )
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            }
        }

    @Test
    fun `unsupported key settings are reported at each try and never count as a wrong password`() =
        runTest {
            fakeAuthDiskSource.storeInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 4,
            )
            val unsupported = listOf(
                Kdf.Argon2id(iterations = 11u, memory = 64u, parallelism = 4u),
                Kdf.Pbkdf2(iterations = 2_000_001u),
            )
            (unsupported + unsupported + unsupported).forEach { kdf ->
                val result = vaultLockManager.unlockVault(
                    accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                    userId = USER_ID,
                    email = MOCK_PROFILE.email,
                    kdf = MOCK_PROFILE.toSdkParams(),
                    initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                        password = "password",
                        masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA.copy(
                            kdf = kdf,
                        ),
                    ),
                    organizationKeys = null,
                )
                val error = (result as VaultUnlockResult.GenericError).error
                assertTrue(error is UnsupportedKeySettingsException)
            }

            fakeAuthDiskSource.assertInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 4,
            )
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            verify(exactly = 0) { userLogoutManager.logout(userId = any(), reason = any()) }
            coVerify(exactly = 0) { vaultSdkSource.initializeCrypto(any(), any()) }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initializeCrypto failure for orgs should return GenericError and increment invalid unlock attempts`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            val error = Throwable("Fail")
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns error.asFailure()
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.storeInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 1,
            )

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.GenericError(error = error), result)
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.assertInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 2,
            )
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            }
            coVerify(exactly = 1) {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault error when reaching the maximum number of invalid unlock attempts should log out the user`() =
        runTest {
            fakeAuthDiskSource.userState = MOCK_USER_STATE
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            val error = Throwable("Fail")
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns error.asFailure()
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            fakeAuthDiskSource.storeInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 4,
            )

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = organizationKeys,
            )

            fakeAuthDiskSource.assertInvalidUnlockAttempts(
                userId = USER_ID,
                invalidUnlockAttempts = 5,
            )
            verify(exactly = 1) {
                userLogoutManager.logout(
                    userId = USER_ID,
                    reason = LogoutReason.TooManyUnlockAttempts,
                )
            }

            assertEquals(VaultUnlockResult.GenericError(error = error), result)
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            }
            coVerify(exactly = 1) {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            }
        }

    @Test
    fun `waitUntilUnlocked should suspend until the user's vault has unlocked`() = runTest {
        // Begin in a locked state
        assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))

        val waitUntilUnlockedJob = async {
            vaultLockManager.waitUntilUnlocked(userId = USER_ID)
        }
        this.testScheduler.advanceUntilIdle()

        // Confirm waitUntilUnlocked has not yet completed
        assertFalse(waitUntilUnlockedJob.isCompleted)

        // Unlock vault
        verifyUnlockedVault(userId = USER_ID)
        this.testScheduler.advanceUntilIdle()

        // Confirm unlock call has now completed and that the vault is unlocked
        assertTrue(waitUntilUnlockedJob.isCompleted)
        assertTrue(vaultLockManager.isVaultUnlocked(userId = USER_ID))
    }

    @Suppress("MaxLineLength")
    @Test
    fun `syncVaultState with getUserEncryptionKey failure should update the users vault state to locked`() =
        runTest {
            coEvery {
                vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
            } returns Throwable().asFailure()

            // Begin in a locked state
            assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))

            vaultLockManager.syncVaultState(userId = USER_ID)

            // Confirm the vault is still locked
            assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))
            coVerify(exactly = 1) {
                vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `syncVaultState with getUserEncryptionKey success should update the users vault state to unlocked`() =
        runTest {
            coEvery {
                vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
            } returns "UserEncryptionKey".asSuccess()

            // Begin in a locked state
            assertFalse(vaultLockManager.isVaultUnlocked(userId = USER_ID))

            vaultLockManager.syncVaultState(userId = USER_ID)

            // Confirm the vault is unlocked
            assertTrue(vaultLockManager.isVaultUnlocked(userId = USER_ID))
            coVerify(exactly = 1) {
                vaultSdkSource.getUserEncryptionKey(userId = USER_ID)
            }
        }

    @Test
    fun `When new LogoutResult is observed set the vault to locked for that user`() = runTest {
        verifyUnlockedVault(USER_ID)

        vaultLockManager.vaultStateEventFlow.test {
            mutableLogoutResultFlow.emit(LogoutEvent(loggedOutUserId = USER_ID))
            assertEquals(VaultStateEvent.Locked(userId = USER_ID), awaitItem())
            assertFalse(vaultLockManager.isVaultUnlocked(USER_ID))
        }
        verify(exactly = 1) {
            vaultSdkSource.clearCrypto(USER_ID)
        }
    }

    @Test
    fun `unlockVault with initializeCrypto success should migrate pinProtectedUserKey`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = masterPassword,
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.Success, result)
            assertEquals(
                listOf(
                    VaultUnlockData(
                        userId = USER_ID,
                        status = VaultUnlockData.Status.UNLOCKED,
                    ),
                ),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )

            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = InitUserCryptoMethod.MasterPasswordUnlock(
                            password = masterPassword,
                            masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                        ),
                        upgradeToken = null,
                    ),
                )
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
                pinProtectedUserKeyManager.migratePinProtectedUserKeyIfNeeded(userId = USER_ID)
                keyRotationManager.rotateAutoUnlockKey(userId = USER_ID)
                keyRotationManager.rotateAuthenticatorSyncKey(userId = USER_ID)
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initUserCryptoMethod masterPasswordUnlock success should hash and store master password`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            val initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            )
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            assertEquals(
                emptyList<VaultUnlockData>(),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes
            fakeAuthDiskSource.storeUserAutoUnlockKey(
                userId = USER_ID,
                userAutoUnlockKey = null,
            )

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.Success, result)
            assertEquals(
                listOf(
                    VaultUnlockData(
                        userId = USER_ID,
                        status = VaultUnlockData.Status.UNLOCKED,
                    ),
                ),
                vaultLockManager.vaultUnlockDataStateFlow.value,
            )

            fakeAuthDiskSource.assertUserAutoUnlockKey(
                userId = USER_ID,
                userAutoUnlockKey = null,
            )
            fakeAuthDiskSource.assertMasterPasswordHash(
                userId = USER_ID,
                passwordHash = "hashedPassword",
            )
            coVerify(exactly = 1) {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
                kdfManager.updateKdfToMinimumsIfNeeded(userId = USER_ID, password = masterPassword)
                authSdkSource.hashPassword(
                    salt = MOCK_MASTER_PASSWORD_UNLOCK_DATA.salt,
                    password = masterPassword,
                    kdf = MOCK_MASTER_PASSWORD_UNLOCK_DATA.kdf,
                    purpose = HashPurpose.LOCAL_AUTHORIZATION,
                )
                keyRotationManager.rotateAutoUnlockKey(userId = USER_ID)
                keyRotationManager.rotateAuthenticatorSyncKey(userId = USER_ID)
            }
        }

    @Test
    fun `unlockVault with masterPasswordUnlock for a non-active user should update its KDF`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            val initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            )
            val activeUserId = "activeUserId"
            fakeAuthDiskSource.userState = MOCK_USER_STATE.copy(
                activeUserId = activeUserId,
                accounts = MOCK_USER_STATE.accounts + (activeUserId to MOCK_ACCOUNT),
            )
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.Success, result)
            coVerify(exactly = 1) {
                kdfManager.updateKdfToMinimumsIfNeeded(userId = USER_ID, password = masterPassword)
            }
        }

    @Test
    fun `unlockVault with masterPasswordUnlock when the KDF update fails should return Success`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val organizationKeys = mapOf("orgId1" to "orgKey1")
            val initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            )
            coEvery {
                kdfManager.updateKdfToMinimumsIfNeeded(userId = USER_ID, password = masterPassword)
            } returns UpdateKdfMinimumsResult.Error(error = Throwable("Fail"))
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                vaultSdkSource.initializeOrganizationCrypto(
                    userId = USER_ID,
                    request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = organizationKeys,
            )

            assertEquals(VaultUnlockResult.Success, result)
            coVerify(exactly = 1) {
                kdfManager.updateKdfToMinimumsIfNeeded(userId = USER_ID, password = masterPassword)
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initUserCryptoMethod masterPasswordUnlock should validate the password against policies`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            )
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes
            fakeAuthDiskSource.userState = MOCK_USER_STATE

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = null,
            )

            assertEquals(VaultUnlockResult.Success, result)
            verify(exactly = 1) {
                passwordPolicyManager.validatePasswordAgainstPolicies(
                    password = masterPassword,
                    isCreation = false,
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initUserCryptoMethod masterPasswordUnlock when the password fails policies should store WEAK_MASTER_PASSWORD_ON_LOGIN`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            )
            every {
                passwordPolicyManager.validatePasswordAgainstPolicies(
                    password = masterPassword,
                    isCreation = false,
                )
            } returns false
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes
            fakeAuthDiskSource.userState = MOCK_USER_STATE

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = null,
            )

            assertEquals(VaultUnlockResult.Success, result)
            fakeAuthDiskSource.assertUserState(
                userState = MOCK_USER_STATE.updateForcePasswordReset(
                    userId = USER_ID,
                    reason = ForcePasswordResetReason.WEAK_MASTER_PASSWORD_ON_LOGIN,
                ),
            )
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initUserCryptoMethod masterPasswordUnlock when the password passes policies should leave the user state unchanged`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            )
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes
            fakeAuthDiskSource.userState = MOCK_USER_STATE

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = null,
            )

            assertEquals(VaultUnlockResult.Success, result)
            fakeAuthDiskSource.assertUserState(userState = MOCK_USER_STATE)
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with initUserCryptoMethod masterPasswordUnlock when a forcePasswordResetReason already exists should not validate the password`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val initialUserState = MOCK_USER_STATE.updateForcePasswordReset(
                userId = USER_ID,
                reason = ForcePasswordResetReason.ADMIN_FORCE_PASSWORD_RESET,
            )
            val initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            )
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes
            fakeAuthDiskSource.userState = initialUserState

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = null,
            )

            assertEquals(VaultUnlockResult.Success, result)
            fakeAuthDiskSource.assertUserState(userState = initialUserState)
            verify(exactly = 0) {
                passwordPolicyManager.validatePasswordAgainstPolicies(
                    password = any(),
                    isCreation = any(),
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `unlockVault with an initUserCryptoMethod without a password should not validate the password`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey(
                decryptedUserKey = "decryptedUserKey",
            )
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns InitializeCryptoResult.Success.asSuccess()
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(userId = USER_ID)
            } returns false.asSuccess()
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes
            fakeAuthDiskSource.userState = MOCK_USER_STATE

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = null,
            )

            assertEquals(VaultUnlockResult.Success, result)
            fakeAuthDiskSource.assertUserState(userState = MOCK_USER_STATE)
            fakeAuthDiskSource.assertMasterPasswordHash(userId = USER_ID, passwordHash = null)
            verify(exactly = 0) {
                passwordPolicyManager.validatePasswordAgainstPolicies(
                    password = any(),
                    isCreation = any(),
                )
            }
            coVerify(exactly = 0) {
                authSdkSource.hashPassword(
                    salt = any(),
                    password = any(),
                    kdf = any(),
                    purpose = any(),
                )
            }
        }

    @Test
    fun `unlockVault with initializeCrypto failure should not process the master password`() =
        runTest {
            val kdf = MOCK_PROFILE.toSdkParams()
            val email = MOCK_PROFILE.email
            val masterPassword = "mockValue"
            val error = Throwable("Fail")
            val initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            )
            every {
                passwordPolicyManager.validatePasswordAgainstPolicies(
                    password = masterPassword,
                    isCreation = false,
                )
            } returns false
            coEvery {
                vaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = InitUserCryptoRequest(
                        accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        kdfParams = kdf,
                        email = email,
                        method = initUserCryptoMethod,
                        upgradeToken = null,
                    ),
                )
            } returns error.asFailure()
            mutableVaultTimeoutStateFlow.value = VaultTimeout.ThirtyMinutes
            fakeAuthDiskSource.userState = MOCK_USER_STATE

            val result = vaultLockManager.unlockVault(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = email,
                kdf = kdf,
                initUserCryptoMethod = initUserCryptoMethod,
                organizationKeys = null,
            )

            assertEquals(VaultUnlockResult.GenericError(error = error), result)
            fakeAuthDiskSource.assertUserState(userState = MOCK_USER_STATE)
            fakeAuthDiskSource.assertMasterPasswordHash(userId = USER_ID, passwordHash = null)
            verify(exactly = 0) {
                passwordPolicyManager.validatePasswordAgainstPolicies(
                    password = any(),
                    isCreation = any(),
                )
            }
            coVerify(exactly = 0) {
                authSdkSource.hashPassword(
                    salt = any(),
                    password = any(),
                    kdf = any(),
                    purpose = any(),
                )
            }
        }

    /**
     * Resets the verification call count for the given [mock] while leaving all other mocked
     * behavior in place.
     */
    private fun clearVerifications(mock: Any) {
        clearMocks(
            firstMock = mock,
            recordedCalls = true,
            answers = false,
            childMocks = false,
            verificationMarks = false,
            exclusionRules = false,
        )
    }

    /**
     * Helper to ensures that the vault for the user with the given [userId] is actively unlocking.
     * Note that this call will delay for 500 ms.
     */
    private suspend fun verifyUnlockingVault(userId: String) {
        val kdf = MOCK_PROFILE.toSdkParams()
        val email = MOCK_PROFILE.email
        val userKey = "12345"
        val masterPassword = "mockValue"
        val organizationKeys = null
        coEvery {
            vaultSdkSource.initializeCrypto(
                userId = userId,
                request = InitUserCryptoRequest(
                    accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                    userId = userId,
                    kdfParams = kdf,
                    email = email,
                    method = InitUserCryptoMethod.MasterPasswordUnlock(
                        password = masterPassword,
                        masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                    ),
                    upgradeToken = null,
                ),
            )
        } coAnswers {
            delay(timeMillis = 500L)
            InitializeCryptoResult.AuthenticationError(error = Throwable()).asSuccess()
        }

        vaultLockManager.unlockVault(
            accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
            userId = userId,
            email = email,
            kdf = kdf,
            initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MasterPasswordUnlockData(
                    kdf = kdf,
                    masterKeyWrappedUserKey = userKey,
                    salt = "mockSalt",
                ),
            ),
            organizationKeys = organizationKeys,
        )
    }

    /**
     * Helper to ensures that the vault for the user with the given [userId] is unlocked.
     */
    private suspend fun verifyUnlockedVault(userId: String) {
        val kdf = MOCK_PROFILE.toSdkParams()
        val email = MOCK_PROFILE.email
        val masterPassword = "mockValue"
        val organizationKeys = null
        val userAutoUnlockKey = "userAutoUnlockKey"
        // Clear recorded calls so this helper can be called multiple times and assert a unique
        // unlock has happened each time.
        clearVerifications(vaultSdkSource)
        coEvery {
            vaultSdkSource.initializeCrypto(
                userId = userId,
                request = InitUserCryptoRequest(
                    accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                    userId = userId,
                    kdfParams = kdf,
                    email = email,
                    method = InitUserCryptoMethod.MasterPasswordUnlock(
                        password = masterPassword,
                        masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                    ),
                    upgradeToken = null,
                ),
            )
        } returns InitializeCryptoResult.Success.asSuccess()
        coEvery {
            vaultSdkSource.getUserEncryptionKey(userId = userId)
        } returns userAutoUnlockKey.asSuccess()
        coEvery {
            trustedDeviceManager.trustThisDeviceIfNecessary(userId = userId)
        } returns true.asSuccess()

        val result = vaultLockManager.unlockVault(
            accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
            userId = userId,
            email = email,
            kdf = kdf,
            initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                password = masterPassword,
                masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
            ),
            organizationKeys = organizationKeys,
        )

        assertEquals(VaultUnlockResult.Success, result)
        coVerify(exactly = 1) {
            vaultSdkSource.initializeCrypto(
                userId = userId,
                request = InitUserCryptoRequest(
                    accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                    userId = userId,
                    kdfParams = kdf,
                    email = email,
                    method = InitUserCryptoMethod.MasterPasswordUnlock(
                        password = masterPassword,
                        masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                    ),
                    upgradeToken = null,
                ),
            )
        }
    }

    private fun verifyUnlockedVaultBlocking(userId: String) {
        runBlocking { verifyUnlockedVault(userId = userId) }
    }

    // region helper functions
    private fun setAccountTokens(userIds: List<String> = listOf(USER_ID)) {
        userIds.forEach { userId ->
            fakeAuthDiskSource.storeAccountTokens(
                userId = userId,
                accountTokens = AccountTokensJson(
                    accessToken = "access-$userId",
                    refreshToken = "refresh-$userId",
                ),
            )
        }
    }

    @Test
    fun `keyring account rejects legacy unlock and auto-unlock across restart and autofill`() =
        runTest {
            val issuer = "https://id.krotri.app"
            val keyringStore = VaultKeyringAccountStore(
                prefs = FakeSharedPreferences(),
                packageName = "org.kysecurity.vault",
            ).apply {
                registerOrVerifyAccount(
                    VaultKeyringAccountStore.KeyringAccountMetadata(
                        vaultUserUuid = USER_ID,
                        issuer = issuer,
                        orgId = "org-1",
                        kyUserId = "ky-1",
                        keyVersion = 1,
                        hasMasterPassword = false,
                    ),
                )
            }
            val backend = object : VaultUserKeyStore.KeyStoreBackend {
                private val keys = mutableMapOf<String, SecretKey>()
                private val random = SecureRandom()
                override fun getKey(alias: String): SecretKey? = keys[alias]
                override fun generateKey(alias: String): SecretKey =
                    KeyGenerator.getInstance("AES").apply { init(256, random) }.generateKey()
                        .also { keys[alias] = it }
                override fun deleteKey(alias: String) {
                    keys.remove(alias)
                }
                override fun createEncryptCipher(key: SecretKey): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        val iv = ByteArray(12).also { random.nextBytes(it) }
                        init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
                override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
            }
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, backend)
            val localAuthDiskSource = FakeAuthDiskSource()
            val localAppStateManager = FakeAppStateManager()
            val localVaultSdkSource: VaultSdkSource = mockk {
                every { clearCrypto(userId = any()) } just runs
            }

            localAuthDiskSource.storeAccountTokens(
                userId = USER_ID,
                accountTokens = AccountTokensJson(
                    accessToken = "access-$USER_ID",
                    refreshToken = "refresh-$USER_ID",
                ),
            )
            localAuthDiskSource.userState = MOCK_USER_STATE
            localAuthDiskSource.storeAccountCryptographicState(
                userId = USER_ID,
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
            )
            // Seed stale auto-unlock key and Never timeout to simulate restart and autofill.
            localAuthDiskSource.storeUserAutoUnlockKey(USER_ID, "stale-auto-unlock-key")
            mutableVaultTimeoutStateFlow.value = VaultTimeout.Never
            localAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = false)

            val guardedManager = VaultLockManagerImpl(
                lifecycleGate = VaultKeyringLifecycleGate(),
                context = context,
                clock = FIXED_CLOCK,
                realtimeManager = realtimeManager,
                authDiskSource = localAuthDiskSource,
                authSdkSource = authSdkSource,
                vaultSdkSource = localVaultSdkSource,
                settingsRepository = settingsRepository,
                appStateManager = localAppStateManager,
                userLogoutManager = userLogoutManager,
                trustedDeviceManager = trustedDeviceManager,
                dispatcherManager = fakeDispatcherManager,
                kdfManager = kdfManager,
                pinProtectedUserKeyManager = pinProtectedUserKeyManager,
                passwordPolicyManager = passwordPolicyManager,
                keyRotationManager = keyRotationManager,
                vaultKeyringAccountStore = keyringStore,
                vaultUserKeyStore = userKeyStore,
            )

            // Neither app restart nor autofill launch may auto-unlock a keyring account.
            assertFalse(guardedManager.isVaultUnlocked(USER_ID))
            localAppStateManager.appCreationState = AppCreationState.Created(isAutoFill = true)
            assertFalse(guardedManager.isVaultUnlocked(USER_ID))

            // Every legacy InitUserCryptoMethod is unconditionally rejected for keyring accounts.
            val legacyMethods = listOf(
                InitUserCryptoMethod.MasterPasswordUnlock(
                    password = "pw",
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                InitUserCryptoMethod.Pin(
                    pin = "1234",
                    pinProtectedUserKey = "ppuk",
                ),
                InitUserCryptoMethod.PinEnvelope(
                    pin = "1234",
                    pinProtectedUserKeyEnvelope = "env",
                ),
                InitUserCryptoMethod.DecryptedKey(
                    decryptedUserKey = "raw-decrypted-key",
                ),
                InitUserCryptoMethod.DeviceKey(
                    deviceKey = "dk",
                    protectedDevicePrivateKey = "pdpk",
                    deviceProtectedUserKey = "dpuk",
                ),
                InitUserCryptoMethod.AuthRequest(
                    requestPrivateKey = "rpk",
                    method = com.bitwarden.core.AuthRequestMethod.UserKey(
                        protectedUserKey = "puk",
                    ),
                ),
            )
            for (method in legacyMethods) {
                val res = guardedManager.unlockVault(
                    accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                    userId = USER_ID,
                    email = "email",
                    kdf = MOCK_PROFILE.toSdkParams(),
                    initUserCryptoMethod = method,
                    organizationKeys = null,
                )
                assertTrue(
                    res is VaultUnlockResult.InvalidStateError,
                    "Expected InvalidStateError for legacy method $method, got $res",
                )
            }
            assertFalse(guardedManager.isVaultUnlocked(USER_ID))
            coVerify(exactly = 0) {
                localVaultSdkSource.initializeCrypto(userId = any(), request = any())
            }

            // Obtain a real KeyringVerifiedUserKey from VaultUserKeyStore and verify typed unlock.
            val scope = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = issuer,
                orgId = "org-1",
                userId = "ky-1",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val rawKey = ByteArray(69) { (it + 11).toByte() }
            val encReady = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            assertTrue(userKeyStore.commitSave(encReady.cipher, rawKey, scope))
            val decReady = userKeyStore.prepareUnlock(USER_ID, issuer)
                as VaultUserKeyStore.PrepareResult.Ready
            val verifiedKey = (
                userKeyStore.finishUnlock(decReady.cipher, scope)
                    as VaultUserKeyStore.DecryptResult.Success
                ).verifiedKey

            coEvery {
                localVaultSdkSource.initializeCrypto(userId = any(), request = any())
            } returns InitializeCryptoResult.Success.asSuccess()

            // V1 account keys are refused before the SDK sees anything.
            val v1Res = guardedManager.unlockVaultWithKeyringKey(
                accountCryptographicState = ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                verifiedKey = verifiedKey,
                organizationKeys = null,
            )
            assertTrue(v1Res is VaultUnlockResult.InvalidStateError, "$v1Res")
            assertFalse(guardedManager.isVaultUnlocked(USER_ID))
            coVerify(exactly = 0) {
                localVaultSdkSource.initializeCrypto(userId = any(), request = any())
            }

            localAuthDiskSource.storeV2UpgradeToken(
                userId = USER_ID,
                v2UpgradeToken = V2UpgradeTokenJson("wrapped1", "wrapped2"),
            )
            val keyringRes = guardedManager.unlockVaultWithKeyringKey(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                verifiedKey = verifiedKey,
                organizationKeys = null,
            )
            assertEquals(VaultUnlockResult.Success, keyringRes)
            coVerify(exactly = 1) {
                localVaultSdkSource.initializeCrypto(
                    userId = USER_ID,
                    request = match { it.upgradeToken == null },
                )
            }
            assertTrue(guardedManager.isVaultUnlocked(USER_ID))

            // A paused account keeps its cached key but cannot be unlocked with it.
            guardedManager.lockVault(userId = USER_ID, isUserInitiated = true)
            keyringStore.recordRefusal(USER_ID)
            val pausedReady = userKeyStore.prepareUnlock(USER_ID, issuer)
                as VaultUserKeyStore.PrepareResult.Ready
            val pausedKey = (
                userKeyStore.finishUnlock(pausedReady.cipher, scope)
                    as VaultUserKeyStore.DecryptResult.Success
                ).verifiedKey
            val pausedRes = guardedManager.unlockVaultWithKeyringKey(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                verifiedKey = pausedKey,
                organizationKeys = null,
            )
            assertTrue(pausedRes is VaultUnlockResult.InvalidStateError, "$pausedRes")
            assertFalse(guardedManager.isVaultUnlocked(USER_ID))

            // Wrong account UUID for verifiedKey is rejected.
            val mismatchRes = guardedManager.unlockVaultWithKeyringKey(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = "other-user",
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                verifiedKey = verifiedKey,
                organizationKeys = null,
            )
            assertTrue(mismatchRes is VaultUnlockResult.InvalidStateError)

            // Missing kind record while cached record exists fails closed for legacy unlock.
            guardedManager.lockVault(USER_ID, isUserInitiated = true)
            keyringStore.clearAccount(USER_ID)
            val failClosedLegacy = guardedManager.unlockVault(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey("raw"),
                organizationKeys = null,
            )
            assertTrue(failClosedLegacy is VaultUnlockResult.InvalidStateError)

            // Valid cached keyring account USER_ID does NOT block ordinary account B.
            coEvery {
                trustedDeviceManager.trustThisDeviceIfNecessary(any())
            } returns false.asSuccess()
            coEvery {
                localVaultSdkSource.getUserEncryptionKey(any())
            } returns "ordinary-enc-key".asSuccess()
            val ordinaryUserId = "ordinary-user-B"
            val ordinaryRes = guardedManager.unlockVault(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = ordinaryUserId,
                email = "b@example.com",
                kdf = MOCK_PROFILE.toSdkParams(),
                initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey("ordinary-key"),
                organizationKeys = null,
            )
            assertEquals(VaultUnlockResult.Success, ordinaryRes)
            guardedManager.lockVault(ordinaryUserId, isUserInitiated = true)

            // Missing pointer with legacy blob is unowned corrupt cache: quietly deleted without
            // classifying or blocking ordinary account B, while B unlocks normally.
            assertTrue(File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME).delete())
            File(tempDir, VaultUserKeyRecordFormat.RECORD_FILENAME)
                .writeBytes(ByteArray(VaultUserKeyRecordFormat.RECORD_BYTES) { 0x42 })
            val ordinaryAfterCorruptRes = guardedManager.unlockVault(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = ordinaryUserId,
                email = "b@example.com",
                kdf = MOCK_PROFILE.toSdkParams(),
                initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey("ordinary-key"),
                organizationKeys = null,
            )
            assertEquals(VaultUnlockResult.Success, ordinaryAfterCorruptRes)
            assertEquals(
                VaultUserKeyStore.CacheOwnershipState.NONE,
                userKeyStore.inspectOwnershipForAccount(ordinaryUserId),
            )
            guardedManager.lockVault(ordinaryUserId, isUserInitiated = true)

            // Durable provenance with missing kind record still fails closed on USER_ID's own
            // evidence.
            userKeyStore.wipeAll()
            localAuthDiskSource.storeKeyringAccountProvenance(USER_ID, true)
            val provenanceRes = guardedManager.unlockVault(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                initUserCryptoMethod = InitUserCryptoMethod.DecryptedKey("raw"),
                organizationKeys = null,
            )
            assertTrue(provenanceRes is VaultUnlockResult.InvalidStateError)
            assertTrue(localAuthDiskSource.hasKeyringAccountProvenance(USER_ID))
            verifiedKey.wipe()
        }

    @Test
    fun `stale keyring unlock clears crypto and never publishes UNLOCKED or side effects`() =
        runTest {
            val keyringPrefs = FakeSharedPreferences()
            val keyringStore = VaultKeyringAccountStore(keyringPrefs, "org.kysecurity.vault")
            val issuer = "https://id.krotri.app"
            keyringStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID,
                    issuer = issuer,
                    orgId = "org-1",
                    kyUserId = "ky-1",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            val backend = object : VaultUserKeyStore.KeyStoreBackend {
                private val keys = mutableMapOf<String, SecretKey>()
                private val random = SecureRandom()
                override fun getKey(alias: String): SecretKey? = keys[alias]
                override fun generateKey(alias: String): SecretKey =
                    KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also {
                        keys[alias] = it
                    }
                override fun deleteKey(alias: String) {
                    keys.remove(alias)
                }
                override fun createEncryptCipher(key: SecretKey): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        val iv = ByteArray(12).also { random.nextBytes(it) }
                        init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
                override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
            }
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, backend)
            val scope = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = issuer,
                orgId = "org-1",
                userId = "ky-1",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val encReady = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            assertTrue(userKeyStore.commitSave(encReady.cipher, ByteArray(69) { 0x22 }, scope))
            val decReady = userKeyStore.prepareUnlock(USER_ID, issuer)
                as VaultUserKeyStore.PrepareResult.Ready
            val verifiedKey = (
                userKeyStore.finishUnlock(decReady.cipher, scope)
                    as VaultUserKeyStore.DecryptResult.Success
                ).verifiedKey

            val enteredInit = CompletableDeferred<Unit>()
            val releaseInit = CompletableDeferred<Unit>()
            val localVaultSdkSource: VaultSdkSource = mockk {
                coEvery { initializeCrypto(userId = USER_ID, request = any()) } coAnswers {
                    enteredInit.complete(Unit)
                    releaseInit.await()
                    InitializeCryptoResult.Success.asSuccess()
                }
                every { clearCrypto(userId = USER_ID) } just runs
            }
            val localTrustedDeviceManager: TrustedDeviceManager = mockk(relaxed = true)
            val localKeyRotationManager: KeyRotationManager = mockk(relaxed = true)
            val localAuthDiskSource = FakeAuthDiskSource().apply {
                userState = MOCK_USER_STATE
                storeAccountCryptographicState(USER_ID, V2_ACCOUNT_CRYPTOGRAPHIC_STATE)
            }
            val guardedManager = VaultLockManagerImpl(
                lifecycleGate = VaultKeyringLifecycleGate(),
                context = context,
                clock = FIXED_CLOCK,
                realtimeManager = realtimeManager,
                authDiskSource = localAuthDiskSource,
                authSdkSource = authSdkSource,
                vaultSdkSource = localVaultSdkSource,
                settingsRepository = settingsRepository,
                appStateManager = FakeAppStateManager(),
                userLogoutManager = userLogoutManager,
                trustedDeviceManager = localTrustedDeviceManager,
                dispatcherManager = fakeDispatcherManager,
                kdfManager = kdfManager,
                pinProtectedUserKeyManager = pinProtectedUserKeyManager,
                passwordPolicyManager = passwordPolicyManager,
                keyRotationManager = localKeyRotationManager,
                vaultKeyringAccountStore = keyringStore,
                vaultUserKeyStore = userKeyStore,
            )

            val unlockDataEmissions = mutableListOf<List<VaultUnlockData>>()
            val stateEvents = mutableListOf<VaultStateEvent>()
            val collectUnlockJob = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
                guardedManager.vaultUnlockDataStateFlow.collect { unlockDataEmissions.add(it) }
            }
            val collectEventJob = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
                guardedManager.vaultStateEventFlow.collect { stateEvents.add(it) }
            }

            var stillCurrent = true
            val unlockDeferred = async {
                guardedManager.unlockVaultWithKeyringKey(
                    accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                    userId = USER_ID,
                    email = "email",
                    kdf = MOCK_PROFILE.toSdkParams(),
                    verifiedKey = verifiedKey,
                    organizationKeys = null,
                    isStillCurrent = { stillCurrent },
                )
            }

            enteredInit.await()
            // Simulate active account switch (A -> B or A -> B -> A) while initializeCrypto runs.
            stillCurrent = false
            releaseInit.complete(Unit)

            val result = unlockDeferred.await()
            collectUnlockJob.cancel()
            collectEventJob.cancel()
            verifiedKey.wipe()

            assertTrue(result is VaultUnlockResult.InvalidStateError)
            assertFalse(guardedManager.isVaultUnlocked(USER_ID))
            assertTrue(
                unlockDataEmissions.flatten().none {
                    it.userId == USER_ID && it.status == VaultUnlockData.Status.UNLOCKED
                },
                "vaultUnlockDataStateFlow must never publish UNLOCKED for stale unlock",
            )
            assertTrue(
                stateEvents.none { it is VaultStateEvent.Unlocked && it.userId == USER_ID },
                "vaultStateEventFlow must never emit Unlocked for stale unlock",
            )
            verify(exactly = 1) { localVaultSdkSource.clearCrypto(userId = USER_ID) }
            coVerify(exactly = 0) {
                localTrustedDeviceManager.trustThisDeviceIfNecessary(any())
            }
            coVerify(exactly = 0) {
                localKeyRotationManager.rotateAuthenticatorSyncKey(any())
            }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `stale keyring unlock turning stale at final publish check atomically refuses UNLOCKED publication`() =
        runTest {
            val keyringPrefs = FakeSharedPreferences()
            val keyringStore = VaultKeyringAccountStore(keyringPrefs, "org.kysecurity.vault")
            val issuer = "https://id.krotri.app"
            keyringStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID.uppercase(),
                    issuer = issuer,
                    orgId = "org-1",
                    kyUserId = "ky-1",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            val backend = object : VaultUserKeyStore.KeyStoreBackend {
                private val keys = mutableMapOf<String, SecretKey>()
                private val random = SecureRandom()
                override fun getKey(alias: String): SecretKey? = keys[alias]
                override fun generateKey(alias: String): SecretKey =
                    KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also {
                        keys[alias] = it
                    }
                override fun deleteKey(alias: String) {
                    keys.remove(alias)
                }
                override fun createEncryptCipher(key: SecretKey): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        val iv = ByteArray(12).also { random.nextBytes(it) }
                        init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
                override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
            }
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, backend)
            val scope = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = issuer,
                orgId = "org-1",
                userId = "ky-1",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val encReady = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            assertTrue(userKeyStore.commitSave(encReady.cipher, ByteArray(69) { 0x33 }, scope))
            val decReady = userKeyStore.prepareUnlock(USER_ID, issuer)
                as VaultUserKeyStore.PrepareResult.Ready
            val verifiedKey = (
                userKeyStore.finishUnlock(decReady.cipher, scope)
                    as VaultUserKeyStore.DecryptResult.Success
                ).verifiedKey

            val localVaultSdkSource: VaultSdkSource = mockk {
                coEvery { initializeCrypto(userId = USER_ID, request = any()) } returns
                    InitializeCryptoResult.Success.asSuccess()
                every { clearCrypto(userId = USER_ID) } just runs
            }
            val localKeyRotationManager: KeyRotationManager = mockk(relaxed = true)
            val localAuthDiskSource = FakeAuthDiskSource().apply {
                userState = MOCK_USER_STATE
                storeAccountCryptographicState(USER_ID, V2_ACCOUNT_CRYPTOGRAPHIC_STATE)
            }
            val guardedManager = VaultLockManagerImpl(
                lifecycleGate = VaultKeyringLifecycleGate(),
                context = context,
                clock = FIXED_CLOCK,
                realtimeManager = realtimeManager,
                authDiskSource = localAuthDiskSource,
                authSdkSource = authSdkSource,
                vaultSdkSource = localVaultSdkSource,
                settingsRepository = settingsRepository,
                appStateManager = FakeAppStateManager(),
                userLogoutManager = userLogoutManager,
                trustedDeviceManager = mockk(relaxed = true),
                dispatcherManager = fakeDispatcherManager,
                kdfManager = kdfManager,
                pinProtectedUserKeyManager = pinProtectedUserKeyManager,
                passwordPolicyManager = passwordPolicyManager,
                keyRotationManager = localKeyRotationManager,
                vaultKeyringAccountStore = keyringStore,
                vaultUserKeyStore = userKeyStore,
            )

            val stateEvents = mutableListOf<VaultStateEvent>()
            val collectEventJob = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
                guardedManager.vaultStateEventFlow.collect { stateEvents.add(it) }
            }

            // Return true on entry check (1) and onUnlockSuccess entry check (2), then flip to
            // false right at the final atomic check inside setVaultToUnlocked (3).
            var checkCalls = 0
            val result = guardedManager.unlockVaultWithKeyringKey(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = USER_ID,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                verifiedKey = verifiedKey,
                organizationKeys = null,
                isStillCurrent = {
                    checkCalls += 1
                    checkCalls < 3
                },
            )

            collectEventJob.cancel()
            verifiedKey.wipe()

            assertEquals(3, checkCalls)
            assertTrue(result is VaultUnlockResult.InvalidStateError)
            assertFalse(guardedManager.isVaultUnlocked(USER_ID))
            assertTrue(stateEvents.none { it is VaultStateEvent.Unlocked })
            verify(exactly = 1) { localVaultSdkSource.clearCrypto(userId = USER_ID) }
            coVerify(exactly = 0) {
                localKeyRotationManager.rotateAuthenticatorSyncKey(any())
            }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `upgraded legacy uppercase keyring account without cached key blocks ordinary master password unlock`() =
        runTest {
            val upperUuid = USER_ID.uppercase()
            val lowerUuid = USER_ID.lowercase()
            val legacyPrefs = FakeSharedPreferences().apply {
                edit()
                    .putString("vault_kr_${upperUuid}_kind", "keyring/1")
                    .putString("vault_kr_${upperUuid}_issuer", "https://id.krotri.app")
                    .putString("vault_kr_${upperUuid}_org_id", "org-1")
                    .putString("vault_kr_${upperUuid}_ky_user_id", "ky-1")
                    .putInt("vault_kr_${upperUuid}_key_version", 1)
                    .putBoolean("vault_kr_${upperUuid}_has_mp", true)
                    .commit()
            }
            val upgradedStore = VaultKeyringAccountStore(legacyPrefs, "org.kysecurity.vault")
            val emptyUserKeyStore = VaultUserKeyStore(tempDir, { true }, mockk(relaxed = true))
            val localVaultSdkSource: VaultSdkSource = mockk(relaxed = true)
            val guardedManager = VaultLockManagerImpl(
                lifecycleGate = VaultKeyringLifecycleGate(),
                context = context,
                clock = FIXED_CLOCK,
                realtimeManager = realtimeManager,
                authDiskSource = fakeAuthDiskSource,
                authSdkSource = authSdkSource,
                vaultSdkSource = localVaultSdkSource,
                settingsRepository = settingsRepository,
                appStateManager = FakeAppStateManager(),
                userLogoutManager = userLogoutManager,
                trustedDeviceManager = mockk(relaxed = true),
                dispatcherManager = fakeDispatcherManager,
                kdfManager = kdfManager,
                pinProtectedUserKeyManager = pinProtectedUserKeyManager,
                passwordPolicyManager = passwordPolicyManager,
                keyRotationManager = mockk(relaxed = true),
                vaultKeyringAccountStore = upgradedStore,
                vaultUserKeyStore = emptyUserKeyStore,
            )

            val result = guardedManager.unlockVault(
                accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                userId = lowerUuid,
                email = "email",
                kdf = MOCK_PROFILE.toSdkParams(),
                initUserCryptoMethod = InitUserCryptoMethod.MasterPasswordUnlock(
                    password = "master-password",
                    masterPasswordUnlock = MOCK_MASTER_PASSWORD_UNLOCK_DATA,
                ),
                organizationKeys = null,
            )

            assertTrue(result is VaultUnlockResult.InvalidStateError)
            assertFalse(guardedManager.isVaultUnlocked(lowerUuid))
            coVerify(exactly = 0) { localVaultSdkSource.initializeCrypto(any(), any()) }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `lockVault racing the end of keyring SDK initialization always ends locked without async event invalidation`() =
        runTest {
            val keyringPrefs = FakeSharedPreferences()
            val keyringStore = VaultKeyringAccountStore(keyringPrefs, "org.kysecurity.vault")
            val issuer = "https://id.krotri.app"
            keyringStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID,
                    issuer = issuer,
                    orgId = "org-1",
                    kyUserId = "ky-1",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            val backend = object : VaultUserKeyStore.KeyStoreBackend {
                private val keys = mutableMapOf<String, SecretKey>()
                private val random = SecureRandom()
                override fun getKey(alias: String): SecretKey? = keys[alias]
                override fun generateKey(alias: String): SecretKey =
                    KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also {
                        keys[alias] = it
                    }
                override fun deleteKey(alias: String) {
                    keys.remove(alias)
                }
                override fun createEncryptCipher(key: SecretKey): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        val iv = ByteArray(12).also { random.nextBytes(it) }
                        init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
                override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
            }
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, backend)
            val scope = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = issuer,
                orgId = "org-1",
                userId = "ky-1",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val encReady = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            assertTrue(userKeyStore.commitSave(encReady.cipher, ByteArray(69) { 0x44 }, scope))
            val decReady = userKeyStore.prepareUnlock(USER_ID, issuer)
                as VaultUserKeyStore.PrepareResult.Ready
            val verifiedKey = (
                userKeyStore.finishUnlock(decReady.cipher, scope)
                    as VaultUserKeyStore.DecryptResult.Success
                ).verifiedKey

            val enteredInit = CompletableDeferred<Unit>()
            val releaseInit = CompletableDeferred<Unit>()
            val localVaultSdkSource: VaultSdkSource = mockk {
                coEvery { initializeCrypto(userId = USER_ID, request = any()) } coAnswers {
                    enteredInit.complete(Unit)
                    releaseInit.await()
                    InitializeCryptoResult.Success.asSuccess()
                }
                every { clearCrypto(userId = USER_ID) } just runs
            }
            val localKeyRotationManager: KeyRotationManager = mockk(relaxed = true)
            val localAuthDiskSource = FakeAuthDiskSource().apply {
                userState = MOCK_USER_STATE
                storeAccountTokens(
                    userId = USER_ID,
                    accountTokens = AccountTokensJson("access", "refresh"),
                )
                storeAccountCryptographicState(USER_ID, V2_ACCOUNT_CRYPTOGRAPHIC_STATE)
            }
            val guardedManager = VaultLockManagerImpl(
                lifecycleGate = VaultKeyringLifecycleGate(),
                context = context,
                clock = FIXED_CLOCK,
                realtimeManager = realtimeManager,
                authDiskSource = localAuthDiskSource,
                authSdkSource = authSdkSource,
                vaultSdkSource = localVaultSdkSource,
                settingsRepository = settingsRepository,
                appStateManager = FakeAppStateManager(),
                userLogoutManager = userLogoutManager,
                trustedDeviceManager = mockk(relaxed = true),
                dispatcherManager = fakeDispatcherManager,
                kdfManager = kdfManager,
                pinProtectedUserKeyManager = pinProtectedUserKeyManager,
                passwordPolicyManager = passwordPolicyManager,
                keyRotationManager = localKeyRotationManager,
                vaultKeyringAccountStore = keyringStore,
                vaultUserKeyStore = userKeyStore,
            )

            val stateEvents = mutableListOf<VaultStateEvent>()
            val collectEventJob = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
                guardedManager.vaultStateEventFlow.collect { stateEvents.add(it) }
            }

            // Caller passes always-true isStillCurrent to simulate async event collection lag.
            val unlockDeferred = async {
                guardedManager.unlockVaultWithKeyringKey(
                    accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                    userId = USER_ID,
                    email = "email",
                    kdf = MOCK_PROFILE.toSdkParams(),
                    verifiedKey = verifiedKey,
                    organizationKeys = null,
                    isStillCurrent = { true },
                )
            }

            enteredInit.await()
            // Lock the vault synchronously while SDK init is still running.
            guardedManager.lockVault(userId = USER_ID, isUserInitiated = true)
            releaseInit.complete(Unit)

            val result = unlockDeferred.await()
            collectEventJob.cancel()
            verifiedKey.wipe()

            assertTrue(result is VaultUnlockResult.InvalidStateError)
            assertFalse(guardedManager.isVaultUnlocked(USER_ID))
            assertTrue(stateEvents.none { it is VaultStateEvent.Unlocked })
            verify(atLeast = 2) { localVaultSdkSource.clearCrypto(userId = USER_ID) }
            coVerify(exactly = 0) {
                localKeyRotationManager.rotateAuthenticatorSyncKey(any())
            }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `account switch, account removal, and soft logout racing keyring SDK init all refuse UNLOCKED publication`() =
        runTest {
            val keyringPrefs = FakeSharedPreferences()
            val keyringStore = VaultKeyringAccountStore(keyringPrefs, "org.kysecurity.vault")
            val issuer = "https://id.krotri.app"
            keyringStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID,
                    issuer = issuer,
                    orgId = "org-1",
                    kyUserId = "ky-1",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            val backend = object : VaultUserKeyStore.KeyStoreBackend {
                private val keys = mutableMapOf<String, SecretKey>()
                private val random = SecureRandom()
                override fun getKey(alias: String): SecretKey? = keys[alias]
                override fun generateKey(alias: String): SecretKey =
                    KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also {
                        keys[alias] = it
                    }
                override fun deleteKey(alias: String) {
                    keys.remove(alias)
                }
                override fun createEncryptCipher(key: SecretKey): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        val iv = ByteArray(12).also { random.nextBytes(it) }
                        init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
                override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher =
                    Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                    }
            }
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, backend)
            val scope = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = issuer,
                orgId = "org-1",
                userId = "ky-1",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val encReady = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            assertTrue(userKeyStore.commitSave(encReady.cipher, ByteArray(69) { 0x45 }, scope))

            suspend fun runRaceScenario(mutateDuringInit: (FakeAuthDiskSource) -> Unit) {
                val decReady = userKeyStore.prepareUnlock(USER_ID, issuer)
                    as VaultUserKeyStore.PrepareResult.Ready
                val verifiedKey = (
                    userKeyStore.finishUnlock(decReady.cipher, scope)
                        as VaultUserKeyStore.DecryptResult.Success
                    ).verifiedKey
                val enteredInit = CompletableDeferred<Unit>()
                val releaseInit = CompletableDeferred<Unit>()
                val localVaultSdkSource: VaultSdkSource = mockk {
                    coEvery { initializeCrypto(userId = USER_ID, request = any()) } coAnswers {
                        enteredInit.complete(Unit)
                        releaseInit.await()
                        InitializeCryptoResult.Success.asSuccess()
                    }
                    every { clearCrypto(userId = USER_ID) } just runs
                }
                val otherAccount = MOCK_ACCOUNT.copy(
                    profile = MOCK_PROFILE.copy(userId = "other-user-id"),
                )
                val localAuthDiskSource = FakeAuthDiskSource().apply {
                    userState = UserStateJson(
                        activeUserId = USER_ID,
                        accounts = mapOf(
                            USER_ID to MOCK_ACCOUNT,
                            "other-user-id" to otherAccount,
                        ),
                    )
                    storeAccountTokens(
                        userId = USER_ID,
                        accountTokens = AccountTokensJson("access", "refresh"),
                    )
                    storeAccountCryptographicState(USER_ID, V2_ACCOUNT_CRYPTOGRAPHIC_STATE)
                }
                val guardedManager = VaultLockManagerImpl(
                    lifecycleGate = VaultKeyringLifecycleGate(),
                    context = context,
                    clock = FIXED_CLOCK,
                    realtimeManager = realtimeManager,
                    authDiskSource = localAuthDiskSource,
                    authSdkSource = authSdkSource,
                    vaultSdkSource = localVaultSdkSource,
                    settingsRepository = settingsRepository,
                    appStateManager = FakeAppStateManager(),
                    userLogoutManager = userLogoutManager,
                    trustedDeviceManager = mockk(relaxed = true),
                    dispatcherManager = fakeDispatcherManager,
                    kdfManager = kdfManager,
                    pinProtectedUserKeyManager = pinProtectedUserKeyManager,
                    passwordPolicyManager = passwordPolicyManager,
                    keyRotationManager = mockk(relaxed = true),
                    vaultKeyringAccountStore = keyringStore,
                    vaultUserKeyStore = userKeyStore,
                )
                val stateEvents = mutableListOf<VaultStateEvent>()
                val collectJob = backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
                    guardedManager.vaultStateEventFlow.collect { stateEvents.add(it) }
                }
                val unlockDeferred = async {
                    guardedManager.unlockVaultWithKeyringKey(
                        accountCryptographicState = V2_ACCOUNT_CRYPTOGRAPHIC_STATE,
                        userId = USER_ID,
                        email = "email",
                        kdf = MOCK_PROFILE.toSdkParams(),
                        verifiedKey = verifiedKey,
                        organizationKeys = null,
                        isStillCurrent = { true },
                    )
                }
                enteredInit.await()
                mutateDuringInit(localAuthDiskSource)
                releaseInit.complete(Unit)

                val result = unlockDeferred.await()
                collectJob.cancel()
                verifiedKey.wipe()

                assertTrue(result is VaultUnlockResult.InvalidStateError)
                assertFalse(guardedManager.isVaultUnlocked(USER_ID))
                assertTrue(stateEvents.none { it is VaultStateEvent.Unlocked })
                verify(atLeast = 1) { localVaultSdkSource.clearCrypto(userId = USER_ID) }
            }

            // 1. Account switch during SDK init.
            runRaceScenario { disk ->
                disk.userState = disk.userState?.copy(activeUserId = "other-user-id")
            }
            // 2. Account removal during SDK init.
            runRaceScenario { disk ->
                disk.userState = disk.userState?.copy(
                    activeUserId = "other-user-id",
                    accounts = disk.userState!!.accounts - USER_ID,
                )
            }
            // 3. Soft logout (tokens cleared) during SDK init.
            runRaceScenario { disk ->
                disk.storeAccountTokens(userId = USER_ID, accountTokens = null)
            }
        }
}

private val FIXED_CLOCK: Clock = Clock.fixed(
    Instant.parse("2023-10-27T12:00:00Z"),
    ZoneOffset.UTC,
)

private const val USER_ID = "mockId-1"

private val MOCK_TIMEOUTS = VaultTimeout.Type.entries.map {
    when (it) {
        VaultTimeout.Type.IMMEDIATELY -> VaultTimeout.Immediately
        VaultTimeout.Type.ONE_MINUTE -> VaultTimeout.OneMinute
        VaultTimeout.Type.FIVE_MINUTES -> VaultTimeout.FiveMinutes
        VaultTimeout.Type.FIFTEEN_MINUTES -> VaultTimeout.FifteenMinutes
        VaultTimeout.Type.THIRTY_MINUTES -> VaultTimeout.ThirtyMinutes
        VaultTimeout.Type.ONE_HOUR -> VaultTimeout.OneHour
        VaultTimeout.Type.FOUR_HOURS -> VaultTimeout.FourHours
        VaultTimeout.Type.ON_APP_RESTART -> VaultTimeout.OnAppRestart
        VaultTimeout.Type.NEVER -> VaultTimeout.Never
        VaultTimeout.Type.CUSTOM -> VaultTimeout.Custom(vaultTimeoutInMinutes = 123)
    }
}

private val MOCK_PROFILE = AccountJson.Profile(
    userId = USER_ID,
    email = "email",
    isEmailVerified = true,
    name = null,
    stamp = null,
    organizationId = null,
    avatarColorHex = null,
    hasPremiumPersonally = false,
    hasPremiumFromOrganization = null,
    forcePasswordResetReason = null,
    kdfType = null,
    kdfIterations = null,
    kdfMemory = null,
    kdfParallelism = null,
    userDecryptionOptions = null,
    isTwoFactorEnabled = false,
    creationDate = Instant.parse("2024-09-13T01:00:00.00Z"),
)

private val MOCK_ACCOUNT = AccountJson(
    profile = MOCK_PROFILE,
    tokens = AccountTokensJson(
        accessToken = "accessToken",
        refreshToken = "refreshToken",
    ),
    settings = AccountJson.Settings(
        environmentUrlData = null,
    ),
)

private val MOCK_USER_STATE = UserStateJson(
    activeUserId = USER_ID,
    accounts = mapOf(
        USER_ID to MOCK_ACCOUNT,
    ),
)

private val MOCK_MASTER_PASSWORD_UNLOCK_DATA = MasterPasswordUnlockData(
    kdf = MOCK_PROFILE.toSdkParams(),
    masterKeyWrappedUserKey = "12345",
    salt = "mockSalt",
)

private val ACCOUNT_CRYPTOGRAPHIC_STATE = WrappedAccountCryptographicState.V1(
    privateKey = "privateKey",
)

private val V2_ACCOUNT_CRYPTOGRAPHIC_STATE =
    createMockWrappedAccountCryptographicState(number = 1)
