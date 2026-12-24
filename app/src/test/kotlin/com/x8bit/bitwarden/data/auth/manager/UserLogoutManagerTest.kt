package com.x8bit.bitwarden.data.auth.manager

import android.content.SharedPreferences
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.core.di.CoreModule
import com.bitwarden.core.data.manager.toast.ToastManager
import com.bitwarden.data.datasource.disk.base.FakeSharedPreferences
import com.bitwarden.network.model.KdfTypeJson
import com.bitwarden.network.model.OrganizationEventJson
import com.bitwarden.ui.platform.base.MainDispatcherExtension
import com.bitwarden.ui.platform.resource.BitwardenString
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSourceImpl
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import com.x8bit.bitwarden.data.auth.manager.di.AuthManagerModule
import com.x8bit.bitwarden.data.platform.datasource.disk.EventDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.PushDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.BiometricsEncryptionManager
import com.x8bit.bitwarden.data.platform.manager.CredentialExchangeRegistryManager
import com.x8bit.bitwarden.data.platform.manager.model.UnregisterExportResult
import com.x8bit.bitwarden.data.platform.manager.policy.UserNotificationPolicyManager
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeoutAction
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.GeneratorDiskSource
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.PasswordHistoryDiskSource
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.ky.keyring.RestartablePreferences
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager
import com.x8bit.bitwarden.ky.keyring.VaultKeyringLifecycleGate
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyStore
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.verify
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import java.security.KeyStoreException
import java.time.Instant
import com.x8bit.bitwarden.ky.keyring.completeSignIn
import com.x8bit.bitwarden.ky.keyring.finishAccountDeletions
import org.junit.jupiter.api.io.TempDir

@ExtendWith(MainDispatcherExtension::class)
class UserLogoutManagerTest {
    private val authDiskSource: AuthDiskSource = mockk {
        every { userState = any() } just runs
        every { clearData(any()) } just runs
        every { hasKeyringAccountProvenance(any()) } returns false
        every { storeKeyringAccountProvenance(any(), any()) } returns true
        every { verifySignedOutOnDisk(any()) } returns true
        every { rememberedEmailAddress } returns null
        every { rememberedEmailAddress = any() } just runs
    }
    private val generatorDiskSource: GeneratorDiskSource = mockk {
        every { clearData(any()) } just runs
    }
    private val settingsDiskSource: SettingsDiskSource = mockk {
        every { clearData(any()) } just runs
        every { storeVaultTimeoutInMinutes(any(), any()) } just runs
        every { storeVaultTimeoutAction(any(), any()) } just runs
        every { storeAppRegisteredForExport(any()) } just runs
        every { getVaultPolicyBannerDismissedDate(userId = any()) } returns null
        every { getShouldShowPlanBadge(userId = any()) } returns null
        every { storeShouldShowPlanBadge(userId = any(), shouldShow = any()) } just runs
        every {
            storeVaultPolicyBannerDismissedDate(userId = any(), dismissalRevisionDate = any())
        } just runs
    }
    private val pushDiskSource: PushDiskSource = mockk {
        coEvery { clearData(any()) } just runs
    }
    private val passwordHistoryDiskSource: PasswordHistoryDiskSource = mockk {
        coEvery { clearPasswordHistories(any()) } just runs
    }
    private val vaultDiskSource: VaultDiskSource = mockk {
        coEvery { deleteVaultData(any()) } just runs
    }
    private val vaultSdkSource: VaultSdkSource = mockk {
        every { clearCrypto(userId = any()) } just runs
    }
    private val toastManager: ToastManager = mockk {
        every { show(messageId = any()) } just runs
    }
    private val credentialExchangeRegistryManager: CredentialExchangeRegistryManager = mockk {
        coEvery { unregister() } returns UnregisterExportResult.Success
    }
    private val userNotificationPolicyManager: UserNotificationPolicyManager = mockk {
        every { shouldClearOnSoftLogout(userId = any()) } returns true
    }
    private val vaultKeyringFlowManager: VaultKeyringFlowManager = mockk(relaxed = true)

    private val userLogoutManager: UserLogoutManager =
        UserLogoutManagerImpl(
            lifecycleGate = VaultKeyringLifecycleGate(),
            authDiskSource = authDiskSource,
            generatorDiskSource = generatorDiskSource,
            passwordHistoryDiskSource = passwordHistoryDiskSource,
            pushDiskSource = pushDiskSource,
            settingsDiskSource = settingsDiskSource,
            toastManager = toastManager,
            vaultDiskSource = vaultDiskSource,
            vaultSdkSource = vaultSdkSource,
            dispatcherManager = FakeDispatcherManager(),
            credentialExchangeRegistryManager = credentialExchangeRegistryManager,
            userNotificationPolicyManager = userNotificationPolicyManager,
            vaultKeyringFlowManager = vaultKeyringFlowManager,
        )

    @Suppress("MaxLineLength")
    @Test
    fun `logout for single account should clear data associated with the given user, null out the user state, and unregister app for export`() {
        val userId = USER_ID_1
        every { authDiskSource.userState } returns SINGLE_USER_STATE_1

        userLogoutManager.logout(userId = USER_ID_1, reason = LogoutReason.Timeout)

        coVerify {
            authDiskSource.userState = null
            credentialExchangeRegistryManager.unregister()
        }
        assertDataCleared(userId = userId)
    }

    @Suppress("MaxLineLength")
    @Test
    fun `logout for multiple accounts should clear data associated with the given user and change to the new active user`() {
        val userId = USER_ID_1
        every { authDiskSource.userState } returns MULTI_USER_STATE

        userLogoutManager.logout(userId = USER_ID_1, reason = LogoutReason.Timeout)

        verify {
            authDiskSource.userState = SINGLE_USER_STATE_2
            toastManager.show(messageId = BitwardenString.account_switched_automatically)
        }
        assertDataCleared(userId = userId)
    }

    @Suppress("MaxLineLength")
    @Test
    fun `logout for non-active accounts should clear data associated with the given user and leave the active user unchanged`() {
        val userId = USER_ID_2
        every { authDiskSource.userState } returns MULTI_USER_STATE

        userLogoutManager.logout(userId = USER_ID_2, reason = LogoutReason.Timeout)

        verify { authDiskSource.userState = SINGLE_USER_STATE_1 }
        assertDataCleared(userId = userId)
    }

    @Suppress("MaxLineLength")
    @Test
    fun `logout with security stamp reason should switch active user and display the login expired toast`() {
        val userId = USER_ID_1
        every { authDiskSource.userState } returns MULTI_USER_STATE

        userLogoutManager.logout(userId = userId, reason = LogoutReason.SecurityStamp)

        verify(exactly = 1) {
            authDiskSource.userState = SINGLE_USER_STATE_2
            toastManager.show(messageId = BitwardenString.login_expired)
        }
        assertDataCleared(userId = userId)
    }

    @Suppress("MaxLineLength")
    @Test
    fun `softLogout should clear most data associated with the given user and remove token data in the authDiskSource`() {
        val userId = USER_ID_1
        val vaultTimeoutInMinutes = 360
        val vaultTimeoutAction = VaultTimeoutAction.LOGOUT
        val pinProtectedUserKey = "pinProtectedUserKey"
        val pinProtectedUserKeyEnvelope = "pinProtectedUserKeyEnvelope"
        val encryptedPin = "encryptedPin"
        val pinLength = 4

        every {
            settingsDiskSource.getVaultTimeoutInMinutes(userId = userId)
        } returns vaultTimeoutInMinutes
        every {
            settingsDiskSource.getVaultTimeoutAction(userId = userId)
        } returns vaultTimeoutAction
        every { settingsDiskSource.getShouldShowPlanBadge(userId = userId) } returns true
        every {
            authDiskSource.getEphemeralPinProtectedUserKeyEnvelope(userId = userId)
        } returns pinProtectedUserKeyEnvelope
        every {
            authDiskSource.getPersistentPinProtectedUserKeyEnvelope(userId = userId)
        } returns pinProtectedUserKeyEnvelope
        every {
            authDiskSource.storeEphemeralPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = pinProtectedUserKeyEnvelope,
            )
        } just runs
        every {
            authDiskSource.storePersistentPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = pinProtectedUserKeyEnvelope,
            )
        } just runs
        every { authDiskSource.getPinProtectedUserKey(userId = userId) } returns pinProtectedUserKey
        every {
            authDiskSource.storePinProtectedUserKey(
                userId = userId,
                pinProtectedUserKey = pinProtectedUserKey,
            )
        } just runs
        every { authDiskSource.getEncryptedPin(userId = userId) } returns encryptedPin
        every {
            authDiskSource.storeEncryptedPin(userId = userId, encryptedPin = encryptedPin)
        } just runs
        every { authDiskSource.getPinLength(userId = userId) } returns pinLength
        every { authDiskSource.storePinLength(userId = userId, pinLength = pinLength) } just runs

        userLogoutManager.softLogout(userId = userId, reason = LogoutReason.Timeout)

        assertDataCleared(userId = userId)

        verify(exactly = 1) {
            settingsDiskSource.storeVaultTimeoutInMinutes(
                userId = userId,
                vaultTimeoutInMinutes = vaultTimeoutInMinutes,
            )
            settingsDiskSource.storeVaultTimeoutAction(
                userId = userId,
                vaultTimeoutAction = vaultTimeoutAction,
            )
            settingsDiskSource.storeVaultTimeoutInMinutes(
                userId = userId,
                vaultTimeoutInMinutes = vaultTimeoutInMinutes,
            )
            settingsDiskSource.storeVaultTimeoutAction(
                userId = userId,
                vaultTimeoutAction = vaultTimeoutAction,
            )
            settingsDiskSource.storeShouldShowPlanBadge(userId = userId, shouldShow = true)
            authDiskSource.storeEphemeralPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = pinProtectedUserKeyEnvelope,
            )
            authDiskSource.storePersistentPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = pinProtectedUserKeyEnvelope,
            )
            authDiskSource.storePinProtectedUserKey(
                userId = userId,
                pinProtectedUserKey = pinProtectedUserKey,
            )
            authDiskSource.storeEncryptedPin(userId = userId, encryptedPin = encryptedPin)
            authDiskSource.storePinLength(userId = userId, pinLength = pinLength)
        }
    }

    @Test
    fun `softLogout should clear user data but keep the user in accounts list`() {
        val userId = USER_ID_1
        val vaultTimeoutInMinutes = 360
        val vaultTimeoutAction = VaultTimeoutAction.LOGOUT
        val pinProtectedUserKey = "pinProtectedUserKey"
        val pinProtectedUserKeyEnvelope = "pinProtectedUserKeyEnvelope"
        val encryptedPin = "encryptedPin"
        val pinLength = 4

        every {
            settingsDiskSource.getVaultTimeoutInMinutes(userId = userId)
        } returns vaultTimeoutInMinutes
        every {
            settingsDiskSource.getVaultTimeoutAction(userId = userId)
        } returns vaultTimeoutAction
        every { settingsDiskSource.getShouldShowPlanBadge(userId = userId) } returns true
        every {
            authDiskSource.getEphemeralPinProtectedUserKeyEnvelope(userId = userId)
        } returns pinProtectedUserKeyEnvelope
        every {
            authDiskSource.getPersistentPinProtectedUserKeyEnvelope(userId = userId)
        } returns pinProtectedUserKeyEnvelope
        every {
            authDiskSource.storeEphemeralPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = pinProtectedUserKeyEnvelope,
            )
        } just runs
        every {
            authDiskSource.storePersistentPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = pinProtectedUserKeyEnvelope,
            )
        } just runs
        every { authDiskSource.getPinProtectedUserKey(userId = userId) } returns pinProtectedUserKey
        every {
            authDiskSource.storePinProtectedUserKey(
                userId = userId,
                pinProtectedUserKey = pinProtectedUserKey,
            )
        } just runs
        every { authDiskSource.getEncryptedPin(userId = userId) } returns encryptedPin
        every {
            authDiskSource.storeEncryptedPin(userId = userId, encryptedPin = encryptedPin)
        } just runs
        every { authDiskSource.getPinLength(userId = userId) } returns pinLength
        every { authDiskSource.storePinLength(userId = userId, pinLength = pinLength) } just runs

        userLogoutManager.softLogout(userId = userId, reason = LogoutReason.Timeout)

        verify(exactly = 1) {
            settingsDiskSource.storeVaultTimeoutInMinutes(
                userId = userId,
                vaultTimeoutInMinutes = vaultTimeoutInMinutes,
            )
            settingsDiskSource.storeVaultTimeoutAction(
                userId = userId,
                vaultTimeoutAction = vaultTimeoutAction,
            )
            settingsDiskSource.storeShouldShowPlanBadge(userId = userId, shouldShow = true)
            authDiskSource.storeEphemeralPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = pinProtectedUserKeyEnvelope,
            )
            authDiskSource.storePersistentPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = pinProtectedUserKeyEnvelope,
            )
            authDiskSource.storePinProtectedUserKey(
                userId = userId,
                pinProtectedUserKey = pinProtectedUserKey,
            )
            authDiskSource.storeEncryptedPin(userId = userId, encryptedPin = encryptedPin)
            authDiskSource.storePinLength(userId = userId, pinLength = pinLength)
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `softLogout when shouldClearOnSoftLogout is true should not restore the vault policy banner dismissed date`() {
        val userId = USER_ID_1
        setupSoftLogoutStubs(userId = userId)
        every {
            userNotificationPolicyManager.shouldClearOnSoftLogout(userId = userId)
        } returns true
        every {
            settingsDiskSource.getVaultPolicyBannerDismissedDate(userId = userId)
        } returns DISMISSAL_REVISION_DATE

        userLogoutManager.softLogout(userId = userId, reason = LogoutReason.Timeout)

        assertDataCleared(userId = userId)
        verify(exactly = 0) {
            settingsDiskSource.storeVaultPolicyBannerDismissedDate(
                userId = any(),
                dismissalRevisionDate = any(),
            )
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `softLogout when shouldClearOnSoftLogout is false should restore the vault policy banner dismissed date`() {
        val userId = USER_ID_1
        setupSoftLogoutStubs(userId = userId)
        every {
            userNotificationPolicyManager.shouldClearOnSoftLogout(userId = userId)
        } returns false
        every {
            settingsDiskSource.getVaultPolicyBannerDismissedDate(userId = userId)
        } returns DISMISSAL_REVISION_DATE

        userLogoutManager.softLogout(userId = userId, reason = LogoutReason.Timeout)

        assertDataCleared(userId = userId)
        verify(exactly = 1) {
            userNotificationPolicyManager.shouldClearOnSoftLogout(userId = userId)
            settingsDiskSource.storeVaultPolicyBannerDismissedDate(
                userId = userId,
                dismissalRevisionDate = DISMISSAL_REVISION_DATE,
            )
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `softLogout when shouldClearOnSoftLogout is false and there is no dismissed date should restore a null vault policy banner dismissed date`() {
        val userId = USER_ID_1
        setupSoftLogoutStubs(userId = userId)
        every {
            userNotificationPolicyManager.shouldClearOnSoftLogout(userId = userId)
        } returns false
        every { settingsDiskSource.getVaultPolicyBannerDismissedDate(userId = userId) } returns null

        userLogoutManager.softLogout(userId = userId, reason = LogoutReason.Timeout)

        assertDataCleared(userId = userId)
        verify(exactly = 1) {
            settingsDiskSource.storeVaultPolicyBannerDismissedDate(
                userId = userId,
                dismissalRevisionDate = null,
            )
        }
    }

    @Test
    fun `logout should not restore the vault policy banner dismissed date`() {
        val userId = USER_ID_1
        every { authDiskSource.userState } returns SINGLE_USER_STATE_1

        userLogoutManager.logout(userId = userId, reason = LogoutReason.Timeout)

        assertDataCleared(userId = userId)
        verify(exactly = 0) {
            userNotificationPolicyManager.shouldClearOnSoftLogout(userId = any())
            settingsDiskSource.getVaultPolicyBannerDismissedDate(userId = any())
            settingsDiskSource.storeVaultPolicyBannerDismissedDate(
                userId = any(),
                dismissalRevisionDate = any(),
            )
        }
    }

    @Test
    fun `logout should not restore the should show plan badge value`() {
        val userId = USER_ID_1
        every { authDiskSource.userState } returns SINGLE_USER_STATE_1

        userLogoutManager.logout(userId = userId, reason = LogoutReason.Timeout)

        assertDataCleared(userId = userId)
        verify(exactly = 0) {
            settingsDiskSource.getShouldShowPlanBadge(userId = any())
            settingsDiskSource.storeShouldShowPlanBadge(userId = any(), shouldShow = any())
        }
    }

    @Test
    fun `softLogout by timeout wipes the cached key of a keyring account and restores no PIN`() {
        setupSoftLogoutStubs(userId = USER_ID_1)
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true
        every { settingsDiskSource.getShouldShowPlanBadge(userId = USER_ID_1) } returns false

        userLogoutManager.softLogout(userId = USER_ID_1, reason = LogoutReason.Timeout)

        verify(exactly = 1) { vaultKeyringFlowManager.wipeForTier2(USER_ID_1) }
        verify(exactly = 0) {
            authDiskSource.storeEncryptedPin(userId = USER_ID_1, encryptedPin = any())
            authDiskSource.storePersistentPinProtectedUserKeyEnvelope(
                userId = USER_ID_1,
                pinProtectedUserKeyEnvelope = any(),
            )
            authDiskSource.storeEphemeralPinProtectedUserKeyEnvelope(
                userId = USER_ID_1,
                pinProtectedUserKeyEnvelope = any(),
            )
        }
    }

    @Test
    fun `only the user can sign out a keyring account and every other reason pauses it`() {
        val reasons = listOf(
            LogoutReason.Biometrics.Lockout,
            LogoutReason.Biometrics.NoLongerSupported,
            LogoutReason.InvalidGrant,
            LogoutReason.InvalidState(source = "test"),
            LogoutReason.LeftOrganization,
            LogoutReason.Notification,
            LogoutReason.PasswordReset,
            LogoutReason.RefreshForbidden,
            LogoutReason.RefreshUnauthorized,
            LogoutReason.SecurityStamp,
            LogoutReason.TooManyUnlockAttempts,
        )
        every { authDiskSource.userState } returns MULTI_USER_STATE
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true
        for (reason in reasons) {
            for (isSoft in listOf(false, true)) {
                val store = createKeyringStore()
                val manager = createKeyringManager(store = store)

                if (isSoft) {
                    manager.softLogout(userId = USER_ID_1, reason = reason)
                } else {
                    manager.logout(userId = USER_ID_1, reason = reason)
                }

                assertEquals(
                    VaultKeyringAccountStore.AccessPause.REFUSED,
                    store.accessPause(USER_ID_1),
                    "$reason",
                )
                assertNull(store.accessPause(USER_ID_2))
                assertTrue(store.pendingSignOuts().isEmpty())
            }
        }
        verify(exactly = 2 * reasons.size) { vaultSdkSource.clearCrypto(userId = USER_ID_1) }
        coVerify(exactly = 0) {
            vaultKeyringFlowManager.wipeForTier1(any())
            vaultKeyringFlowManager.wipeForTier2(any())
            vaultKeyringFlowManager.wipeRemainingAccountData(any())
            vaultDiskSource.deleteVaultData(any())
            authDiskSource.clearData(any())
            authDiskSource.userState = any()
        }
    }

    @Test
    fun `pauseKeyringAccount ends a sign-in that started before the refusal`() {
        val gate = VaultKeyringLifecycleGate()
        val store = createKeyringStore()
        val olderSession = gate.captureSessionSnapshot(USER_ID_1)
        val otherSession = gate.captureSessionSnapshot(USER_ID_2)

        createKeyringManager(store = store, gate = gate)
            .pauseKeyringAccount(userId = USER_ID_1, reason = LogoutReason.InvalidGrant)

        assertFalse(gate.isSessionCurrent(olderSession))
        assertTrue(gate.isSessionCurrent(otherSession))
        assertEquals(
            VaultKeyringAccountStore.AccessPause.REFUSED,
            store.accessPause(USER_ID_1),
        )
    }

    @Test
    fun `keyring sign-out that cannot delete everything is shown and finished after a restart`() {
        val prefs = FakeSharedPreferences()
        val store = createKeyringStore(prefs = prefs)
        var userState: UserStateJson? = MULTI_USER_STATE
        every { authDiskSource.userState } answers { userState }
        every { authDiskSource.userState = any() } answers { userState = firstArg() }
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returnsMany
            listOf(true, false)
        every { toastManager.show(message = any()) } just runs
        coEvery {
            vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1)
        } throws IllegalStateException("disk")
        every { vaultKeyringFlowManager.wipeForTier1(USER_ID_1) } returns true

        createKeyringManager(store = store)
            .logout(userId = USER_ID_1, reason = LogoutReason.Click("test"))

        assertEquals(listOf(USER_ID_1), store.pendingSignOuts())
        verify(exactly = 1) { toastManager.show(message = any()) }

        coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) } returns true
        val restartedStore = createKeyringStore(prefs = prefs)
        createKeyringManager(store = restartedStore)

        assertTrue(restartedStore.pendingSignOuts().isEmpty())
        assertEquals(SINGLE_USER_STATE_2, userState)
        verify(exactly = 1) { toastManager.show(message = any()) }
        coVerify(exactly = 2) { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) }
        coVerify(exactly = 0) {
            vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_2)
            vaultKeyringFlowManager.wipeForTier1(USER_ID_2)
            authDiskSource.clearData(USER_ID_2)
        }
    }

    @Test
    fun `keyring sign-out is finished only once the account and tokens are gone from the disk`() {
        for (hasFullDisk in listOf(false, true)) {
            for (isTokenFile in listOf(false, true)) {
                val storePrefs = FakeSharedPreferences()
                val statePrefs = RestartablePreferences()
                val tokenPrefs = RestartablePreferences()
                every { toastManager.show(message = any()) } just runs
                coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(any()) } returns true
                every { vaultKeyringFlowManager.wipeForTier1(any()) } returns true
                val authDiskSource = createAuthDiskSource(statePrefs, tokenPrefs)
                authDiskSource.userState = MULTI_USER_STATE
                authDiskSource.storeKeyringAccountProvenance(USER_ID_1, isKeyring = true)
                authDiskSource.storeAccountTokens(USER_ID_1, ACCOUNT_TOKENS_1)
                val store = createKeyringStore(prefs = storePrefs)
                listOf(statePrefs, tokenPrefs).forEach { it.isApplyDelayed = true }
                (if (isTokenFile) tokenPrefs else statePrefs).isDiskFull = hasFullDisk

                createKeyringManager(store = store, authDiskSource = authDiskSource)
                    .logout(userId = USER_ID_1, reason = LogoutReason.Click("test"))

                assertEquals(
                    if (hasFullDisk) listOf(USER_ID_1) else emptyList(),
                    store.pendingSignOuts(),
                )

                // The phone lost power: only what reached the disk is left.
                val newStatePrefs = statePrefs.restarted()
                val newTokenPrefs = tokenPrefs.restarted()
                val newAuthDiskSource = createAuthDiskSource(newStatePrefs, newTokenPrefs)
                val newStore = createKeyringStore(prefs = storePrefs)
                if (!hasFullDisk) {
                    assertEquals(setOf(USER_ID_2), newAuthDiskSource.userState?.accounts?.keys)
                    assertNull(newAuthDiskSource.getAccountTokens(USER_ID_1))
                }
                createKeyringManager(store = newStore, authDiskSource = newAuthDiskSource)

                assertTrue(newStore.pendingSignOuts().isEmpty())
                val lastAuthDiskSource =
                    createAuthDiskSource(newStatePrefs.restarted(), newTokenPrefs.restarted())
                assertEquals(setOf(USER_ID_2), lastAuthDiskSource.userState?.accounts?.keys)
                assertNull(lastAuthDiskSource.getAccountTokens(USER_ID_1))
            }
        }
        verify(exactly = 2) { toastManager.show(message = any()) }
    }

    private fun createAuthDiskSource(
        statePrefs: SharedPreferences,
        tokenPrefs: SharedPreferences,
    ): AuthDiskSource = AuthDiskSourceImpl(
        encryptedSharedPreferences = FakeSharedPreferences(),
        keystoreEncryptedPreferences = tokenPrefs,
        sharedPreferences = statePrefs,
        legacySecureStorageMigrator = mockk(relaxed = true),
        json = CoreModule.providesJson(buildInfoManager = mockk(relaxed = true)),
    )

    @Test
    fun `keyring sign-out that cannot be recorded deletes nothing and is shown`() {
        val prefs = RestartablePreferences()
        val store = createKeyringStore(prefs = prefs)
        every { authDiskSource.userState } returns MULTI_USER_STATE
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true
        every { toastManager.show(message = any()) } just runs
        val manager = createKeyringManager(store = store)
        prefs.isDiskFull = true

        manager.logout(userId = USER_ID_1, reason = LogoutReason.Click("test"))

        verify(exactly = 1) { toastManager.show(message = any()) }
        coVerify(exactly = 0) {
            vaultKeyringFlowManager.wipeForTier1(any())
            vaultKeyringFlowManager.wipeRemainingAccountData(any())
            vaultDiskSource.deleteVaultData(any())
            authDiskSource.clearData(any())
            authDiskSource.userState = any()
            settingsDiskSource.clearData(any())
        }
        assertFalse(store.isSignOutPending(USER_ID_1))
    }

    @Test
    fun `restart does not finish the sign-out of an earlier sign-in`() {
        val prefs = RestartablePreferences()
        val store = createKeyringStore(prefs = prefs)
        every { authDiskSource.userState } returns MULTI_USER_STATE
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true
        store.completeSignIn(USER_ID_1)
        assertTrue(store.recordSignOut(USER_ID_1))
        val (key, record) = prefs.all.entries.single { it.key.startsWith("vault_sign_out") }
        store.completeSignIn(USER_ID_1)
        prefs.edit().putString(key, record as String).commit()

        createKeyringManager(store = createKeyringStore(prefs = prefs.restarted()))

        coVerify(exactly = 0) {
            vaultKeyringFlowManager.wipeForTier1(any())
            vaultKeyringFlowManager.wipeRemainingAccountData(any())
            authDiskSource.clearData(any())
        }
    }

    private fun createKeyringStore(
        prefs: SharedPreferences = FakeSharedPreferences(),
    ): VaultKeyringAccountStore = VaultKeyringAccountStore(
        prefs = prefs,
        packageName = "org.kysecurity.vault",
    )

    @Test
    fun `same refusal heard again does not end a sign-in under way, a new one does`() {
        val gate = VaultKeyringLifecycleGate()
        val store = createKeyringStore(prefs = FakeSharedPreferences())
        every { authDiskSource.userState } returns MULTI_USER_STATE
        val manager = createKeyringManager(store = store, gate = gate)
        for (reason in listOf(LogoutReason.OrganizationSuspended, LogoutReason.InvalidGrant)) {
            val before = gate.withGate { gate.captureSessionSnapshot(USER_ID_1) }
            manager.pauseKeyringAccount(userId = USER_ID_1, reason = reason)
            assertFalse(gate.withGate { gate.isSessionCurrent(before) })

            val signIn = gate.withGate { gate.captureSessionSnapshot(USER_ID_1) }
            manager.pauseKeyringAccount(userId = USER_ID_1, reason = reason)
            assertTrue(gate.withGate { gate.isSessionCurrent(signIn) })
        }

        // A refusal already asks for a new sign-in, which a suspension must not end either.
        val signIn = gate.withGate { gate.captureSessionSnapshot(USER_ID_1) }
        manager.pauseKeyringAccount(
            userId = USER_ID_1,
            reason = LogoutReason.OrganizationSuspended,
        )
        assertTrue(gate.withGate { gate.isSessionCurrent(signIn) })
        assertEquals(VaultKeyringAccountStore.AccessPause.REFUSED, store.accessPause(USER_ID_1))
    }

    @Test
    fun `ended account is only paused while its deletion is switched off`() {
        val store = createKeyringStore(prefs = FakeSharedPreferences())
        every { authDiskSource.userState } returns MULTI_USER_STATE
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true

        createKeyringManager(store = store).endKeyringAccount(userId = USER_ID_1) { true }

        assertPausedOnly(store)
    }

    @Test
    fun `ended account is only paused if its deletion cannot be recorded`() {
        val prefs = RestartablePreferences()
        val store = createKeyringStore(prefs = prefs)
        every { authDiskSource.userState } returns MULTI_USER_STATE
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true
        val manager = createKeyringManager(store = store, isEndedAccountErased = true)
        prefs.isDiskFull = true

        manager.endKeyringAccount(userId = USER_ID_1) { true }

        assertPausedOnly(store)
    }

    @Test
    fun `ended account is deleted, no other one is, and the user is told later`() {
        val store = createKeyringStore(prefs = FakeSharedPreferences())
        var userState: UserStateJson? = MULTI_USER_STATE
        every { authDiskSource.userState } answers { userState }
        every { authDiskSource.userState = any() } answers { userState = firstArg() }
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returnsMany
            listOf(true, false)
        coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) } returns true
        every { vaultKeyringFlowManager.wipeForTier1(USER_ID_1) } returns true

        createKeyringManager(store = store, isEndedAccountErased = true)
            .endKeyringAccount(userId = USER_ID_1) { true }

        assertEquals(SINGLE_USER_STATE_2, userState)
        assertFalse(store.isSignOutPending(USER_ID_1))
        coVerify(exactly = 1) {
            authDiskSource.clearData(USER_ID_1)
            vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1)
        }
        coVerify(exactly = 0) {
            authDiskSource.clearData(USER_ID_2)
            vaultKeyringFlowManager.wipeForTier1(USER_ID_2)
            vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_2)
        }
        assertEquals(VaultKeyringAccountStore.EndedNotice.DELETED, store.takeEndedNotice())
        assertNull(store.takeEndedNotice())
    }

    @Test
    fun `ended account is not called deleted before all of it is gone, also after a restart`() {
        val prefs = RestartablePreferences()
        val store = createKeyringStore(prefs = prefs)
        var userState: UserStateJson? = MULTI_USER_STATE
        every { authDiskSource.userState } answers { userState }
        every { authDiskSource.userState = any() } answers { userState = firstArg() }
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returnsMany
            listOf(true, false)
        coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) } returns false
        every { vaultKeyringFlowManager.wipeForTier1(USER_ID_1) } returns true
        every { toastManager.show(message = any()) } just runs

        createKeyringManager(store = store, isEndedAccountErased = true)
            .endKeyringAccount(userId = USER_ID_1) { true }

        repeat(2) {
            assertEquals(VaultKeyringAccountStore.EndedNotice.INCOMPLETE, store.takeEndedNotice())
        }

        coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) } returns true
        val restarted = createKeyringStore(prefs = prefs)
        createKeyringManager(store = restarted)
        assertEquals(VaultKeyringAccountStore.EndedNotice.DELETED, restarted.takeEndedNotice())
        assertNull(restarted.takeEndedNotice())
    }

    @Test
    fun `complete deletion is for ended accounts, is scheduled first and is tried again`() {
        val store = createKeyringStore(prefs = FakeSharedPreferences())
        var userState: UserStateJson? = MULTI_USER_STATE
        every { authDiskSource.userState } answers { userState }
        every { authDiskSource.userState = any() } answers { userState = firstArg() }
        every { authDiskSource.hasKeyringAccountProvenance(any()) } answers {
            userState?.accounts.orEmpty().containsKey(firstArg())
        }
        coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(any()) } returns true
        every { vaultKeyringFlowManager.wipeForTier1(any()) } returns true
        val steps = mutableListOf<String>()
        var isDeleted = false
        // Every result has the user told at once if the app is open.
        var results = 0
        CoroutineScope(Dispatchers.Unconfined).launch {
            store.signOutResultFlow.collect { results++ }
        }
        val gate = VaultKeyringLifecycleGate()
        val manager = createKeyringManager(
            store = store,
            isEndedAccountErased = true,
            scheduleDeletion = { isNew ->
                assertTrue(isNew)
                assertTrue(gate.isFree())
                assertTrue(store.isSignOutPending(USER_ID_1))
                assertEquals(MULTI_USER_STATE, userState)
                steps += "scheduled"
            },
            deleteEndedAccountData = {
                assertTrue(gate.isFree())
                steps += "deleted $it"
                isDeleted
            },
            gate = gate,
        )

        manager.endKeyringAccount(userId = USER_ID_1) { true }
        assertEquals(listOf("scheduled", "deleted $USER_ID_1"), steps)
        assertTrue(store.isSignOutPending(USER_ID_1))
        assertEquals(1, results)
        // Its own notice tells the user, not the message about a sign-out.
        verify(exactly = 0) { toastManager.show(message = any()) }

        isDeleted = true
        manager.resumePendingSignOuts()
        assertFalse(store.isSignOutPending(USER_ID_1))
        assertEquals("deleted $USER_ID_1", steps.last())
        assertEquals(3, steps.size)
        assertEquals(2, results)

        // The user's own sign-out keeps what it always kept.
        manager.logout(userId = USER_ID_2, reason = LogoutReason.Click(source = "test"))
        assertFalse(store.isSignOutPending(USER_ID_2))
        assertEquals(3, steps.size)
    }

    @Test
    fun `record of an ended account is dropped once an ordinary sign-in has taken over`() =
        kotlinx.coroutines.test.runTest {
            val store = createKeyringStore(prefs = FakeSharedPreferences())
            assertTrue(store.recordSignOut(USER_ID_1, isEnded = true))
            assertTrue(store.recordSignOut(USER_ID_2, isEnded = true))
            // The first account is signed in again, without keyring evidence.
            every { authDiskSource.userState } returns SINGLE_USER_STATE_1
            every { authDiskSource.hasKeyringAccountProvenance(any()) } returns false
            coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_2) } returns false
            every { vaultKeyringFlowManager.wipeForTier1(USER_ID_2) } returns true

            val manager = createKeyringManager(store = store, isEndedAccountErased = true)

            assertFalse(store.isSignOutPending(USER_ID_1))
            assertFalse(store.isEnded(USER_ID_1))
            verify(exactly = 0) {
                vaultKeyringFlowManager.wipeForTier1(USER_ID_1)
                authDiskSource.clearData(userId = USER_ID_1)
            }
            // The other one still waits for its own deletion.
            assertEquals(listOf(USER_ID_2), store.pendingSignOuts())
            assertTrue(store.isEnded(USER_ID_2))

            coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_2) } returns true
            assertTrue(finishAccountDeletions(logoutManager = manager, accountStore = store))
            assertTrue(store.isEnded(USER_ID_2))
        }

    /** Whether another thread can take the gate now. */
    private fun VaultKeyringLifecycleGate.isFree(): Boolean {
        val other = Thread { withGate { } }.apply { isDaemon = true }
        other.start()
        other.join(5_000L)
        return !other.isAlive
    }

    /** Runs [action] elsewhere until it waits for the gate, then [meanwhile], then the rest. */
    private fun VaultKeyringLifecycleGate.holdBack(action: () -> Unit, meanwhile: () -> Unit) {
        val other = Thread(action).apply { isDaemon = true }
        withGate {
            other.start()
            val end = System.nanoTime() + 10_000_000_000L
            while (other.state != Thread.State.BLOCKED && System.nanoTime() < end) Thread.sleep(1L)
            assertEquals(Thread.State.BLOCKED, other.state)
            meanwhile()
        }
        other.join(10_000L)
        assertFalse(other.isAlive)
    }

    @Test
    fun `resumed sign-out does nothing if a new sign-in begins before it holds the gate`() {
        for (isKeyringSignIn in listOf(true, false)) {
            val gate = VaultKeyringLifecycleGate()
            val store = createKeyringStore(prefs = FakeSharedPreferences())
            var userState: UserStateJson? = SINGLE_USER_STATE_2
            every { authDiskSource.userState } answers { userState }
            every { authDiskSource.userState = any() } answers { userState = firstArg() }
            every { authDiskSource.hasKeyringAccountProvenance(any()) } returns false
            coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(any()) } returns false
            every { vaultKeyringFlowManager.wipeForTier1(any()) } returns true
            val manager = createKeyringManager(store = store, gate = gate)
            assertTrue(store.recordSignOut(USER_ID_1, isEnded = true))
            var epoch = 0L

            gate.holdBack(action = manager::resumePendingSignOuts) {
                userState = MULTI_USER_STATE
                if (isKeyringSignIn) {
                    every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true
                    store.commitSignIn(USER_ID_1)
                }
                epoch = gate.currentSessionEpoch(USER_ID_1)
            }

            assertEquals(MULTI_USER_STATE, userState)
            assertEquals(epoch, gate.currentSessionEpoch(USER_ID_1))
            assertTrue(store.pendingSignOuts().isEmpty())
            assertFalse(store.isEnded(USER_ID_1))
        }
        verify(exactly = 0) {
            authDiskSource.clearData(any())
            vaultKeyringFlowManager.wipeForTier1(any())
            toastManager.show(message = any())
        }
    }

    @Test
    fun `resumed sign-out waits for an ordinary sign-in under way`() {
        val store = createKeyringStore(prefs = FakeSharedPreferences())
        assertTrue(store.recordSignOut(USER_ID_1))
        store.beginOrdinaryLogin(USER_ID_1)
        every { authDiskSource.userState } returns SINGLE_USER_STATE_2
        coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) } returns true
        every { vaultKeyringFlowManager.wipeForTier1(USER_ID_1) } returns true

        val manager = createKeyringManager(store = store)
        verify(exactly = 0) { authDiskSource.clearData(any()) }
        assertTrue(store.isSignOutPending(USER_ID_1))

        store.endOrdinaryLogin(USER_ID_1)
        manager.resumePendingSignOuts()
        verify(exactly = 1) { authDiskSource.clearData(USER_ID_1) }
        assertFalse(store.isSignOutPending(USER_ID_1))
    }

    @Test
    fun `deletion that waits for its turn leaves an ordinary sign-in under way alone`() =
        kotlinx.coroutines.test.runTest {
            val store = createKeyringStore(prefs = FakeSharedPreferences())
            assertTrue(store.recordSignOut(USER_ID_1, isEnded = true))
            every { authDiskSource.userState } returns SINGLE_USER_STATE_2
            coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) } returns true
            every { vaultKeyringFlowManager.wipeForTier1(USER_ID_1) } returns true
            var deletions = 0

            lateinit var manager: UserLogoutManagerImpl
            store.withAccountCreationLock {
                manager = createKeyringManager(
                    store = store,
                    deleteEndedAccountData = { ++deletions > 0 },
                )
                store.beginOrdinaryLogin(USER_ID_1)
            }
            coVerify(exactly = 0) { vaultKeyringFlowManager.wipeRemainingAccountData(any()) }
            assertEquals(0, deletions)
            assertTrue(store.isSignOutPending(USER_ID_1))

            store.endOrdinaryLogin(USER_ID_1)
            manager.resumePendingSignOuts()
            assertEquals(1, deletions)
            assertFalse(store.isSignOutPending(USER_ID_1))
        }

    @Test
    fun `end of an earlier session changes nothing`() {
        val store = createKeyringStore(prefs = FakeSharedPreferences())
        every { authDiskSource.userState } returns MULTI_USER_STATE
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true

        createKeyringManager(store = store, isEndedAccountErased = true)
            .endKeyringAccount(userId = USER_ID_1) { false }

        assertNull(store.accessPause(USER_ID_1))
        assertFalse(store.isSignOutPending(USER_ID_1))
        verify(exactly = 0) { authDiskSource.clearData(any()) }
    }

    @Test
    fun `next start schedules the deletion of an ended account again, and only that`() {
        every { authDiskSource.userState } returns SINGLE_USER_STATE_2
        coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(any()) } returns false
        every { vaultKeyringFlowManager.wipeForTier1(any()) } returns true
        every { toastManager.show(message = any()) } just runs
        val scheduled = mutableListOf<Boolean>()
        val store = createKeyringStore(prefs = FakeSharedPreferences())

        store.recordSignOut(USER_ID_1)
        createKeyringManager(store = store, scheduleDeletion = { scheduled += it })
        assertEquals(emptyList<Boolean>(), scheduled)

        store.recordSignOut(USER_ID_1, isEnded = true)
        val manager = createKeyringManager(store = store, scheduleDeletion = { scheduled += it })
        assertEquals(listOf(false), scheduled)

        // The job itself calls this, and must not replace itself.
        manager.resumePendingSignOuts()
        assertEquals(listOf(false), scheduled)
    }

    @Test
    fun `app as Android builds it deletes an ended account even if nothing can be scheduled`(
        @TempDir dir: File,
    ) {
        val store = createKeyringStore(prefs = FakeSharedPreferences())
        assertTrue(store.recordSignOut(USER_ID_1, isEnded = true))
        every { authDiskSource.userState } returns SINGLE_USER_STATE_2
        every { authDiskSource.deleteEndedAccountOnDisk(USER_ID_1) } returns true
        coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) } returns true
        every { vaultKeyringFlowManager.wipeForTier1(USER_ID_1) } returns true
        val events = mutableListOf(mockk<OrganizationEventJson>())
        var isEventStuck = true
        val eventDiskSource = mockk<EventDiskSource> {
            coEvery { deleteOrganizationEvents(USER_ID_1) } answers {
                if (!isEventStuck) events.clear()
            }
            coEvery { getOrganizationEvents(USER_ID_1) } answers { events.toList() }
        }
        val copies = listOf("cache/attachment", "files/temp_send_file.bw").map(dir::resolve)
        copies.forEach {
            it.parentFile?.mkdirs()
            it.writeText("text")
        }
        var isKeyStuck = false
        val biometricsEncryptionManager = mockk<BiometricsEncryptionManager> {
            every { clearBiometrics(USER_ID_1) } answers {
                if (isKeyStuck) throw KeyStoreException("stuck")
            }
        }

        val manager = AuthManagerModule.provideUserLogoutManager(
            // Has no WorkManager, so scheduling throws.
            context = mockk {
                every { applicationContext } throws IllegalStateException()
                every { cacheDir } returns dir.resolve("cache")
                every { filesDir } returns dir.resolve("files")
            },
            imageLoader = { mockk(relaxed = true) { every { diskCache } returns null } },
            eventDiskSource = eventDiskSource,
            biometricsEncryptionManager = biometricsEncryptionManager,
            authDiskSource = authDiskSource,
            generatorDiskSource = generatorDiskSource,
            passwordHistoryDiskSource = passwordHistoryDiskSource,
            pushDiskSource = pushDiskSource,
            settingsDiskSource = settingsDiskSource,
            toastManager = toastManager,
            vaultDiskSource = vaultDiskSource,
            vaultSdkSource = vaultSdkSource,
            dispatcherManager = FakeDispatcherManager(),
            credentialExchangeRegistryManager = credentialExchangeRegistryManager,
            userNotificationPolicyManager = userNotificationPolicyManager,
            vaultKeyringFlowManager = vaultKeyringFlowManager,
            vaultKeyringAccountStore = store,
            vaultUserKeyStore = mockk { every { hasCachedRecordForAccount(any()) } returns false },
            vaultKeyringLifecycleGate = VaultKeyringLifecycleGate(),
        )
        assertFalse(manager.isEndedAccountErased)
        assertTrue(store.isSignOutPending(USER_ID_1))

        isEventStuck = false
        isKeyStuck = true
        manager.resumePendingSignOuts()
        assertTrue(store.isSignOutPending(USER_ID_1))

        isKeyStuck = false
        manager.resumePendingSignOuts()
        assertFalse(store.isSignOutPending(USER_ID_1))
        verify(exactly = 2) { authDiskSource.deleteEndedAccountOnDisk(USER_ID_1) }
        assertTrue(copies.none { it.exists() })
    }

    @Test
    fun `address of an ended account is not offered any more unless another account has it`() {
        fun end(userState: UserStateJson, rememberedEmail: String?) {
            every { authDiskSource.userState } returns userState
            every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true
            every { authDiskSource.rememberedEmailAddress } returns rememberedEmail
            coEvery { vaultKeyringFlowManager.wipeRemainingAccountData(USER_ID_1) } returns true
            every { vaultKeyringFlowManager.wipeForTier1(USER_ID_1) } returns true
            createKeyringManager(
                store = createKeyringStore(prefs = FakeSharedPreferences()),
                isEndedAccountErased = true,
            )
                .endKeyringAccount(userId = USER_ID_1) { true }
        }
        val account = requireNotNull(MULTI_USER_STATE.accounts[USER_ID_1])
        val sameAddress = MULTI_USER_STATE.copy(
            accounts = mapOf(USER_ID_1 to account, USER_ID_2 to account),
        )
        end(MULTI_USER_STATE, rememberedEmail = "somebody@example.com")
        end(MULTI_USER_STATE, rememberedEmail = null)
        end(sameAddress, rememberedEmail = account.profile.email)
        verify(exactly = 0) { authDiskSource.rememberedEmailAddress = any() }

        end(MULTI_USER_STATE, rememberedEmail = account.profile.email.uppercase())
        verify(exactly = 1) { authDiskSource.rememberedEmailAddress = null }

        // The app stopped right after the record of the end: the next start does the same.
        val store = createKeyringStore(prefs = FakeSharedPreferences())
        store.recordSignOut(USER_ID_1, isEnded = true)
        createKeyringManager(store = store)
        verify(exactly = 2) { authDiskSource.rememberedEmailAddress = null }

        // The user's own sign-out keeps the address.
        createKeyringManager(store = createKeyringStore(prefs = FakeSharedPreferences()))
            .logout(userId = USER_ID_1, reason = LogoutReason.Click(source = "test"))
        verify(exactly = 2) { authDiskSource.rememberedEmailAddress = null }
    }

    private fun assertPausedOnly(store: VaultKeyringAccountStore) {
        assertEquals(
            VaultKeyringAccountStore.AccessPause.REFUSED,
            store.accessPause(USER_ID_1),
        )
        assertFalse(store.isSignOutPending(USER_ID_1))
        assertNull(store.takeEndedNotice())
        coVerify(exactly = 0) {
            vaultKeyringFlowManager.wipeForTier1(any())
            vaultKeyringFlowManager.wipeRemainingAccountData(any())
            vaultDiskSource.deleteVaultData(any())
            authDiskSource.clearData(any())
            authDiskSource.userState = any()
            settingsDiskSource.clearData(any())
        }
    }

    private fun createKeyringManager(
        store: VaultKeyringAccountStore,
        isEndedAccountErased: Boolean = false,
        scheduleDeletion: (isNew: Boolean) -> Unit = {},
        deleteEndedAccountData: suspend (String) -> Boolean = { true },
        gate: VaultKeyringLifecycleGate = VaultKeyringLifecycleGate(),
        authDiskSource: AuthDiskSource = this.authDiskSource,
    ): UserLogoutManagerImpl = UserLogoutManagerImpl(
        authDiskSource = authDiskSource,
        generatorDiskSource = generatorDiskSource,
        passwordHistoryDiskSource = passwordHistoryDiskSource,
        pushDiskSource = pushDiskSource,
        settingsDiskSource = settingsDiskSource,
        toastManager = toastManager,
        vaultDiskSource = vaultDiskSource,
        vaultSdkSource = vaultSdkSource,
        dispatcherManager = FakeDispatcherManager(),
        credentialExchangeRegistryManager = credentialExchangeRegistryManager,
        userNotificationPolicyManager = userNotificationPolicyManager,
        vaultKeyringFlowManager = vaultKeyringFlowManager,
        vaultKeyringAccountStore = store,
        lifecycleGate = gate,
        isEndedAccountErased = isEndedAccountErased,
        scheduleDeletion = scheduleDeletion,
        deleteEndedAccountData = deleteEndedAccountData,
    )

    @Test
    fun `ordinary account logout does not enter keyring cleanup even when keyring commit fails`() {
        val pendingWipeDir = java.nio.file.Files.createTempDirectory("ord-logout-wipes").toFile()
        try {
            val failingEditor = mockk<android.content.SharedPreferences.Editor>(relaxed = true) {
                every { commit() } returns false
            }
            val failingPrefs = mockk<android.content.SharedPreferences>(relaxed = true) {
                every { edit() } returns failingEditor
                every { contains(any()) } returns false
                every { getString(any(), any()) } returns null
                every { getInt(any(), any()) } returns 0
                every { all } returns emptyMap<String, Any?>()
            }
            val keyringStore = VaultKeyringAccountStore(
                prefs = failingPrefs,
                packageName = "org.kysecurity.vault",
                pendingWipeDir = pendingWipeDir,
            )
            val userKeyStore = mockk<VaultUserKeyStore>(relaxed = true) {
                every { hasCachedRecordForAccount(USER_ID_1) } returns false
                every { inspectOwnershipForAccount(USER_ID_1) } returns
                    VaultUserKeyStore.CacheOwnershipState.NONE
            }
            val flowManager = mockk<VaultKeyringFlowManager>(relaxed = true)
            every { authDiskSource.userState } returns SINGLE_USER_STATE_1
            every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns false
            every { authDiskSource.storeKeyringAccountProvenance(USER_ID_1, any()) } returns false

            val manager = UserLogoutManagerImpl(
                lifecycleGate = VaultKeyringLifecycleGate(),
                authDiskSource = authDiskSource,
                generatorDiskSource = generatorDiskSource,
                passwordHistoryDiskSource = passwordHistoryDiskSource,
                pushDiskSource = pushDiskSource,
                settingsDiskSource = settingsDiskSource,
                toastManager = toastManager,
                vaultDiskSource = vaultDiskSource,
                vaultSdkSource = vaultSdkSource,
                dispatcherManager = FakeDispatcherManager(),
                credentialExchangeRegistryManager = credentialExchangeRegistryManager,
                userNotificationPolicyManager = userNotificationPolicyManager,
                vaultKeyringFlowManager = flowManager,
                vaultKeyringAccountStore = keyringStore,
                vaultUserKeyStore = userKeyStore,
            )

            manager.logout(userId = USER_ID_1, reason = LogoutReason.Click("test"))

            verify(exactly = 0) { flowManager.wipeForTier1(any()) }
            verify(exactly = 0) {
                authDiskSource.storeKeyringAccountProvenance(USER_ID_1, any())
            }
            assertFalse(keyringStore.isKeyringAccount(USER_ID_1))
            assertFalse(keyringStore.isWipePending(USER_ID_1))
            assertTrue(pendingWipeDir.listFiles().orEmpty().isEmpty())

            // Simulated restart with a fresh store instance still sees the account as ordinary.
            val restartedStore = VaultKeyringAccountStore(
                prefs = failingPrefs,
                packageName = "org.kysecurity.vault",
                pendingWipeDir = pendingWipeDir,
            )
            assertFalse(restartedStore.isKeyringAccount(USER_ID_1))
            assertFalse(restartedStore.isWipePending(USER_ID_1))
        } finally {
            pendingWipeDir.deleteRecursively()
        }
    }

    @Test
    fun `softLogout preserves keyring provenance and failed tier1 wipe reasserts provenance`() {
        every { authDiskSource.userState } returns SINGLE_USER_STATE_1
        every { authDiskSource.hasKeyringAccountProvenance(USER_ID_1) } returns true
        every { vaultKeyringFlowManager.wipeForTier1(USER_ID_1) } returns false
        setupSoftLogoutStubs(userId = USER_ID_1)
        every { settingsDiskSource.getShouldShowPlanBadge(userId = USER_ID_1) } returns false

        userLogoutManager.softLogout(userId = USER_ID_1, reason = LogoutReason.Timeout)
        verify(exactly = 1) {
            authDiskSource.storeKeyringAccountProvenance(userId = USER_ID_1, isKeyring = true)
        }

        userLogoutManager.logout(userId = USER_ID_1, reason = LogoutReason.Click("test"))
        verify(exactly = 2) {
            authDiskSource.storeKeyringAccountProvenance(userId = USER_ID_1, isKeyring = true)
        }
    }

    @Test
    @Suppress("MaxLineLength")
    fun `old logout async deletion does not wipe vault data after subsequent keyring registration of same UUID`() =
        kotlinx.coroutines.test.runTest {
            val keyringPrefs =
                com.bitwarden.data.datasource.disk.base.FakeSharedPreferences()
            val keyringStore = VaultKeyringAccountStore(
                prefs = keyringPrefs,
                packageName = "org.kysecurity.vault",
            )
            val pausedDispatcher = kotlinx.coroutines.test.StandardTestDispatcher(testScheduler)
            val baseDispatchers = FakeDispatcherManager()
            val queuedDispatcherManager = mockk<com.bitwarden.core.data.manager.dispatcher.DispatcherManager> {
                every { unconfined } returns pausedDispatcher
                every { io } returns pausedDispatcher
                every { main } returns baseDispatchers.main
                every { default } returns pausedDispatcher
            }
            val localVaultDiskSource = mockk<VaultDiskSource>(relaxed = true)
            val localPasswordHistoryDiskSource = mockk<PasswordHistoryDiskSource>(relaxed = true)
            var currentUserState: UserStateJson? = SINGLE_USER_STATE_1
            val localAuthDiskSource = mockk<AuthDiskSource>(relaxed = true) {
                every { userState } answers { currentUserState }
                every { userState = any() } answers { currentUserState = firstArg() }
            }
            val guardedLogoutManager = UserLogoutManagerImpl(
                lifecycleGate = VaultKeyringLifecycleGate(),
                authDiskSource = localAuthDiskSource,
                generatorDiskSource = generatorDiskSource,
                passwordHistoryDiskSource = localPasswordHistoryDiskSource,
                pushDiskSource = pushDiskSource,
                settingsDiskSource = settingsDiskSource,
                toastManager = toastManager,
                vaultDiskSource = localVaultDiskSource,
                vaultSdkSource = vaultSdkSource,
                dispatcherManager = queuedDispatcherManager,
                credentialExchangeRegistryManager = credentialExchangeRegistryManager,
                userNotificationPolicyManager = userNotificationPolicyManager,
                vaultKeyringFlowManager = vaultKeyringFlowManager,
                vaultKeyringAccountStore = keyringStore,
            )

            // 1. User logs out of USER_ID_1 -> async deletion coroutine is queued on pausedDispatcher.
            guardedLogoutManager.logout(userId = USER_ID_1, reason = LogoutReason.Click("test"))

            // 2. Before the queued logout deletion runs, USER_ID_1 is re-registered via Krotri.
            keyringStore.advanceRegistrationEpoch(USER_ID_1.uppercase())
            keyringStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID_1,
                    issuer = "https://id.krotri.app",
                    orgId = "org-1",
                    kyUserId = "ky-1",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            currentUserState = SINGLE_USER_STATE_1

            // 3. Now let the old logout coroutine execute -> it must NOT wipe vault data or history.
            testScheduler.advanceUntilIdle()
            coVerify(exactly = 0) { localVaultDiskSource.deleteVaultData(userId = any()) }
            coVerify(exactly = 0) {
                localPasswordHistoryDiskSource.clearPasswordHistories(userId = any())
            }
        }

    private fun setupSoftLogoutStubs(userId: String) {
        every { settingsDiskSource.getVaultTimeoutInMinutes(userId = userId) } returns 360
        every {
            settingsDiskSource.getVaultTimeoutAction(userId = userId)
        } returns VaultTimeoutAction.LOGOUT
        every { authDiskSource.getEncryptedPin(userId = userId) } returns "encryptedPin"
        every {
            authDiskSource.getPinProtectedUserKey(userId = userId)
        } returns "pinProtectedUserKey"
        every {
            authDiskSource.getEphemeralPinProtectedUserKeyEnvelope(userId = userId)
        } returns "pinProtectedUserKeyEnvelope"
        every {
            authDiskSource.getPersistentPinProtectedUserKeyEnvelope(userId = userId)
        } returns "pinProtectedUserKeyEnvelope"
        every { authDiskSource.getPinLength(userId = userId) } returns 4
        every { authDiskSource.storeEncryptedPin(userId = userId, encryptedPin = any()) } just runs
        every { authDiskSource.storePinLength(userId = userId, pinLength = any()) } just runs
        every {
            authDiskSource.storePinProtectedUserKey(userId = userId, pinProtectedUserKey = any())
        } just runs
        every {
            authDiskSource.storeEphemeralPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = any(),
            )
        } just runs
        every {
            authDiskSource.storePersistentPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = any(),
            )
        } just runs
    }

    private fun assertDataCleared(userId: String) {
        verify { vaultSdkSource.clearCrypto(userId = userId) }
        verify { authDiskSource.clearData(userId = userId) }
        verify { generatorDiskSource.clearData(userId = userId) }
        verify { pushDiskSource.clearData(userId = userId) }
        verify { settingsDiskSource.clearData(userId = userId) }
        coVerify { passwordHistoryDiskSource.clearPasswordHistories(userId = userId) }
        coVerify {
            vaultDiskSource.deleteVaultData(userId = userId)
        }
    }
}

private val DISMISSAL_REVISION_DATE: Instant = Instant.parse("2024-09-13T01:00:00.00Z")
private const val EMAIL_2 = "test2@bitwarden.com"
private const val ACCESS_TOKEN = "accessToken"
private const val ACCESS_TOKEN_2 = "accessToken2"
private const val REFRESH_TOKEN = "refreshToken"
private const val USER_ID_1 = "2a135b23-e1fb-42c9-bec3-573857bc8181"
private const val USER_ID_2 = "b9d32ec0-6497-4582-9798-b350f53bfa02"
private val ACCOUNT_1 = AccountJson(
    profile = AccountJson.Profile(
        userId = USER_ID_1,
        email = "test@bitwarden.com",
        isEmailVerified = true,
        name = "Bitwarden Tester",
        hasPremiumPersonally = false,
        hasPremiumFromOrganization = null,
        stamp = null,
        organizationId = null,
        avatarColorHex = null,
        forcePasswordResetReason = null,
        kdfType = KdfTypeJson.ARGON2_ID,
        kdfIterations = 600000,
        kdfMemory = 16,
        kdfParallelism = 4,
        userDecryptionOptions = null,
        isTwoFactorEnabled = false,
        creationDate = Instant.parse("2024-09-13T01:00:00.00Z"),
    ),
    tokens = AccountTokensJson(
        accessToken = ACCESS_TOKEN,
        refreshToken = REFRESH_TOKEN,
    ),
    settings = AccountJson.Settings(
        environmentUrlData = null,
    ),
)
private val ACCOUNT_2 = AccountJson(
    profile = AccountJson.Profile(
        userId = USER_ID_2,
        email = EMAIL_2,
        isEmailVerified = true,
        name = "Bitwarden Tester 2",
        hasPremiumPersonally = false,
        hasPremiumFromOrganization = null,
        stamp = null,
        organizationId = null,
        avatarColorHex = null,
        forcePasswordResetReason = null,
        kdfType = KdfTypeJson.PBKDF2_SHA256,
        kdfIterations = 400000,
        kdfMemory = null,
        kdfParallelism = null,
        userDecryptionOptions = null,
        isTwoFactorEnabled = false,
        creationDate = Instant.parse("2024-09-13T01:00:00.00Z"),
    ),
    tokens = AccountTokensJson(
        accessToken = ACCESS_TOKEN_2,
        refreshToken = "refreshToken",
    ),
    settings = AccountJson.Settings(
        environmentUrlData = null,
    ),
)
private val SINGLE_USER_STATE_1 = UserStateJson(
    activeUserId = USER_ID_1,
    accounts = mapOf(
        USER_ID_1 to ACCOUNT_1,
    ),
)
private val SINGLE_USER_STATE_2 = UserStateJson(
    activeUserId = USER_ID_2,
    accounts = mapOf(
        USER_ID_2 to ACCOUNT_2,
    ),
)
private val MULTI_USER_STATE = UserStateJson(
    activeUserId = USER_ID_1,
    accounts = mapOf(
        USER_ID_1 to ACCOUNT_1,
        USER_ID_2 to ACCOUNT_2,
    ),
)

private val ACCOUNT_TOKENS_1 = AccountTokensJson(
    accessToken = "accessToken",
    refreshToken = "refreshToken",
)
