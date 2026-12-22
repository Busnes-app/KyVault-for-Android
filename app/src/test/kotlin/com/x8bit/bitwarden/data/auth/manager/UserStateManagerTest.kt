package com.x8bit.bitwarden.data.auth.manager

import app.cash.turbine.test
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.data.datasource.disk.base.FakeSharedPreferences
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.network.model.GetTokenResponseJson
import com.bitwarden.network.model.KdfTypeJson
import com.bitwarden.network.model.UserDecryptionOptionsJson
import com.bitwarden.network.model.createMockOrganizationNetwork
import com.bitwarden.policies.PolicyType
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.auth.repository.model.UserKeyConnectorState
import com.x8bit.bitwarden.data.auth.repository.model.UserOrganizations
import com.x8bit.bitwarden.data.auth.repository.model.VaultUnlockType
import com.x8bit.bitwarden.data.auth.repository.util.toOrganizations
import com.x8bit.bitwarden.data.auth.repository.util.toUserState
import com.x8bit.bitwarden.data.platform.manager.FirstTimeActionManager
import com.x8bit.bitwarden.data.platform.manager.PolicyManager
import com.x8bit.bitwarden.data.platform.manager.model.FirstTimeState
import com.x8bit.bitwarden.data.vault.datasource.sdk.model.createMockSdkPolicy
import com.x8bit.bitwarden.data.vault.manager.VaultLockManager
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockData
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyStore
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import io.mockk.mockkStatic
import io.mockk.unmockkStatic
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertNull
import java.time.Instant

class UserStateManagerTest {

    private val fakeAuthDiskSource = FakeAuthDiskSource()
    private val firstTimeActionManager = mockk<FirstTimeActionManager> {
        every { currentOrDefaultUserFirstTimeState } returns FIRST_TIME_STATE
        every { firstTimeStateFlow } returns MutableStateFlow(FIRST_TIME_STATE)
    }
    private val mutableVaultUnlockDataStateFlow = MutableStateFlow(VAULT_UNLOCK_DATA)
    private val mutableIsActiveUserUnlockingFlow = MutableStateFlow(false)
    private val vaultLockManager: VaultLockManager = mockk {
        every { vaultUnlockDataStateFlow } returns mutableVaultUnlockDataStateFlow
        every { isActiveUserUnlockingFlow } returns mutableIsActiveUserUnlockingFlow
    }
    private val dispatcherManager: DispatcherManager = FakeDispatcherManager()
    private val policyManager: PolicyManager = mockk {
        every { getUserPolicies(any(), any()) } returns emptyList()
    }

    private val userStateManager: UserStateManager = UserStateManagerImpl(
        authDiskSource = fakeAuthDiskSource,
        firstTimeActionManager = firstTimeActionManager,
        vaultLockManager = vaultLockManager,
        dispatcherManager = dispatcherManager,
        policyManager = policyManager,
    )

    @BeforeEach
    fun setup() {
        mockkStatic(GetTokenResponseJson.Success::toUserState)
    }

    @AfterEach
    fun tearDown() {
        unmockkStatic(GetTokenResponseJson.Success::toUserState)
    }

    @Test
    fun `userStateFlow should update according to changes in its underlying data sources`() =
        runTest {
            fakeAuthDiskSource.userState = null
            userStateManager.userStateFlow.test {
                assertNull(awaitItem())

                mutableVaultUnlockDataStateFlow.value = VAULT_UNLOCK_DATA
                fakeAuthDiskSource.userState = SINGLE_USER_STATE_1
                assertEquals(
                    SINGLE_USER_STATE_1.toUserState(
                        vaultState = VAULT_UNLOCK_DATA,
                        userAccountTokens = emptyList(),
                        userOrganizationsList = emptyList(),
                        userIsUsingKeyConnectorList = emptyList(),
                        hasPendingAccountAddition = false,
                        onboardingStatus = null,
                        isBiometricsEnabledProvider = { false },
                        vaultUnlockTypeProvider = { VaultUnlockType.MASTER_PASSWORD },
                        isDeviceTrustedProvider = { false },
                        firstTimeState = FIRST_TIME_STATE,
                        getUserPolicies = { _, _ -> emptyList() },
                    ),
                    awaitItem(),
                )

                fakeAuthDiskSource.apply {
                    storePersistentPinProtectedUserKeyEnvelope(
                        userId = USER_ID_1,
                        pinProtectedUserKeyEnvelope = "pinProtectedUseKey",
                    )
                    storePersistentPinProtectedUserKeyEnvelope(
                        userId = USER_ID_2,
                        pinProtectedUserKeyEnvelope = "pinProtectedUseKey",
                    )
                    userState = MULTI_USER_STATE
                }
                assertEquals(
                    MULTI_USER_STATE.toUserState(
                        vaultState = VAULT_UNLOCK_DATA,
                        userAccountTokens = emptyList(),
                        userOrganizationsList = emptyList(),
                        userIsUsingKeyConnectorList = emptyList(),
                        hasPendingAccountAddition = false,
                        isBiometricsEnabledProvider = { false },
                        vaultUnlockTypeProvider = { VaultUnlockType.PIN },
                        isDeviceTrustedProvider = { false },
                        onboardingStatus = null,
                        firstTimeState = FIRST_TIME_STATE,
                        getUserPolicies = { _, _ -> emptyList() },
                    ),
                    awaitItem(),
                )

                val emptyVaultState = emptyList<VaultUnlockData>()
                mutableVaultUnlockDataStateFlow.value = emptyVaultState
                assertEquals(
                    MULTI_USER_STATE.toUserState(
                        vaultState = emptyVaultState,
                        userAccountTokens = emptyList(),
                        userOrganizationsList = emptyList(),
                        userIsUsingKeyConnectorList = emptyList(),
                        hasPendingAccountAddition = false,
                        isBiometricsEnabledProvider = { false },
                        vaultUnlockTypeProvider = { VaultUnlockType.PIN },
                        isDeviceTrustedProvider = { false },
                        onboardingStatus = null,
                        firstTimeState = FIRST_TIME_STATE,
                        getUserPolicies = { _, _ -> emptyList() },
                    ),
                    awaitItem(),
                )

                fakeAuthDiskSource.apply {
                    storePersistentPinProtectedUserKeyEnvelope(
                        userId = USER_ID_1,
                        pinProtectedUserKeyEnvelope = null,
                    )
                    storePersistentPinProtectedUserKeyEnvelope(
                        userId = USER_ID_2,
                        pinProtectedUserKeyEnvelope = null,
                    )
                    storeOrganizations(
                        userId = USER_ID_1,
                        organizations = ORGANIZATIONS,
                    )
                }
                assertEquals(
                    MULTI_USER_STATE.toUserState(
                        vaultState = emptyVaultState,
                        userAccountTokens = emptyList(),
                        userOrganizationsList = USER_ORGANIZATIONS,
                        userIsUsingKeyConnectorList = USER_SHOULD_USER_KEY_CONNECTOR,
                        hasPendingAccountAddition = false,
                        isBiometricsEnabledProvider = { false },
                        vaultUnlockTypeProvider = { VaultUnlockType.MASTER_PASSWORD },
                        isDeviceTrustedProvider = { false },
                        onboardingStatus = null,
                        firstTimeState = FIRST_TIME_STATE,
                        getUserPolicies = { _, _ -> emptyList() },
                    ),
                    awaitItem(),
                )
            }
        }

    @Test
    fun `clear Pending Account Deletion should unblock userState updates`() = runTest {
        val originalUserState = SINGLE_USER_STATE_1.toUserState(
            vaultState = VAULT_UNLOCK_DATA,
            userAccountTokens = emptyList(),
            userOrganizationsList = emptyList(),
            userIsUsingKeyConnectorList = emptyList(),
            hasPendingAccountAddition = false,
            isBiometricsEnabledProvider = { false },
            vaultUnlockTypeProvider = { VaultUnlockType.MASTER_PASSWORD },
            isDeviceTrustedProvider = { false },
            onboardingStatus = null,
            firstTimeState = FIRST_TIME_STATE,
            getUserPolicies = { _, _ -> emptyList() },
        )
        val finalUserState = SINGLE_USER_STATE_2.toUserState(
            vaultState = VAULT_UNLOCK_DATA,
            userAccountTokens = emptyList(),
            userOrganizationsList = emptyList(),
            userIsUsingKeyConnectorList = emptyList(),
            hasPendingAccountAddition = false,
            isBiometricsEnabledProvider = { false },
            vaultUnlockTypeProvider = { VaultUnlockType.MASTER_PASSWORD },
            isDeviceTrustedProvider = { false },
            onboardingStatus = null,
            firstTimeState = FIRST_TIME_STATE,
            getUserPolicies = { _, _ -> emptyList() },
        )
        fakeAuthDiskSource.userState = SINGLE_USER_STATE_1

        userStateManager.userStateFlow.test {
            assertEquals(originalUserState, awaitItem())

            // Set the pending deletion flag
            userStateManager.hasPendingAccountDeletion = true

            // Update the account. No changes are emitted because
            // the pending deletion blocks the update.
            fakeAuthDiskSource.userState = SINGLE_USER_STATE_2
            expectNoEvents()

            // Clearing the pending deletion allows the change to go through
            userStateManager.hasPendingAccountDeletion = false
            assertEquals(finalUserState, awaitItem())
        }
    }

    @Test
    fun `hasPendingAccountAdditionStateFlow updates when hasPendingAccountAddition changes`() =
        runTest {
            userStateManager.hasPendingAccountAdditionStateFlow.test {
                assertFalse(awaitItem())
                userStateManager.hasPendingAccountAddition = true
                assertTrue(awaitItem())
                userStateManager.hasPendingAccountAddition = false
                assertFalse(awaitItem())
            }
        }

    @Test
    fun `hasPendingAccountAddition updates when hasPendingAccountAddition changes`() {
        assertFalse(userStateManager.hasPendingAccountAddition)
        userStateManager.hasPendingAccountAddition = true
        assertTrue(userStateManager.hasPendingAccountAddition)
        userStateManager.hasPendingAccountAddition = false
        assertFalse(userStateManager.hasPendingAccountAddition)
    }

    @Test
    fun `hasPendingAccountDeletion updates when hasPendingAccountDeletion changes`() {
        assertFalse(userStateManager.hasPendingAccountDeletion)
        userStateManager.hasPendingAccountDeletion = true
        assertTrue(userStateManager.hasPendingAccountDeletion)
        userStateManager.hasPendingAccountDeletion = false
        assertFalse(userStateManager.hasPendingAccountDeletion)
    }

    @Test
    fun `userStateFlow should update isExportable when getUserPolicies returns policies`() =
        runTest {
            val policy = createMockSdkPolicy(
                id = "policyId",
                organizationId = "mockId-1",
                type = PolicyType.DISABLE_PERSONAL_VAULT_EXPORT,
                enabled = true,
            )
            every { policyManager.getUserPolicies(any(), any()) } returns listOf(policy)

            fakeAuthDiskSource.userState = SINGLE_USER_STATE_1

            val userState = SINGLE_USER_STATE_1.toUserState(
                vaultState = VAULT_UNLOCK_DATA,
                userAccountTokens = emptyList(),
                userOrganizationsList = emptyList(),
                userIsUsingKeyConnectorList = emptyList(),
                hasPendingAccountAddition = false,
                isBiometricsEnabledProvider = { false },
                vaultUnlockTypeProvider = { VaultUnlockType.MASTER_PASSWORD },
                isDeviceTrustedProvider = { false },
                onboardingStatus = null,
                firstTimeState = FIRST_TIME_STATE,
                getUserPolicies = { _, _ -> listOf(policy) },
            )

            // Assert
            userStateManager.userStateFlow.test {
                val actualItem = awaitItem()
                assertEquals(userState, actualItem)
            }
        }

    @Test
    fun `userStateFlow should re-emit when VaultKeyringAccountStore metadata is saved or cleared`() =
        runTest {
            val prefsMap = linkedMapOf<String, Any?>()
            val prefs = object : android.content.SharedPreferences {
                override fun getAll(): MutableMap<String, *> = prefsMap.toMutableMap()
                override fun getString(key: String?, defValue: String?): String? =
                    prefsMap[key] as? String ?: defValue
                override fun getStringSet(
                    key: String?,
                    defValues: MutableSet<String>?,
                ): MutableSet<String>? = defValues
                override fun getInt(key: String?, defValue: Int): Int =
                    prefsMap[key] as? Int ?: defValue
                override fun getLong(key: String?, defValue: Long): Long =
                    prefsMap[key] as? Long ?: defValue
                override fun getFloat(key: String?, defValue: Float): Float =
                    prefsMap[key] as? Float ?: defValue
                override fun getBoolean(key: String?, defValue: Boolean): Boolean =
                    prefsMap[key] as? Boolean ?: defValue
                override fun contains(key: String?): Boolean = prefsMap.containsKey(key)
                override fun registerOnSharedPreferenceChangeListener(
                    listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?,
                ) = Unit
                override fun unregisterOnSharedPreferenceChangeListener(
                    listener: android.content.SharedPreferences.OnSharedPreferenceChangeListener?,
                ) = Unit
                override fun edit(): android.content.SharedPreferences.Editor =
                    object : android.content.SharedPreferences.Editor {
                        private val pending = linkedMapOf<String, Any?>()
                        private var clearAll = false
                        override fun putString(key: String?, value: String?) = apply {
                            if (key != null) pending[key] = value
                        }
                        override fun putStringSet(key: String?, values: MutableSet<String>?) =
                            this
                        override fun putInt(key: String?, value: Int) = apply {
                            if (key != null) pending[key] = value
                        }
                        override fun putLong(key: String?, value: Long) = apply {
                            if (key != null) pending[key] = value
                        }
                        override fun putFloat(key: String?, value: Float) = apply {
                            if (key != null) pending[key] = value
                        }
                        override fun putBoolean(key: String?, value: Boolean) = apply {
                            if (key != null) pending[key] = value
                        }
                        override fun remove(key: String?) = apply {
                            if (key != null) pending[key] = null
                        }
                        override fun clear() = apply { clearAll = true }
                        override fun commit(): Boolean {
                            if (clearAll) prefsMap.clear()
                            pending.forEach { (k, v) ->
                                if (v == null) prefsMap.remove(k) else prefsMap[k] = v
                            }
                            return true
                        }
                        override fun apply() {
                            commit()
                        }
                    }
            }
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val keyringUserStateManager = UserStateManagerImpl(
                authDiskSource = fakeAuthDiskSource,
                firstTimeActionManager = firstTimeActionManager,
                vaultLockManager = vaultLockManager,
                dispatcherManager = dispatcherManager,
                policyManager = policyManager,
                vaultKeyringAccountStore = accountStore,
            )

            val noMasterPasswordAccount = ACCOUNT_1.copy(
                profile = PROFILE_1.copy(
                    userDecryptionOptions = UserDecryptionOptionsJson(
                        hasMasterPassword = false,
                        trustedDeviceUserDecryptionOptions = null,
                        keyConnectorUserDecryptionOptions = null,
                        masterPasswordUnlock = null,
                    ),
                ),
            )
            fakeAuthDiskSource.userState = UserStateJson(
                activeUserId = USER_ID_1,
                accounts = mapOf(USER_ID_1 to noMasterPasswordAccount),
            )

            keyringUserStateManager.userStateFlow.test {
                val initial = awaitItem()!!
                assertFalse(initial.activeAccount.hasKeyringWrap)
                assertTrue(initial.activeAccount.needsMasterPassword)

                accountStore.saveMetadata(
                    VaultKeyringAccountStore.KeyringAccountMetadata(
                        vaultUserUuid = USER_ID_1,
                        issuer = "https://id.krotri.app",
                        orgId = "org-1",
                        kyUserId = "ky-user-1",
                        keyVersion = 1,
                        hasMasterPassword = false,
                    ),
                )
                val afterSave = awaitItem()!!
                assertTrue(afterSave.activeAccount.hasKeyringWrap)
                assertFalse(afterSave.activeAccount.needsMasterPassword)

                accountStore.clearAccount(USER_ID_1)
                val afterClear = awaitItem()!!
                assertFalse(afterClear.activeAccount.hasKeyringWrap)
                assertTrue(afterClear.activeAccount.needsMasterPassword)
            }
        }
    @Test
    fun `keyring account reflects biometrics, refuses PIN unlock, and cleans orphaned kinds`() =
        runTest {
            val keyringPrefs = FakeSharedPreferences()
            val keyringStore = VaultKeyringAccountStore(
                prefs = keyringPrefs,
                packageName = "org.kysecurity.vault",
            ).apply {
                registerOrVerifyAccount(
                    VaultKeyringAccountStore.KeyringAccountMetadata(
                        vaultUserUuid = USER_ID_1,
                        issuer = "https://id.krotri.app",
                        orgId = "org-1",
                        kyUserId = "ky-1",
                        keyVersion = 1,
                        hasMasterPassword = false,
                    ),
                )
                // Orphaned kind record not present in userState should be removed on init.
                registerOrVerifyAccount(
                    VaultKeyringAccountStore.KeyringAccountMetadata(
                        vaultUserUuid = "orphan-uuid",
                        issuer = "https://id.krotri.app",
                        orgId = "org-1",
                        kyUserId = "ky-orphan",
                        keyVersion = 1,
                        hasMasterPassword = false,
                    ),
                )
            }
            val userKeyStoreChanges = MutableStateFlow(0L)
            var hasCachedKey = true
            val mockUserKeyStore = mockk<VaultUserKeyStore> {
                every { changesFlow } returns userKeyStoreChanges
                every {
                    hasCachedKeyFor(USER_ID_1, "https://id.krotri.app")
                } answers { hasCachedKey }
                every { hasCachedRecordForAccount(any()) } returns false
                every { inspectOwnershipForAccount(any()) } returns
                    VaultUserKeyStore.CacheOwnershipState.NONE
                every { wipeForAccount(any(), any()) } returns false
                every { wipeCorruptOrUnowned() } returns false
                every { wipeAll() } returns Unit
            }

            // Stale PIN exists on disk for USER_ID_1; keyring account must never select PIN unlock.
            fakeAuthDiskSource.userState = SINGLE_USER_STATE_1
            fakeAuthDiskSource.storeEncryptedPin(USER_ID_1, "stale-pin")
            fakeAuthDiskSource.storePersistentPinProtectedUserKeyEnvelope(USER_ID_1, "stale-env")

            val manager = UserStateManagerImpl(
                authDiskSource = fakeAuthDiskSource,
                firstTimeActionManager = firstTimeActionManager,
                vaultLockManager = vaultLockManager,
                dispatcherManager = dispatcherManager,
                policyManager = policyManager,
                vaultKeyringAccountStore = keyringStore,
                vaultUserKeyStore = mockUserKeyStore,
            )

            // Startup reconciliation removed orphan-uuid while keeping active USER_ID_1.
            assertFalse(keyringStore.isKeyringAccount("orphan-uuid"))
            assertTrue(keyringStore.isKeyringAccount(USER_ID_1))

            val activeAccount = manager.userStateFlow.value!!.activeAccount
            assertTrue(activeAccount.hasKeyringWrap)
            assertTrue(activeAccount.isBiometricsEnabled)
            assertEquals(VaultUnlockType.MASTER_PASSWORD, activeAccount.vaultUnlockType)

            // When cached keyring key is cleared, isBiometricsEnabled becomes false.
            hasCachedKey = false
            userKeyStoreChanges.value = 1L
            assertFalse(manager.userStateFlow.value!!.activeAccount.isBiometricsEnabled)

            // Missing kind record with owned cached keyring key fails closed and refuses PIN.
            keyringStore.clearAccount(USER_ID_1)
            every { mockUserKeyStore.hasCachedRecordForAccount(USER_ID_1) } returns true
            every { mockUserKeyStore.inspectOwnershipForAccount(USER_ID_1) } returns
                VaultUserKeyStore.CacheOwnershipState.OWNED_BY_USER
            userKeyStoreChanges.value = 2L
            val failClosedAccount = manager.userStateFlow.value!!.activeAccount
            assertTrue(failClosedAccount.hasKeyringWrap)
            assertFalse(failClosedAccount.isBiometricsEnabled)
            assertEquals(VaultUnlockType.MASTER_PASSWORD, failClosedAccount.vaultUnlockType)

            // Durable provenance with missing kind record fails closed even with no cache.
            every { mockUserKeyStore.hasCachedRecordForAccount(USER_ID_1) } returns false
            every { mockUserKeyStore.inspectOwnershipForAccount(USER_ID_1) } returns
                VaultUserKeyStore.CacheOwnershipState.NONE
            fakeAuthDiskSource.storeKeyringAccountProvenance(USER_ID_1, true)
            userKeyStoreChanges.value = 3L
            val provenanceFailClosed = manager.userStateFlow.value!!.activeAccount
            assertTrue(provenanceFailClosed.hasKeyringWrap)
            assertEquals(VaultUnlockType.MASTER_PASSWORD, provenanceFailClosed.vaultUnlockType)

            // Legacy has_wrap=true with missing kind record fails closed.
            fakeAuthDiskSource.storeKeyringAccountProvenance(USER_ID_1, false)
            keyringPrefs.edit().putBoolean("vault_kr_${USER_ID_1}_has_wrap", true).commit()
            userKeyStoreChanges.value = 4L
            val legacyWrapFailClosed = manager.userStateFlow.value!!.activeAccount
            assertTrue(legacyWrapFailClosed.hasKeyringWrap)
            assertFalse(keyringStore.hasValidKindRecord(USER_ID_1))
            assertEquals(VaultUnlockType.MASTER_PASSWORD, legacyWrapFailClosed.vaultUnlockType)
        }

    @Test
    fun `valid cached keyring account A does not block ordinary account B in UserStateManager`() =
        runTest {
            val keyringPrefs = FakeSharedPreferences()
            val keyringStore = VaultKeyringAccountStore(
                prefs = keyringPrefs,
                packageName = "org.kysecurity.vault",
            ).apply {
                registerOrVerifyAccount(
                    VaultKeyringAccountStore.KeyringAccountMetadata(
                        vaultUserUuid = USER_ID_1,
                        issuer = "https://id.krotri.app",
                        orgId = "org-1",
                        kyUserId = "ky-1",
                        keyVersion = 1,
                        hasMasterPassword = false,
                    ),
                )
            }
            val userKeyStoreChanges = MutableStateFlow(0L)
            val mockUserKeyStore = mockk<VaultUserKeyStore> {
                every { changesFlow } returns userKeyStoreChanges
                every { hasCachedKeyFor(USER_ID_1, "https://id.krotri.app") } returns true
                every { hasCachedRecordForAccount(USER_ID_1) } returns true
                every { hasCachedRecordForAccount(USER_ID_2) } returns false
                every { inspectOwnershipForAccount(USER_ID_1) } returns
                    VaultUserKeyStore.CacheOwnershipState.OWNED_BY_USER
                every { inspectOwnershipForAccount(USER_ID_2) } returns
                    VaultUserKeyStore.CacheOwnershipState.OWNED_BY_OTHER
            }
            fakeAuthDiskSource.userState = MULTI_USER_STATE.copy(activeUserId = USER_ID_2)
            fakeAuthDiskSource.storePersistentPinProtectedUserKeyEnvelope(USER_ID_2, "b-pin-env")

            val manager = UserStateManagerImpl(
                authDiskSource = fakeAuthDiskSource,
                firstTimeActionManager = firstTimeActionManager,
                vaultLockManager = vaultLockManager,
                dispatcherManager = dispatcherManager,
                policyManager = policyManager,
                vaultKeyringAccountStore = keyringStore,
                vaultUserKeyStore = mockUserKeyStore,
            )

            val activeB = manager.userStateFlow.value!!.activeAccount
            assertEquals(USER_ID_2, activeB.userId)
            assertFalse(activeB.hasKeyringWrap)
            assertEquals(VaultUnlockType.PIN, activeB.vaultUnlockType)
        }

    @Test
    fun `pending wipe retry on startup keeps provenance for active account and clears removed`() {
        fakeAuthDiskSource.userState = SINGLE_USER_STATE_1
        fakeAuthDiskSource.storeKeyringAccountProvenance(USER_ID_1, isKeyring = true)
        fakeAuthDiskSource.storeKeyringAccountProvenance(USER_ID_2, isKeyring = true)

        var failCommit = false
        val delegate = com.bitwarden.data.datasource.disk.base.FakeSharedPreferences()
        val controllablePrefs = object : android.content.SharedPreferences by delegate {
            override fun edit(): android.content.SharedPreferences.Editor {
                val realEditor = delegate.edit()
                return object : android.content.SharedPreferences.Editor by realEditor {
                    override fun commit(): Boolean = if (failCommit) false else realEditor.commit()
                }
            }
        }
        val markerDir = java.nio.file.Files.createTempDirectory("usm-wipe-test").toFile()
        try {
            val initialStore = VaultKeyringAccountStore(
                prefs = controllablePrefs,
                packageName = "org.kysecurity.vault",
                pendingWipeDir = markerDir,
            )
            initialStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID_1,
                    issuer = "https://id.krotri.app",
                    orgId = "org-1",
                    kyUserId = "ky-1",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            initialStore.registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID_2,
                    issuer = "https://id.krotri.app",
                    orgId = "org-1",
                    kyUserId = "ky-2",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            // Simulate failed clearAccount commits (USER_ID_1 still in userState, USER_ID_2 gone).
            failCommit = true
            assertFalse(initialStore.clearAccount(USER_ID_1))
            assertFalse(initialStore.clearAccount(USER_ID_2))
            failCommit = false

            // Simulate app restart with fresh store loading persisted wipe markers.
            val restartedStore = VaultKeyringAccountStore(
                prefs = controllablePrefs,
                packageName = "org.kysecurity.vault",
                pendingWipeDir = markerDir,
            )
            val manager = UserStateManagerImpl(
                authDiskSource = fakeAuthDiskSource,
                firstTimeActionManager = firstTimeActionManager,
                vaultLockManager = vaultLockManager,
                dispatcherManager = dispatcherManager,
                policyManager = policyManager,
                vaultKeyringAccountStore = restartedStore,
            )

            assertFalse(restartedStore.hasPendingWipes())
            // USER_ID_1 is still in userState: provenance MUST remain true (fail closed).
            assertTrue(fakeAuthDiskSource.hasKeyringAccountProvenance(USER_ID_1))
            assertTrue(manager.userStateFlow.value!!.activeAccount.hasKeyringWrap)
            // USER_ID_2 is no longer in userState: provenance IS cleared.
            assertFalse(fakeAuthDiskSource.hasKeyringAccountProvenance(USER_ID_2))
        } finally {
            markerDir.deleteRecursively()
        }
    }

    @Test
    fun `startup orphan reconciliation wipes cached user key and durable provenance for orphan`() {
        fakeAuthDiskSource.userState = SINGLE_USER_STATE_1
        fakeAuthDiskSource.storeKeyringAccountProvenance(USER_ID_2, isKeyring = true)
        val keyringStore = VaultKeyringAccountStore(
            prefs = com.bitwarden.data.datasource.disk.base.FakeSharedPreferences(),
            packageName = "org.kysecurity.vault",
        )
        keyringStore.registerOrVerifyAccount(
            VaultKeyringAccountStore.KeyringAccountMetadata(
                vaultUserUuid = USER_ID_2,
                issuer = "https://id.krotri.app",
                orgId = "org-1",
                kyUserId = "ky-2",
                keyVersion = 1,
                hasMasterPassword = false,
            ),
        )
        val mockUserKeyStore = mockk<VaultUserKeyStore>(relaxed = true)

        UserStateManagerImpl(
            authDiskSource = fakeAuthDiskSource,
            firstTimeActionManager = firstTimeActionManager,
            vaultLockManager = vaultLockManager,
            dispatcherManager = dispatcherManager,
            policyManager = policyManager,
            vaultKeyringAccountStore = keyringStore,
            vaultUserKeyStore = mockUserKeyStore,
        )

        assertFalse(keyringStore.isKeyringAccount(USER_ID_2))
        assertFalse(fakeAuthDiskSource.hasKeyringAccountProvenance(USER_ID_2))
        verify(exactly = 1) {
            mockUserKeyStore.wipeForAccount(vaultUserUuid = USER_ID_2, issuer = null)
        }
    }
}

private const val EMAIL_1 = "test@bitwarden.com"
private const val EMAIL_2 = "test2@bitwarden.com"
private const val USER_ID_1 = "2a135b23-e1fb-42c9-bec3-573857bc8181"
private const val USER_ID_2 = "b9d32ec0-6497-4582-9798-b350f53bfa02"

private val FIRST_TIME_STATE = FirstTimeState(
    showImportLoginsCard = true,
)

private val ORGANIZATIONS = listOf(createMockOrganizationNetwork(number = 0))
private val USER_ORGANIZATIONS = listOf(
    UserOrganizations(
        userId = USER_ID_1,
        organizations = ORGANIZATIONS.toOrganizations(),
    ),
)
private val USER_SHOULD_USER_KEY_CONNECTOR = listOf(
    UserKeyConnectorState(
        userId = USER_ID_1,
        isUsingKeyConnector = null,
    ),
)

private val VAULT_UNLOCK_DATA = listOf(
    VaultUnlockData(
        userId = USER_ID_1,
        status = VaultUnlockData.Status.UNLOCKED,
    ),
)

private val PROFILE_1 = AccountJson.Profile(
    userId = USER_ID_1,
    email = EMAIL_1,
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
)
private val ACCOUNT_1 = AccountJson(
    profile = PROFILE_1,
    settings = AccountJson.Settings(
        environmentUrlData = EnvironmentUrlDataJson.DEFAULT_US,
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
        isTwoFactorEnabled = true,
        creationDate = Instant.parse("2024-09-13T01:00:00.00Z"),
    ),
    settings = AccountJson.Settings(
        environmentUrlData = EnvironmentUrlDataJson.DEFAULT_EU,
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
