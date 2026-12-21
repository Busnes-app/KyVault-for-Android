package com.x8bit.bitwarden.data.auth.manager

import app.cash.turbine.test
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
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
import io.mockk.every
import io.mockk.mockk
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
    fun `getVaultUnlockType refuses PIN for keyring accounts and saving metadata clears PIN material`() =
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
            val accountStore = VaultKeyringAccountStore(
                prefs = prefs,
                packageName = "org.kysecurity.vault",
                authDiskSource = fakeAuthDiskSource,
            )
            val keyringUserStateManager = UserStateManagerImpl(
                authDiskSource = fakeAuthDiskSource,
                firstTimeActionManager = firstTimeActionManager,
                vaultLockManager = vaultLockManager,
                dispatcherManager = dispatcherManager,
                policyManager = policyManager,
                vaultKeyringAccountStore = accountStore,
            )

            // Seed PIN material for both accounts before keyring metadata is saved for USER_ID_1.
            fakeAuthDiskSource.apply {
                storeEncryptedPin(userId = USER_ID_1, encryptedPin = "enc-pin-1")
                storePinLength(userId = USER_ID_1, pinLength = 6)
                @Suppress("DEPRECATION")
                storePinProtectedUserKey(userId = USER_ID_1, pinProtectedUserKey = "legacy-pin-1")
                storeEphemeralPinProtectedUserKeyEnvelope(
                    userId = USER_ID_1,
                    pinProtectedUserKeyEnvelope = "ephemeral-env-1",
                )
                storePersistentPinProtectedUserKeyEnvelope(
                    userId = USER_ID_1,
                    pinProtectedUserKeyEnvelope = "persistent-env-1",
                )
                storePersistentPinProtectedUserKeyEnvelope(
                    userId = USER_ID_2,
                    pinProtectedUserKeyEnvelope = "persistent-env-2",
                )
                userState = MULTI_USER_STATE
            }

            keyringUserStateManager.userStateFlow.test {
                val beforeKeyring = awaitItem()!!
                assertEquals(VaultUnlockType.PIN, beforeKeyring.activeAccount.vaultUnlockType)

                // Saving keyring metadata clears USER_ID_1 PIN material and leaves USER_ID_2 intact.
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
                assertNull(fakeAuthDiskSource.getEncryptedPin(userId = USER_ID_1))
                assertNull(fakeAuthDiskSource.getPinLength(userId = USER_ID_1))
                @Suppress("DEPRECATION")
                assertNull(fakeAuthDiskSource.getPinProtectedUserKey(userId = USER_ID_1))
                assertNull(fakeAuthDiskSource.getEphemeralPinProtectedUserKeyEnvelope(userId = USER_ID_1))
                assertNull(fakeAuthDiskSource.getPersistentPinProtectedUserKeyEnvelope(userId = USER_ID_1))
                assertEquals(
                    "persistent-env-2",
                    fakeAuthDiskSource.getPersistentPinProtectedUserKeyEnvelope(userId = USER_ID_2),
                )

                val afterSave = awaitItem()!!
                assertEquals(VaultUnlockType.MASTER_PASSWORD, afterSave.activeAccount.vaultUnlockType)
                assertEquals(
                    VaultUnlockType.PIN,
                    afterSave.accounts.first { it.userId == USER_ID_2 }.vaultUnlockType,
                )

                // Even if stale PIN material is later re-introduced on disk for USER_ID_1,
                // getVaultUnlockType still refuses VaultUnlockType.PIN for the keyring account.
                fakeAuthDiskSource.storePersistentPinProtectedUserKeyEnvelope(
                    userId = USER_ID_1,
                    pinProtectedUserKeyEnvelope = "stale-pin-env-1",
                )
                // Force a state emission via vaultUnlockDataStateFlow.
                mutableVaultUnlockDataStateFlow.value = emptyList()
                val withStalePin = awaitItem()!!
                assertEquals(
                    VaultUnlockType.MASTER_PASSWORD,
                    withStalePin.activeAccount.vaultUnlockType,
                )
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
