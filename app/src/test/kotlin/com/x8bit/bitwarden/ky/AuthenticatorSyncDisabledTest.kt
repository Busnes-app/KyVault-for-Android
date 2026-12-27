package com.x8bit.bitwarden.ky

import android.view.autofill.AutofillManager
import androidx.lifecycle.SavedStateHandle
import com.bitwarden.core.data.manager.BuildInfoManager
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.core.data.manager.model.FlagKey
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.manager.flightrecorder.FlightRecorderManager
import com.bitwarden.policies.PolicyType
import com.bitwarden.ui.platform.base.BaseViewModelTest
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSourceImpl
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.data.auth.repository.model.UserState
import com.x8bit.bitwarden.data.autofill.accessibility.manager.AccessibilityEnabledManager
import com.x8bit.bitwarden.data.autofill.manager.AutofillEnabledManager
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.legacy.LegacySecureStorageMigrator
import com.x8bit.bitwarden.data.platform.manager.FeatureFlagManager
import com.x8bit.bitwarden.data.platform.manager.FirstTimeActionManager
import com.x8bit.bitwarden.data.platform.manager.PolicyManager
import com.x8bit.bitwarden.data.platform.manager.model.FirstTimeState
import com.x8bit.bitwarden.data.platform.processor.AuthenticatorBridgeProcessorImpl
import com.x8bit.bitwarden.data.platform.repository.SettingsRepositoryImpl
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeoutAction
import com.x8bit.bitwarden.data.platform.repository.util.FakeEnvironmentRepository
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.data.vault.repository.VaultRepository
import com.x8bit.bitwarden.ky.keyring.RestartablePreferences
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringLifecycleGate
import com.x8bit.bitwarden.ui.platform.feature.settings.accountsecurity.AccountSecurityAction
import com.x8bit.bitwarden.ui.platform.feature.settings.accountsecurity.AccountSecurityViewModel
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class AuthenticatorSyncDisabledTest : BaseViewModelTest() {

    private val json = Json {
        ignoreUnknownKeys = true
        explicitNulls = false
    }

    @Test
    fun `merged release manifests disable AuthenticatorBridgeService and omit its permission`() {
        val repoRoot = locateRepoFile("gradle/libs.versions.toml").parentFile!!.parentFile!!
        val releaseVariants = listOf(
            "krotriPlayRelease",
            "krotriGithubRelease",
            "krotriFdroidRelease",
            "kyFdroidRelease",
        )
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }

        for (variant in releaseVariants) {
            val manifestFile = File(
                repoRoot,
                "app/build/intermediates/merged_manifest/$variant/" +
                    "process${variant.replaceFirstChar { it.uppercase() }}MainManifest/" +
                    "AndroidManifest.xml",
            )
            assertTrue(
                manifestFile.isFile,
                "Merged release manifest missing for $variant at ${manifestFile.path}",
            )

            val doc = factory.newDocumentBuilder().parse(manifestFile)
            doc.documentElement.normalize()

            val permissions = doc.getElementsByTagName("permission")
            for (i in 0 until permissions.length) {
                val perm = permissions.item(i) as Element
                val name = perm.getAttributeNS(ANDROID_NS, "name")
                val knownCerts = perm.getAttributeNS(ANDROID_NS, "knownCerts")
                assertFalse(
                    name.endsWith(".AUTHENTICATOR_BRIDGE_SERVICE"),
                    "Merged manifest for $variant must not declare $name",
                )
                assertFalse(
                    knownCerts.contains("known_authenticator_app_certs"),
                    "Merged manifest for $variant must not reference known_authenticator_app_certs",
                )
            }

            val services = doc.getElementsByTagName("service")
            var bridgeService: Element? = null
            for (i in 0 until services.length) {
                val service = services.item(i) as Element
                if (service.getAttributeNS(ANDROID_NS, "name") == BRIDGE_SERVICE_CLASS) {
                    bridgeService = service
                    break
                }
            }
            assertNotNull(
                bridgeService,
                "Expected $BRIDGE_SERVICE_CLASS declaration in $variant merged manifest",
            )
            assertEquals(
                "false",
                bridgeService!!.getAttributeNS(ANDROID_NS, "enabled"),
                "$BRIDGE_SERVICE_CLASS must have android:enabled=\"false\" in $variant",
            )
            assertEquals(
                "false",
                bridgeService.getAttributeNS(ANDROID_NS, "exported"),
                "$BRIDGE_SERVICE_CLASS must have android:exported=\"false\" in $variant",
            )
            assertEquals(
                "",
                bridgeService.getAttributeNS(ANDROID_NS, "permission"),
                "$BRIDGE_SERVICE_CLASS must not reference a removed permission in $variant",
            )
        }
    }

    @Test
    fun `known_authenticator_app_certs lists are empty in every build type`() {
        val repoRoot = locateRepoFile("gradle/libs.versions.toml").parentFile!!.parentFile!!
        val appSrcDir = File(repoRoot, "app/src")
        val factory = DocumentBuilderFactory.newInstance()
        val foundPaths = mutableSetOf<String>()

        appSrcDir
            .walkTopDown()
            .filter { it.isFile && it.extension == "xml" && it.parentFile?.name?.startsWith("values") == true }
            .forEach { xmlFile ->
                val doc = factory.newDocumentBuilder().parse(xmlFile)
                val arrays = doc.getElementsByTagName("string-array")
                for (i in 0 until arrays.length) {
                    val arrayEl = arrays.item(i) as Element
                    if (arrayEl.getAttribute("name") == "known_authenticator_app_certs") {
                        foundPaths.add(xmlFile.relativeTo(repoRoot).invariantSeparatorsPath)
                        val items = arrayEl.getElementsByTagName("item")
                        assertEquals(
                            0,
                            items.length,
                            "known_authenticator_app_certs in ${xmlFile.path} must be empty",
                        )
                    }
                }
            }

        assertEquals(
            setOf(
                "app/src/debug/res/values/manifest.xml",
                "app/src/release/res/values/manifest.xml",
                "app/src/staging/res/values/manifest.xml",
            ),
            foundPaths,
            "Expected known_authenticator_app_certs resource files across debug, release, staging",
        )
    }

    @Test
    fun `startup scrubs stored sync keys for every account without signing out or altering vault`() {
        val plainPrefs = RestartablePreferences()
        val keystorePrefs = RestartablePreferences()
        val legacyEncryptedPrefs = RestartablePreferences()

        val initialUserState = UserStateJson(
            activeUserId = USER_A,
            accounts = mapOf(
                USER_A to testAccount(USER_A, "a@example.com", "https://vault.krotri.app"),
                USER_B to testAccount(USER_B, "b@example.com", "https://vault.example.com"),
            ),
        )
        plainPrefs.edit()
            .putString("bwPreferencesStorage:state", json.encodeToString(initialUserState))
            .commit()

        // Simulate a phone where authenticator sync was previously enabled for multiple accounts
        // plus an orphaned account key and legacy pre-keystore entries.
        keystorePrefs.edit().apply {
            putString("authenticatorSyncSymmetric", "old-symmetric-key")
            putString("authenticatorSyncUnlock_$USER_A", "decrypted-account-key-a")
            putString("authenticatorSyncUnlock_$USER_B", "decrypted-account-key-b")
            putString("authenticatorSyncUnlock_$ORPHAN_USER", "decrypted-account-key-orphan")
            putString("accountTokens_$USER_A", """{"accessToken":"tok-a","refreshToken":"ref-a"}""")
            putString("accountTokens_$USER_B", """{"accessToken":"tok-b","refreshToken":"ref-b"}""")
            putString("accountCryptographicState_$USER_A", "crypto-state-a")
            putString("accountCryptographicState_$USER_B", "crypto-state-b")
            putString("userKeyBiometricUnlock_$USER_A", "bio-key-a")
        }.commit()

        legacyEncryptedPrefs.edit().apply {
            putString("bwSecureStorage:authenticatorSyncSymmetric", "legacy-symmetric-key")
            putString("bwSecureStorage:authenticatorSyncUnlock_$USER_A", "legacy-unlock-a")
            putString("bwSecureStorage:deviceKey_$USER_A", "keep-device-key-a")
        }.commit()

        val restartedPlain = plainPrefs.restarted()
        val restartedKeystore = keystorePrefs.restarted()
        val restartedLegacy = legacyEncryptedPrefs.restarted()
        val migrator = mockk<LegacySecureStorageMigrator>(relaxed = true)
        val accountStore = VaultKeyringAccountStore(
            prefs = RestartablePreferences(),
            packageName = "org.kysecurity.vault",
        )

        val authDiskSource = AuthDiskSourceImpl(
            encryptedSharedPreferences = restartedLegacy,
            keystoreEncryptedPreferences = restartedKeystore,
            sharedPreferences = restartedPlain,
            legacySecureStorageMigrator = migrator,
            json = json,
            vaultKeyringAccountStore = accountStore,
        )

        // All stored sync keys are scrubbed from memory and disk.
        assertNull(authDiskSource.authenticatorSyncSymmetricKey)
        assertNull(authDiskSource.getAuthenticatorSyncUnlockKey(USER_A))
        assertNull(authDiskSource.getAuthenticatorSyncUnlockKey(USER_B))
        assertNull(authDiskSource.getAuthenticatorSyncUnlockKey(ORPHAN_USER))

        val afterRestartKeystore = restartedKeystore.restarted()
        assertFalse(afterRestartKeystore.contains("authenticatorSyncSymmetric"))
        assertFalse(afterRestartKeystore.contains("authenticatorSyncUnlock_$USER_A"))
        assertFalse(afterRestartKeystore.contains("authenticatorSyncUnlock_$USER_B"))
        assertFalse(afterRestartKeystore.contains("authenticatorSyncUnlock_$ORPHAN_USER"))

        val afterRestartLegacy = restartedLegacy.restarted()
        assertFalse(afterRestartLegacy.contains("bwSecureStorage:authenticatorSyncSymmetric"))
        assertFalse(afterRestartLegacy.contains("bwSecureStorage:authenticatorSyncUnlock_$USER_A"))

        // Existing accounts, tokens, crypto state, and unrelated keys remain untouched.
        val userState = authDiskSource.userState
        assertNotNull(userState)
        assertEquals(USER_A, userState!!.activeUserId)
        assertEquals(setOf(USER_A, USER_B), userState.accounts.keys)
        assertEquals(
            """{"accessToken":"tok-a","refreshToken":"ref-a"}""",
            afterRestartKeystore.getString("accountTokens_$USER_A", null),
        )
        assertEquals(
            """{"accessToken":"tok-b","refreshToken":"ref-b"}""",
            afterRestartKeystore.getString("accountTokens_$USER_B", null),
        )
        assertEquals(
            "crypto-state-a",
            afterRestartKeystore.getString("accountCryptographicState_$USER_A", null),
        )
        assertEquals(
            "crypto-state-b",
            afterRestartKeystore.getString("accountCryptographicState_$USER_B", null),
        )
        assertEquals(
            "bio-key-a",
            afterRestartKeystore.getString("userKeyBiometricUnlock_$USER_A", null),
        )
        assertEquals(
            "keep-device-key-a",
            afterRestartKeystore.getString("deviceKey_$USER_A", null),
        )

        // Attempting to turn sync back on or write sync keys does nothing.
        authDiskSource.authenticatorSyncSymmetricKey = byteArrayOf(1, 2, 3, 4)
        authDiskSource.storeAuthenticatorSyncUnlockKey(USER_A, "new-decrypted-key")
        assertNull(authDiskSource.authenticatorSyncSymmetricKey)
        assertNull(authDiskSource.getAuthenticatorSyncUnlockKey(USER_A))

        val vaultSdkSource = mockk<VaultSdkSource>(relaxed = true)
        val settingsRepository = createSettingsRepository(
            authDiskSource = authDiskSource,
            vaultSdkSource = vaultSdkSource,
        )
        assertFalse(settingsRepository.isAuthenticatorSyncEnabled)
        settingsRepository.isAuthenticatorSyncEnabled = true
        assertFalse(settingsRepository.isAuthenticatorSyncEnabled)
        assertNull(authDiskSource.authenticatorSyncSymmetricKey)
        assertNull(authDiskSource.getAuthenticatorSyncUnlockKey(USER_A))
        coVerify(exactly = 0) { vaultSdkSource.getUserEncryptionKey(any()) }

        // Bridge processor never exposes a binder.
        val bridgeProcessor = AuthenticatorBridgeProcessorImpl(
            authenticatorBridgeRepository = mockk(relaxed = true),
            addTotpItemFromAuthenticatorManager = mockk(relaxed = true),
            dispatcherManager = FakeDispatcherManager(),
            context = mockk(relaxed = true),
        )
        assertNull(bridgeProcessor.binder)
    }

    @Test
    fun `AccountSecurityViewModel hides authenticator sync toggle and ignores toggle actions`() {
        val plainPrefs = RestartablePreferences()
        val keystorePrefs = RestartablePreferences()
        val legacyEncryptedPrefs = RestartablePreferences()
        val authDiskSource = AuthDiskSourceImpl(
            encryptedSharedPreferences = legacyEncryptedPrefs,
            keystoreEncryptedPreferences = keystorePrefs,
            sharedPreferences = plainPrefs,
            legacySecureStorageMigrator = mockk(relaxed = true),
            json = json,
            vaultKeyringAccountStore = VaultKeyringAccountStore(
                prefs = RestartablePreferences(),
                packageName = "org.kysecurity.vault",
            ),
        )
        val vaultSdkSource = mockk<VaultSdkSource>(relaxed = true)
        val settingsRepository = createSettingsRepository(
            authDiskSource = authDiskSource,
            vaultSdkSource = vaultSdkSource,
        )

        val account = mockk<UserState.Account>(relaxed = true) {
            every { userId } returns USER_A
            every { hasMasterPassword } returns true
            every { hasKeyringWrap } returns false
        }
        val userState = mockk<UserState>(relaxed = true) {
            every { activeUserId } returns USER_A
            every { activeAccount } returns account
        }
        val authRepository = mockk<AuthRepository>(relaxed = true) {
            every { userStateFlow } returns MutableStateFlow(userState)
            every { isBiometricIntegrityValid(userId = USER_A) } returns false
        }
        val featureFlagManager = mockk<FeatureFlagManager> {
            every { getFeatureFlag(FlagKey.ManageDevices) } returns false
            every { getFeatureFlagFlow(FlagKey.ManageDevices) } returns MutableStateFlow(false)
        }
        val firstTimeActionManager = mockk<FirstTimeActionManager> {
            every { firstTimeStateFlow } returns MutableStateFlow(FirstTimeState())
            every { storeShowUnlockSettingBadge(any()) } just runs
        }
        val policyManager = mockk<PolicyManager> {
            every {
                getActivePoliciesFlow(type = PolicyType.MAXIMUM_VAULT_TIMEOUT)
            } returns bufferedMutableSharedFlow()
            every {
                getActivePoliciesFlow(type = PolicyType.REMOVE_UNLOCK_WITH_PIN)
            } returns bufferedMutableSharedFlow()
        }

        val viewModel = AccountSecurityViewModel(
            authRepository = authRepository,
            vaultRepository = mockk<VaultRepository>(relaxed = true),
            settingsRepository = settingsRepository,
            environmentRepository = FakeEnvironmentRepository(),
            firstTimeActionManager = firstTimeActionManager,
            featureFlagManager = featureFlagManager,
            policyManager = policyManager,
            vaultKeyringSignInCoordinator = mockk(relaxed = true),
            savedStateHandle = SavedStateHandle(),
        )

        assertFalse(viewModel.stateFlow.value.shouldShowEnableAuthenticatorSync)
        assertFalse(viewModel.stateFlow.value.isAuthenticatorSyncChecked)

        viewModel.trySendAction(AccountSecurityAction.AuthenticatorSyncToggle(enabled = true))

        assertFalse(viewModel.stateFlow.value.shouldShowEnableAuthenticatorSync)
        assertFalse(viewModel.stateFlow.value.isAuthenticatorSyncChecked)
        assertFalse(settingsRepository.isAuthenticatorSyncEnabled)
        coVerify(exactly = 0) { vaultSdkSource.getUserEncryptionKey(any()) }
    }

    private fun createSettingsRepository(
        authDiskSource: AuthDiskSourceImpl,
        vaultSdkSource: VaultSdkSource,
    ): SettingsRepositoryImpl {
        val settingsDiskSource = mockk<SettingsDiskSource>(relaxed = true) {
            every { getVaultTimeoutInMinutes(any()) } returns 30
            every { getVaultTimeoutAction(any()) } returns VaultTimeoutAction.LOCK
        }
        val policyManager = mockk<PolicyManager>(relaxed = true) {
            every {
                getActivePoliciesFlow(type = PolicyType.MAXIMUM_VAULT_TIMEOUT)
            } returns MutableStateFlow(emptyList())
            every {
                getActivePolicies(type = PolicyType.MAXIMUM_VAULT_TIMEOUT)
            } returns emptyList()
        }
        return SettingsRepositoryImpl(
            autofillManager = mockk<AutofillManager>(relaxed = true),
            autofillEnabledManager = mockk<AutofillEnabledManager>(relaxed = true),
            authDiskSource = authDiskSource,
            buildInfoManager = mockk<BuildInfoManager>(relaxed = true),
            settingsDiskSource = settingsDiskSource,
            vaultSdkSource = vaultSdkSource,
            flightRecorderManager = mockk<FlightRecorderManager>(relaxed = true),
            accessibilityEnabledManager = mockk<AccessibilityEnabledManager>(relaxed = true),
            policyManager = policyManager,
            dispatcherManager = FakeDispatcherManager(),
            lifecycleGate = VaultKeyringLifecycleGate(),
        )
    }

    private fun testAccount(
        userId: String,
        email: String,
        baseUrl: String,
    ): AccountJson = AccountJson(
        profile = AccountJson.Profile(
            userId = userId,
            email = email,
            isEmailVerified = true,
            isTwoFactorEnabled = false,
            name = "User",
            stamp = null,
            organizationId = null,
            avatarColorHex = null,
            hasPremiumPersonally = null,
            hasPremiumFromOrganization = null,
            forcePasswordResetReason = null,
            kdfType = null,
            kdfIterations = null,
            kdfMemory = null,
            kdfParallelism = null,
            userDecryptionOptions = null,
            creationDate = null,
        ),
        settings = AccountJson.Settings(
            environmentUrlData = EnvironmentUrlDataJson(base = baseUrl),
        ),
    )

    private fun locateRepoFile(relativePath: String): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").canonicalFile
        while (dir != null) {
            val candidate = File(dir, relativePath)
            if (candidate.exists()) return candidate
            dir = dir.parentFile
        }
        error("Could not locate $relativePath from ${System.getProperty("user.dir")}")
    }

    private companion object {
        const val ANDROID_NS = "http://schemas.android.com/apk/res/android"
        const val BRIDGE_SERVICE_CLASS =
            "com.x8bit.bitwarden.data.platform.service.AuthenticatorBridgeService"
        const val USER_A = "11111111-1111-4111-8111-111111111111"
        const val USER_B = "22222222-2222-4222-8222-222222222222"
        const val ORPHAN_USER = "33333333-3333-4333-8333-333333333333"
    }
}
