package com.x8bit.bitwarden.ky.keyring

import android.content.SharedPreferences
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.network.model.KdfTypeJson
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.auth.manager.UserLogoutManagerImpl
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import com.x8bit.bitwarden.data.platform.datasource.disk.util.FakeSettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.BiometricsEncryptionManager
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager.FlowEvent
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager.UnlockWithKeyringOutcome
import io.mockk.coEvery
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.verify
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.InetSocketAddress
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Unit and integration tests for keyring account isolation, immutable kind persistence,
 * ordinary-account refusal, leftover credential cleanup, pending-logout synchronization,
 * anomaly recovery, durable wipe-pending markers, monotonic deadlines, and transport guards.
 */
@Suppress("LargeClass")
class VaultKeyringAccountIsolationTest {

    @TempDir
    lateinit var tempDir: File

    private val testOrgId = "11111111-1111-4111-8111-111111111111"
    private val testKyUserId = "22222222-2222-4222-8222-222222222222"
    private val testVaultUserUuid = "33333333-3333-4333-8333-333333333333"
    private val testKeyringVersion = "44444444-4444-4444-8444-444444444444"
    private val testIssuer = "https://id.krotri.app"

    @Test
    fun `immutable kind stays fixed while keyVersion advances and rejects downgrades`() {
        val prefs = ControllableSharedPreferences()
        val store = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")

        val v1 = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = testVaultUserUuid,
            issuer = testIssuer,
            orgId = testOrgId,
            kyUserId = testKyUserId,
            keyVersion = 1,
            hasMasterPassword = false,
        )
        store.registerOrVerifyAccount(v1)
        assertTrue(store.isKeyringAccount(testVaultUserUuid))
        assertTrue(store.hasValidKindRecord(testVaultUserUuid))
        assertFalse(store.isKeyringRecordCorrupted(testVaultUserUuid))
        assertEquals(1, store.getMetadata(testVaultUserUuid)?.keyVersion)

        // Forward keyVersion updates succeed while immutable identity stays intact.
        store.updateKeyVersion(testVaultUserUuid, 2)
        assertEquals(2, store.getMetadata(testVaultUserUuid)?.keyVersion)
        store.registerOrVerifyAccount(v1.copy(keyVersion = 3))
        assertEquals(3, store.getMetadata(testVaultUserUuid)?.keyVersion)

        // Downgrade is refused.
        val downgradeEx = assertThrows(VaultKeyringException::class.java) {
            store.updateKeyVersion(testVaultUserUuid, 2)
        }
        assertEquals(VaultKeyringErrorCode.DOWNGRADE_REFUSED, downgradeEx.code)
        assertEquals(3, store.getMetadata(testVaultUserUuid)?.keyVersion)

        // Identity changes (issuer, orgId, kyUserId) are refused.
        val diffIssuer = assertThrows(VaultKeyringException::class.java) {
            store.registerOrVerifyAccount(
                v1.copy(issuer = "https://id.staging.krotri.app", keyVersion = 4),
            )
        }
        assertEquals(VaultKeyringErrorCode.ACCOUNT_IDENTITY_MISMATCH, diffIssuer.code)

        val diffOrg = assertThrows(VaultKeyringException::class.java) {
            store.registerOrVerifyAccount(v1.copy(orgId = "other-org", keyVersion = 4))
        }
        assertEquals(VaultKeyringErrorCode.ACCOUNT_IDENTITY_MISMATCH, diffOrg.code)

        val diffUser = assertThrows(VaultKeyringException::class.java) {
            store.registerOrVerifyAccount(v1.copy(kyUserId = "other-ky-user", keyVersion = 4))
        }
        assertEquals(VaultKeyringErrorCode.ACCOUNT_IDENTITY_MISMATCH, diffUser.code)
        assertEquals(testIssuer, store.getAccountKind(testVaultUserUuid)?.issuer)
    }

    @Test
    fun `orphaned kinds clean on reconcile and legacy has_wrap without kind fails closed`() {
        val prefs = ControllableSharedPreferences()
        val store = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")

        val orphanUuid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        val activeUuid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val inFlightUuid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
        val meta = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = orphanUuid,
            issuer = testIssuer,
            orgId = testOrgId,
            kyUserId = testKyUserId,
            keyVersion = 1,
            hasMasterPassword = false,
        )
        store.registerOrVerifyAccount(meta)
        store.registerOrVerifyAccount(meta.copy(vaultUserUuid = activeUuid))
        store.registerOrVerifyAccount(meta.copy(vaultUserUuid = inFlightUuid))

        // While inFlightUuid holds the lock, reconcile skips it, drops orphan, keeps active.
        store.withAccountRegistrationLock(inFlightUuid) {
            val removed = store.reconcileOrphanedAccounts(activeAccountIds = setOf(activeUuid))
            assertEquals(setOf(orphanUuid), removed)
        }
        assertFalse(store.isKeyringAccount(orphanUuid))
        assertTrue(store.isKeyringAccount(activeUuid))
        assertTrue(store.isKeyringAccount(inFlightUuid))

        // Legacy has_wrap=true with missing kind record must NOT be accepted as valid kind.
        val legacyWrapUuid = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
        prefs.edit()
            .putBoolean("vault_kr_${legacyWrapUuid}_has_wrap", true)
            .putString("vault_kr_${legacyWrapUuid}_issuer", testIssuer)
            .putString("vault_kr_${legacyWrapUuid}_org_id", testOrgId)
            .putString("vault_kr_${legacyWrapUuid}_ky_user_id", testKyUserId)
            .putInt("vault_kr_${legacyWrapUuid}_key_version", 1)
            .commit()
        assertTrue(store.isKeyringAccount(legacyWrapUuid))
        assertTrue(store.isKeyringRecordCorrupted(legacyWrapUuid))
        assertFalse(store.hasValidKindRecord(legacyWrapUuid))
        assertNull(store.getAccountKind(legacyWrapUuid))
        assertNull(store.getMetadata(legacyWrapUuid))
    }

    @Test
    fun `clearAccount and clearAll persist durable wipe-pending marker on failed commit`() {
        val prefs = ControllableSharedPreferences()
        val markerDir = File(tempDir, "wipe-markers")
        val store = VaultKeyringAccountStore(prefs, "org.kysecurity.vault", markerDir)

        val metaA = VaultKeyringAccountStore.KeyringAccountMetadata(
            vaultUserUuid = "user-A",
            issuer = testIssuer,
            orgId = testOrgId,
            kyUserId = "ky-A",
            keyVersion = 1,
            hasMasterPassword = false,
        )
        val metaB = metaA.copy(vaultUserUuid = "user-B", kyUserId = "ky-B")
        store.registerOrVerifyAccount(metaA)
        store.registerOrVerifyAccount(metaB)

        // 1. Failing clearAccount returns false, does not emit cleared, writes durable marker.
        val revBefore = store.changesFlow.value
        prefs.failNextCommit.set(true)
        assertFalse(store.clearAccount("user-A"))
        assertEquals(revBefore, store.changesFlow.value)
        assertTrue(store.isWipePending("user-A"))
        assertTrue(store.isKeyringAccount("user-A"))
        assertFalse(store.hasValidKindRecord("user-A"))

        // Simulated restart with fresh store reading same markerDir still fails closed.
        val restartedStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault", markerDir)
        assertTrue(restartedStore.isWipePending("user-A"))
        assertTrue(restartedStore.isKeyringAccount("user-A"))
        assertThrows(VaultKeyringException::class.java) {
            restartedStore.registerOrVerifyAccount(metaA)
        }

        // Retry succeeds on restart, cleans metadata and removes durable marker.
        val wipedUsers = mutableListOf<String>()
        assertTrue(restartedStore.processPendingWipes(onUserWiped = { wipedUsers.add(it) }))
        assertEquals(listOf("user-A"), wipedUsers)
        assertFalse(restartedStore.isWipePending("user-A"))
        assertFalse(restartedStore.isKeyringAccount("user-A"))
        assertTrue(restartedStore.hasValidKindRecord("user-B"))

        // 2. Failing clearAll returns false, persists wipe-all marker, and finishes on restart.
        prefs.failNextCommit.set(true)
        assertFalse(restartedStore.clearAll())
        assertTrue(restartedStore.isWipePending("user-B"))
        assertTrue(restartedStore.isWipePending("any-other-user"))

        val restartedAll = VaultKeyringAccountStore(prefs, "org.kysecurity.vault", markerDir)
        assertTrue(restartedAll.hasPendingWipes())
        assertTrue(restartedAll.isKeyringAccount("user-B"))
        val allWipedCalled = AtomicBoolean(false)
        assertTrue(restartedAll.processPendingWipes(onAllWiped = { allWipedCalled.set(true) }))
        assertTrue(allWipedCalled.get())
        assertFalse(restartedAll.hasPendingWipes())
        assertFalse(restartedAll.isKeyringAccount("user-B"))
    }

    @Test
    fun `commit returning false aborts persistence without calling onAccountKindCommitted`() =
        runBlocking {
            val prefs = ControllableSharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                val flowManager = harness.createFlowManager(accountStore, userKeyStore)
                val epoch = harness.runStartAndCallback(flowManager)

                prefs.failNextCommit.set(true)
                val postCommitCalled = AtomicBoolean(false)
                val outcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch,
                    generateFirstOpenKeys = { error("not first open") },
                    onAccountKindCommitted = { _, _ -> postCommitCalled.set(true) },
                )

                assertTrue(outcome is UnlockWithKeyringOutcome.Failed)
                assertEquals(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    (outcome as UnlockWithKeyringOutcome.Failed).code,
                )
                assertFalse(
                    postCommitCalled.get(),
                    "Must not write account or tokens when commit() returns false",
                )
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))
            } finally {
                harness.stop()
            }
        }

    @Test
    fun `existing ordinary account refuses Krotri sign-in with exact message and no writes`() =
        runBlocking {
            val prefs = ControllableSharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val authDiskSource = FakeAuthDiskSource().apply {
                userState = createSingleAccountState(testVaultUserUuid)
                storeAccountTokens(
                    testVaultUserUuid,
                    AccountTokensJson("orig-access", "orig-refresh"),
                )
                storeEncryptedPin(testVaultUserUuid, "existing-pin")
                storeDeviceKey(testVaultUserUuid, "existing-device-key")
            }
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                val flowManager = harness.createFlowManager(
                    accountStore = accountStore,
                    userKeyStore = userKeyStore,
                    authDiskSource = authDiskSource,
                )
                val epoch = harness.runStartAndCallback(flowManager)
                val commitHookCalled = AtomicBoolean(false)
                val outcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch,
                    generateFirstOpenKeys = { error("not first open") },
                    onAccountKindCommitted = { _, _ -> commitHookCalled.set(true) },
                )

                assertTrue(outcome is UnlockWithKeyringOutcome.Failed)
                val failed = outcome as UnlockWithKeyringOutcome.Failed
                assertEquals(VaultKeyringErrorCode.EXISTING_ORDINARY_ACCOUNT, failed.code)
                assertEquals(
                    "This vault is already on this phone. Log out of it first, " +
                        "then sign in with Krotri.",
                    failed.message,
                )
                // Existing ordinary account must remain 100% untouched.
                assertFalse(commitHookCalled.get())
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))
                assertFalse(authDiskSource.hasKeyringAccountProvenance(testVaultUserUuid))
                assertFalse(userKeyStore.hasCachedRecord())
                assertNotNull(authDiskSource.userState?.accounts?.get(testVaultUserUuid))
                assertEquals("existing-pin", authDiskSource.getEncryptedPin(testVaultUserUuid))
                assertEquals(
                    "existing-device-key",
                    authDiskSource.getDeviceKey(testVaultUserUuid),
                )
                assertEquals(
                    "orig-access",
                    authDiskSource.getAccountTokens(testVaultUserUuid)?.accessToken,
                )
            } finally {
                harness.stop()
            }
        }

    @Test
    fun `fresh keyring registration scrubs leftover ordinary credentials and verifies cleanup`() =
        runBlocking {
            val prefs = ControllableSharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val authDiskSource = FakeAuthDiskSource().apply {
                // Simulate leftovers after an ordinary logout of the same UUID (no active account).
                storeDeviceKey(testVaultUserUuid, "leftover-device-key")
                storeShouldTrustDevice(testVaultUserUuid, true)
                storeEncryptedPin(testVaultUserUuid, "leftover-pin")
                storePinLength(testVaultUserUuid, 4)
                @Suppress("DEPRECATION")
                storePinProtectedUserKey(testVaultUserUuid, "leftover-legacy-pin")
                storeEphemeralPinProtectedUserKeyEnvelope(testVaultUserUuid, "leftover-eph")
                storePersistentPinProtectedUserKeyEnvelope(testVaultUserUuid, "leftover-per")
                storeUserAutoUnlockKey(testVaultUserUuid, "leftover-auto-unlock")
                storeUserBiometricUnlockKey(testVaultUserUuid, "leftover-bio-key")
                storeUserBiometricInitVector(testVaultUserUuid, byteArrayOf(1, 2, 3))
            }
            val settingsDiskSource = FakeSettingsDiskSource().apply {
                storeVaultTimeoutInMinutes(testVaultUserUuid, null)
            }
            val biometricsManager = mockk<BiometricsEncryptionManager> {
                every { clearBiometrics(testVaultUserUuid) } just runs
            }
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                val flowManager = harness.createFlowManager(
                    accountStore = accountStore,
                    userKeyStore = userKeyStore,
                    authDiskSource = authDiskSource,
                    settingsDiskSource = settingsDiskSource,
                    biometricsEncryptionManager = biometricsManager,
                )
                val epoch = harness.runStartAndCallback(flowManager)
                val outcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch,
                    generateFirstOpenKeys = { error("not first open") },
                )

                assertTrue(outcome is UnlockWithKeyringOutcome.Unlocked)
                (outcome as UnlockWithKeyringOutcome.Unlocked).verifiedKey.wipe()

                // Every leftover ordinary credential must be removed and verified gone.
                assertNull(authDiskSource.getDeviceKey(testVaultUserUuid))
                assertNull(authDiskSource.getShouldTrustDevice(testVaultUserUuid))
                assertNull(authDiskSource.getEncryptedPin(testVaultUserUuid))
                assertNull(authDiskSource.getPinLength(testVaultUserUuid))
                @Suppress("DEPRECATION")
                assertNull(authDiskSource.getPinProtectedUserKey(testVaultUserUuid))
                assertNull(
                    authDiskSource.getEphemeralPinProtectedUserKeyEnvelope(testVaultUserUuid),
                )
                assertNull(
                    authDiskSource.getPersistentPinProtectedUserKeyEnvelope(testVaultUserUuid),
                )
                assertNull(authDiskSource.getUserAutoUnlockKey(testVaultUserUuid))
                assertNull(authDiskSource.getUserBiometricUnlockKey(testVaultUserUuid))
                assertNull(authDiskSource.getUserBiometricInitVector(testVaultUserUuid))
                assertEquals(15, settingsDiskSource.getVaultTimeoutInMinutes(testVaultUserUuid))
                verify(exactly = 1) { biometricsManager.clearBiometrics(testVaultUserUuid) }
                assertTrue(accountStore.hasValidKindRecord(testVaultUserUuid))
                assertTrue(authDiskSource.hasKeyringAccountProvenance(testVaultUserUuid))

                // If leftover credential cannot be cleared, registration fails closed without kind.
                val stubbornDisk = mockk<AuthDiskSource>(relaxed = true) {
                    every { userState } returns null
                    every { hasKeyringAccountProvenance(any()) } returns false
                    every { getDeviceKey(testVaultUserUuid) } returns "stuck-device-key"
                }
                val prefs2 = ControllableSharedPreferences()
                val store2 = VaultKeyringAccountStore(prefs2, "org.kysecurity.vault")
                val fm2 = harness.createFlowManager(
                    accountStore = store2,
                    userKeyStore = userKeyStore,
                    authDiskSource = stubbornDisk,
                )
                val epoch2 = harness.runStartAndCallback(fm2)
                val failOutcome = fm2.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch2,
                    generateFirstOpenKeys = { error("not first open") },
                )
                assertEquals(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    (failOutcome as UnlockWithKeyringOutcome.Failed).code,
                )
                assertFalse(store2.isKeyringAccount(testVaultUserUuid))
            } finally {
                harness.stop()
            }
        }

    @Test
    fun `keyring registration awaits in-flight async logout deletion before committing kind`() =
        runBlocking {
            val prefs = ControllableSharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val authDiskSource = FakeAuthDiskSource().apply {
                userState = createSingleAccountState(testVaultUserUuid)
                storeDeviceKey(testVaultUserUuid, "retained-on-ordinary-logout")
            }
            val deleteStarted = CompletableDeferred<Unit>()
            val allowDeleteFinish = CompletableDeferred<Unit>()
            val vaultDiskSource = mockk<VaultDiskSource> {
                coEvery { deleteVaultData(testVaultUserUuid) } coAnswers {
                    deleteStarted.complete(Unit)
                    allowDeleteFinish.await()
                }
            }
            val logoutManager = UserLogoutManagerImpl(
                authDiskSource = authDiskSource,
                generatorDiskSource = mockk(relaxed = true),
                passwordHistoryDiskSource = mockk(relaxed = true),
                pushDiskSource = mockk(relaxed = true),
                settingsDiskSource = FakeSettingsDiskSource(),
                toastManager = mockk(relaxed = true),
                vaultDiskSource = vaultDiskSource,
                vaultSdkSource = mockk(relaxed = true),
                credentialExchangeRegistryManager = mockk(relaxed = true),
                userNotificationPolicyManager = mockk(relaxed = true),
                dispatcherManager = FakeDispatcherManager(),
                vaultKeyringFlowManager = null,
                vaultKeyringAccountStore = accountStore,
            )

            // Ordinary logout removes active account, retains DeviceKey, and starts async delete.
            logoutManager.logout(testVaultUserUuid, LogoutReason.Click("test"))
            deleteStarted.await()
            assertEquals(
                "retained-on-ordinary-logout",
                authDiskSource.getDeviceKey(testVaultUserUuid),
            )

            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                val flowManager = harness.createFlowManager(
                    accountStore = accountStore,
                    userKeyStore = userKeyStore,
                    authDiskSource = authDiskSource,
                    awaitPendingLogoutCleanup = { logoutManager.awaitPendingCleanup(it) },
                )
                val epoch = harness.runStartAndCallback(flowManager)
                val kindCommitted = AtomicBoolean(false)

                val completion = async {
                    flowManager.completeKeyringUnlock(
                        accessToken = mockJwtForSubject(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = epoch,
                        generateFirstOpenKeys = { error("not first open") },
                        onAccountKindCommitted = { _, _ -> kindCommitted.set(true) },
                    )
                }

                // Wait until registration has reached the pending-logout barrier.
                val enteredAwait = CompletableDeferred<Unit>()
                val gateJob = async {
                    logoutManager.awaitPendingCleanup(testVaultUserUuid)
                    enteredAwait.complete(Unit)
                }
                assertFalse(completion.isCompleted)
                assertFalse(kindCommitted.get())
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))

                // Release the async vault deletion; registration proceeds and scrubs DeviceKey.
                allowDeleteFinish.complete(Unit)
                gateJob.await()
                val outcome = completion.await()
                assertTrue(outcome is UnlockWithKeyringOutcome.Unlocked)
                (outcome as UnlockWithKeyringOutcome.Unlocked).verifiedKey.wipe()
                assertTrue(kindCommitted.get())
                assertTrue(accountStore.hasValidKindRecord(testVaultUserUuid))
                assertNull(authDiskSource.getDeviceKey(testVaultUserUuid))
            } finally {
                harness.stop()
            }
        }

    @Test
    fun `recoverKeyringAnomaly wipes corrupt state, preserves other account, and allows Krotri`() =
        runBlocking {
            val prefs = ControllableSharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val backend = FakeKeyStoreBackend()
            val keyStoreDir = File(tempDir, "recover-ks").apply { mkdirs() }
            val userKeyStore = VaultUserKeyStore(keyStoreDir, { true }, backend)
            val authDiskSource = FakeAuthDiskSource().apply {
                userState = createSingleAccountState(testVaultUserUuid)
                storeAccountTokens(
                    testVaultUserUuid,
                    AccountTokensJson("stale-access", "stale-refresh"),
                )
            }
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                // Seed another validly owned keyring account B in VaultUserKeyStore.
                val scopeB = VaultUserKeyRecordFormat.Scope(
                    packageName = "org.kysecurity.vault",
                    issuer = harness.issuer,
                    orgId = testOrgId,
                    userId = "ky-B",
                    vaultUserUuid = "other-keyring-uuid",
                    keyVersion = 1,
                )
                val encB = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
                assertTrue(userKeyStore.commitSave(encB.cipher, ByteArray(64) { 0x33 }, scopeB))

                // Seed corrupted metadata for testVaultUserUuid (legacy has_wrap without kind).
                prefs.edit().putBoolean("vault_kr_${testVaultUserUuid}_has_wrap", true).commit()
                assertTrue(accountStore.isKeyringRecordCorrupted(testVaultUserUuid))

                val flowManager = harness.createFlowManager(
                    accountStore = accountStore,
                    userKeyStore = userKeyStore,
                    authDiskSource = authDiskSource,
                )

                assertTrue(flowManager.recoverKeyringAnomaly(testVaultUserUuid))
                // Account B's valid cache is completely untouched.
                assertTrue(userKeyStore.hasCachedKeyFor("other-keyring-uuid", harness.issuer))
                // Corrupted metadata and tokens are cleared, while durable provenance stays set.
                assertFalse(accountStore.isKeyringRecordCorrupted(testVaultUserUuid))
                assertNull(authDiskSource.getAccountTokens(testVaultUserUuid))
                assertTrue(authDiskSource.hasKeyringAccountProvenance(testVaultUserUuid))

                // Fresh Krotri sign-in now restores valid keyring kind for testVaultUserUuid.
                val epoch = harness.runStartAndCallback(flowManager)
                val outcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch,
                    generateFirstOpenKeys = { error("not first open") },
                )
                assertTrue(outcome is UnlockWithKeyringOutcome.Unlocked)
                (outcome as UnlockWithKeyringOutcome.Unlocked).verifiedKey.wipe()
                assertTrue(accountStore.hasValidKindRecord(testVaultUserUuid))
            } finally {
                harness.stop()
            }
        }

    @Test
    fun `cancel during in-flight startNativeFlow throws SEED_MISSING and leaves no pending flow`() {
        val enteredStart = CountDownLatch(1)
        val releaseStart = CountDownLatch(1)
        val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion).apply {
            onNativeStart = {
                enteredStart.countDown()
                releaseStart.await(5, TimeUnit.SECONDS)
            }
        }
        harness.start()
        val worker = Executors.newSingleThreadExecutor()
        try {
            val prefs = ControllableSharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val flowManager = harness.createFlowManager(accountStore, userKeyStore)

            val thrown = AtomicReference<Throwable?>()
            val done = CountDownLatch(1)
            worker.execute {
                try {
                    flowManager.startNativeFlow(allowLoopbackHttp = true)
                } catch (t: Throwable) {
                    thrown.set(t)
                } finally {
                    done.countDown()
                }
            }
            assertTrue(enteredStart.await(5, TimeUnit.SECONDS))
            flowManager.cancelPendingFlow()
            releaseStart.countDown()
            assertTrue(done.await(5, TimeUnit.SECONDS))

            val ex = thrown.get()
            assertTrue(ex is VaultKeyringException, "Expected VaultKeyringException, got $ex")
            assertEquals(VaultKeyringErrorCode.SEED_MISSING, (ex as VaultKeyringException).code)
            assertEquals(FlowEvent.Idle, flowManager.events.value)
        } finally {
            worker.shutdownNow()
            harness.stop()
        }
    }

    @Test
    fun `concurrent completeKeyringUnlock allows one winner and checks JWT subject and epoch`() =
        runBlocking {
            val enteredClaim = CountDownLatch(1)
            val releaseClaim = CountDownLatch(1)
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            val executor = Executors.newFixedThreadPool(2)
            try {
                val prefs = ControllableSharedPreferences()
                val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
                val flowManager = harness.createFlowManager(accountStore, userKeyStore)

                val epoch = harness.runStartAndCallback(flowManager)

                // Wrong JWT subject rejected before consuming callback.
                val wrongSub = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject("99999999-9999-4999-8999-999999999999"),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch,
                    generateFirstOpenKeys = { error("not first open") },
                )
                assertEquals(
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    (wrongSub as UnlockWithKeyringOutcome.Failed).code,
                )

                // Wrong epoch rejected without consuming callback.
                val wrongEpoch = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch + 99L,
                    generateFirstOpenKeys = { error("not first open") },
                )
                assertEquals(
                    VaultKeyringErrorCode.SEED_MISSING,
                    (wrongEpoch as UnlockWithKeyringOutcome.Failed).code,
                )

                // Two concurrent completions with valid epoch & JWT: exactly one succeeds.
                harness.onClaimBinding = {
                    enteredClaim.countDown()
                    releaseClaim.await(5, TimeUnit.SECONDS)
                }
                val firstOutcome = AtomicReference<UnlockWithKeyringOutcome>()
                val secondOutcome = AtomicReference<UnlockWithKeyringOutcome>()
                val done1 = CountDownLatch(1)
                val done2 = CountDownLatch(1)
                executor.execute {
                    firstOutcome.set(
                        runBlocking {
                            flowManager.completeKeyringUnlock(
                                accessToken = mockJwtForSubject(testVaultUserUuid),
                                vaultUserUuid = testVaultUserUuid,
                                expectedFlowEpoch = epoch,
                                generateFirstOpenKeys = { error("not first open") },
                            )
                        },
                    )
                    done1.countDown()
                }
                assertTrue(enteredClaim.await(5, TimeUnit.SECONDS))
                executor.execute {
                    secondOutcome.set(
                        runBlocking {
                            flowManager.completeKeyringUnlock(
                                accessToken = mockJwtForSubject(testVaultUserUuid),
                                vaultUserUuid = testVaultUserUuid,
                                expectedFlowEpoch = epoch,
                                generateFirstOpenKeys = { error("not first open") },
                            )
                        },
                    )
                    done2.countDown()
                }
                assertTrue(done2.await(5, TimeUnit.SECONDS))
                releaseClaim.countDown()
                assertTrue(done1.await(5, TimeUnit.SECONDS))

                assertTrue(firstOutcome.get() is UnlockWithKeyringOutcome.Unlocked)
                (firstOutcome.get() as UnlockWithKeyringOutcome.Unlocked).verifiedKey.wipe()
                assertTrue(secondOutcome.get() is UnlockWithKeyringOutcome.Failed)
                assertEquals(
                    VaultKeyringErrorCode.SEED_MISSING,
                    (secondOutcome.get() as UnlockWithKeyringOutcome.Failed).code,
                )
            } finally {
                executor.shutdownNow()
                harness.stop()
            }
        }

    @Test
    fun `active expiry timer fires while completeKeyringUnlock is blocked in network call`() =
        runBlocking {
            val monotonicMs = AtomicLong(10_000L)
            val enteredGetKeyring = CountDownLatch(1)
            val releaseGetKeyring = CountDownLatch(1)
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion).apply {
                onGetKeyring = {
                    enteredGetKeyring.countDown()
                    releaseGetKeyring.await(5, TimeUnit.SECONDS)
                }
            }
            harness.start()
            val worker = Executors.newSingleThreadExecutor()
            try {
                val prefs = ControllableSharedPreferences()
                val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
                val flowManager = harness.createFlowManager(
                    accountStore = accountStore,
                    userKeyStore = userKeyStore,
                    elapsedRealtimeMs = { monotonicMs.get() },
                    seedTtlMs = 80L,
                )
                val epoch = harness.runStartAndCallback(flowManager)

                val outcomeRef = AtomicReference<UnlockWithKeyringOutcome>()
                val done = CountDownLatch(1)
                worker.execute {
                    outcomeRef.set(
                        runBlocking {
                            flowManager.completeKeyringUnlock(
                                accessToken = mockJwtForSubject(testVaultUserUuid),
                                vaultUserUuid = testVaultUserUuid,
                                expectedFlowEpoch = epoch,
                                generateFirstOpenKeys = { error("not first open") },
                            )
                        },
                    )
                    done.countDown()
                }
                assertTrue(enteredGetKeyring.await(5, TimeUnit.SECONDS))

                // Advance monotonic clock past TTL while completion is blocked on HTTP I/O.
                monotonicMs.addAndGet(200L)
                val waitDeadline = System.currentTimeMillis() + 3_000L
                while (flowManager.events.value !is FlowEvent.Failed &&
                    System.currentTimeMillis() < waitDeadline
                ) {
                    kotlinx.coroutines.delay(20L)
                }
                val expiredEvent = flowManager.events.value
                assertTrue(
                    expiredEvent is FlowEvent.Failed &&
                        expiredEvent.code == VaultKeyringErrorCode.SEED_MISSING,
                    "Active expiry timer must fire while completion is blocked, got $expiredEvent",
                )

                releaseGetKeyring.countDown()
                assertTrue(done.await(5, TimeUnit.SECONDS))
                val outcome = outcomeRef.get()
                assertTrue(outcome is UnlockWithKeyringOutcome.Failed)
                assertEquals(
                    VaultKeyringErrorCode.SEED_MISSING,
                    (outcome as UnlockWithKeyringOutcome.Failed).code,
                )
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))
            } finally {
                worker.shutdownNow()
                harness.stop()
            }
        }

    @Test
    fun `mid-flight replacement during completeKeyringUnlock aborts without saving metadata`() =
        runBlocking {
            val enteredClaim = CountDownLatch(1)
            val releaseClaim = CountDownLatch(1)
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            val worker = Executors.newSingleThreadExecutor()
            try {
                val prefs = ControllableSharedPreferences()
                val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
                val flowManager = harness.createFlowManager(accountStore, userKeyStore)

                // Replace flow with startNativeFlow while completeKeyringUnlock is blocked.
                val epoch1 = harness.runStartAndCallback(flowManager)
                harness.onClaimBinding = {
                    enteredClaim.countDown()
                    releaseClaim.await(5, TimeUnit.SECONDS)
                }
                val outcomeRef = AtomicReference<UnlockWithKeyringOutcome>()
                val done = CountDownLatch(1)
                worker.execute {
                    outcomeRef.set(
                        runBlocking {
                            flowManager.completeKeyringUnlock(
                                accessToken = mockJwtForSubject(testVaultUserUuid),
                                vaultUserUuid = testVaultUserUuid,
                                expectedFlowEpoch = epoch1,
                                generateFirstOpenKeys = { error("not first open") },
                            )
                        },
                    )
                    done.countDown()
                }
                assertTrue(enteredClaim.await(5, TimeUnit.SECONDS))

                // Starting a new native flow bumps flowEpoch while claimBinding is suspended.
                flowManager.startNativeFlow(allowLoopbackHttp = true)
                assertTrue(flowManager.currentFlowEpoch > epoch1)
                releaseClaim.countDown()
                assertTrue(done.await(5, TimeUnit.SECONDS))

                assertTrue(outcomeRef.get() is UnlockWithKeyringOutcome.Failed)
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))
            } finally {
                worker.shutdownNow()
                harness.stop()
            }
        }

    @Test
    fun `nativeExchange rejects bad state, duplicate keys, oversized body, and deep nesting`() =
        runBlocking {
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                val prefs = ControllableSharedPreferences()
                val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
                val flowManager = harness.createFlowManager(accountStore, userKeyStore)

                val badPayloads: List<(String) -> String> = listOf(
                    { """{"code":"v","state":"wrong-state"}""" },
                    { """{"code":"v"}""" },
                    { s -> """{"code":"v","state":"$s","state":"other"}""" },
                    { s -> """{"code":"v","state":"other","state":"$s"}""" },
                    { s -> """{"code":"v","state":"$s","\u0073tate":"other"}""" },
                    { s ->
                        "{\"code\":\"v\",\"state\":\"$s\",\"pad\":\"" +
                            "a".repeat(VaultKeyringJsonGuard.MAX_API_JSON_BYTES) + "\"}"
                    },
                    { s ->
                        "{\"code\":\"v\",\"state\":\"$s\",\"deep\":" +
                            "[".repeat(33) + "]".repeat(33) + "}"
                    },
                )

                for (payloadBuilder in badPayloads) {
                    harness.customExchangeBody = payloadBuilder
                    flowManager.startNativeFlow(allowLoopbackHttp = true)
                    val state = harness.capturedState
                    val accepted = flowManager.deliverCallback(
                        rawUri = "${harness.redirectUri}?code=idp-code&state=$state",
                        allowLoopbackHttp = true,
                    ).await()
                    assertTrue(accepted)
                    val event = flowManager.events.value
                    assertTrue(
                        event is FlowEvent.Failed &&
                            event.code == VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Expected Failed(INVALID_TRANSCRIPT), got $event",
                    )
                }
            } finally {
                harness.stop()
            }
        }

    @Test
    fun `stray callback after ReadyForTokenExchange does not cancel acceptedCallback TTL timer`() =
        runBlocking {
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                val prefs = ControllableSharedPreferences()
                val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
                val clock = AtomicLong(1_000L)
                val flowManager = harness.createFlowManager(
                    accountStore = accountStore,
                    userKeyStore = userKeyStore,
                    elapsedRealtimeMs = { clock.get() },
                    seedTtlMs = 200L,
                )

                val epoch = harness.runStartAndCallback(flowManager)

                // A duplicate or unrelated callback after pendingFlow was consumed must return
                // false without cancelling the scheduled expiry timer for acceptedCallback.
                val strayAccepted = flowManager.deliverCallback(
                    rawUri = "${harness.redirectUri}?code=stray&state=wrong-state",
                    allowLoopbackHttp = true,
                ).await()
                assertFalse(strayAccepted)

                // Advance clock past TTL and wait for the still-armed expiry timer to fire.
                clock.addAndGet(500L)
                val deadlineMs = System.currentTimeMillis() + 3_000L
                while (flowManager.events.value !is FlowEvent.Failed &&
                    System.currentTimeMillis() < deadlineMs
                ) {
                    kotlinx.coroutines.delay(25L)
                }

                val event = flowManager.events.value
                assertTrue(
                    event is FlowEvent.Failed && event.code == VaultKeyringErrorCode.SEED_MISSING,
                    "Expected TTL timer to expire acceptedCallback, got $event",
                )
                val outcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch,
                    generateFirstOpenKeys = { error("not needed") },
                )
                assertTrue(
                    outcome is UnlockWithKeyringOutcome.Failed &&
                        outcome.code == VaultKeyringErrorCode.SEED_MISSING,
                    "Expected SEED_MISSING after TTL timer fired, got $outcome",
                )
            } finally {
                harness.stop()
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `wipeForTier1 and recoverKeyringAnomaly clear corrupt cache without locking ordinary users`() =
        runBlocking {
            val prefs = ControllableSharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val backend = FakeKeyStoreBackend()
            val keyStoreDir = File(tempDir, "tier1-corrupt-ks").apply { mkdirs() }
            val userKeyStore = VaultUserKeyStore(keyStoreDir, { true }, backend)
            val ordinaryUserId = "ordinary-user-uuid"
            val authDiskSource = FakeAuthDiskSource().apply {
                userState = createSingleAccountState(ordinaryUserId)
                storeAccountTokens(
                    ordinaryUserId,
                    AccountTokensJson("ord-access", "ord-refresh"),
                )
            }
            val flowManager = VaultKeyringFlowManager(
                apiClient = VaultKeyringApiClient(),
                accountStore = accountStore,
                userKeyStore = userKeyStore,
                authDiskSource = authDiskSource,
            )

            // 1. Manually plant a stray legacy record file with no pointer -> CORRUPT_OR_UNOWNED.
            val strayBlob = File(keyStoreDir, VaultUserKeyRecordFormat.RECORD_FILENAME)
            strayBlob.writeBytes(ByteArray(VaultUserKeyRecordFormat.RECORD_BYTES) { 0x5A })
            assertEquals(
                VaultUserKeyStore.CacheOwnershipState.CORRUPT_OR_UNOWNED,
                userKeyStore.inspectOwnershipForAccount(ordinaryUserId),
            )
            assertTrue(
                VaultKeyringAccountPolicy.isKeyringOrCorruptedAccount(
                    userId = ordinaryUserId,
                    authDiskSource = authDiskSource,
                    vaultKeyringAccountStore = accountStore,
                    vaultUserKeyStore = userKeyStore,
                ),
            )

            // 2. recoverKeyringAnomaly clears corrupt blob and tokens WITHOUT branding the
            // ordinary account with durable keyring provenance.
            assertTrue(flowManager.recoverKeyringAnomaly(ordinaryUserId))
            assertEquals(
                VaultUserKeyStore.CacheOwnershipState.NONE,
                userKeyStore.inspectOwnershipForAccount(ordinaryUserId),
            )
            assertNull(authDiskSource.getAccountTokens(ordinaryUserId))
            assertFalse(authDiskSource.hasKeyringAccountProvenance(ordinaryUserId))
            assertFalse(
                VaultKeyringAccountPolicy.isKeyringOrCorruptedAccount(
                    userId = ordinaryUserId,
                    authDiskSource = authDiskSource,
                    vaultKeyringAccountStore = accountStore,
                    vaultUserKeyStore = userKeyStore,
                ),
            )

            // 3. Re-plant stray blob and verify wipeForTier1 (called on logout) also clears it.
            strayBlob.writeBytes(ByteArray(VaultUserKeyRecordFormat.RECORD_BYTES) { 0x5B })
            assertTrue(flowManager.wipeForTier1(ordinaryUserId))
            assertEquals(
                VaultUserKeyStore.CacheOwnershipState.NONE,
                userKeyStore.inspectOwnershipForAccount(ordinaryUserId),
            )

            // 4. Multi-account safety: valid cache owned by keyring account A is NOT touched by
            // wipeForTier1 on ordinaryUserId.
            val scopeA = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = "https://id.krotri.app",
                orgId = testOrgId,
                userId = testKyUserId,
                vaultUserUuid = testVaultUserUuid,
                keyVersion = 1,
            )
            val encA = userKeyStore.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
            assertTrue(userKeyStore.commitSave(encA.cipher, ByteArray(64) { 0x6C }, scopeA))
            assertTrue(flowManager.wipeForTier1(ordinaryUserId))
            assertTrue(userKeyStore.hasCachedKeyFor(testVaultUserUuid, "https://id.krotri.app"))
        }

    private inner class KeyringTestServer(
        private val orgId: String,
        private val kyUserId: String,
        private val keyringVersion: String,
    ) {
        private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        private val serverExecutor = Executors.newCachedThreadPool()
        val origin: String = "http://127.0.0.1:${server.address.port}"
        val issuer: String = origin
        val redirectUri: String = "$origin/auth/android/callback"
        val subkey = ByteArray(32) { (it + 17).toByte() }
        val userKey = ByteArray(64) { (0xA0 + it).toByte() }
        private val envelopeB64 = Base64.getEncoder().encodeToString(
            KeyringUserKeyEnvelope.seal(subkey, userKey, orgId, kyUserId, 1),
        )
        private val nonce = "test-nonce-1"
        private val idpCode = "idp-code-1"

        @Volatile
        var capturedState: String = ""

        @Volatile
        var capturedKeyringPk: String = ""

        @Volatile
        var onNativeStart: (() -> Unit)? = null

        @Volatile
        var onClaimBinding: (() -> Unit)? = null

        @Volatile
        var onGetKeyring: (() -> Unit)? = null

        @Volatile
        var customExchangeBody: ((String) -> String)? = null

        fun start() {
            server.executor = serverExecutor
            server.createContext("/identity/connect/native/start") { ex ->
                onNativeStart?.invoke()
                val req = VaultKeyringApiClient.defaultJson().decodeFromString(
                    VaultKeyringApiClient.NativeStartRequest.serializer(),
                    ex.requestBody.readBytes().toString(StandardCharsets.UTF_8),
                )
                capturedState = req.state
                capturedKeyringPk = req.keyringPk
                val authUrl = "$issuer/api/oauth/authorize?" +
                    "client_id=kyvault" +
                    "&redirect_uri=${enc(redirectUri)}" +
                    "&state=${enc(req.state)}" +
                    "&code_challenge=${enc(req.codeChallenge)}" +
                    "&code_challenge_method=S256" +
                    "&keyring_pk=${enc(req.keyringPk)}"
                sendJson(ex, 200, """{"authorize_url":"$authUrl","redirect_uri":"$redirectUri"}""")
            }
            server.createContext("/identity/connect/native/exchange") { ex ->
                val body = customExchangeBody?.invoke(capturedState)
                    ?: """{"code":"vault-code-1","state":"$capturedState"}"""
                sendJson(ex, 200, body)
            }
            server.createContext("/api/tenancy/keyring/binding") { ex ->
                onClaimBinding?.invoke()
                sendJson(
                    ex,
                    200,
                    """{
                        "handoff_expected": true,
                        "issuer": "$issuer",
                        "org_id": "$orgId",
                        "user_id": "$kyUserId",
                        "client_id": "kyvault",
                        "redirect_uri": "$redirectUri",
                        "code": "$idpCode",
                        "nonce": "$nonce",
                        "keyring_pk": "$capturedKeyringPk",
                        "delivered": true,
                        "allowance": true
                    }""",
                )
            }
            server.createContext("/api/tenancy/keyring") { ex ->
                onGetKeyring?.invoke()
                val body = """{"keyVersion":1,"keyringUserKey":"$envelopeB64",""" +
                    """"hasMasterPassword":false}"""
                sendJson(ex, 200, body)
            }
            server.start()
        }

        fun stop() {
            server.stop(0)
            serverExecutor.shutdownNow()
        }

        @Suppress("LongParameterList")
        fun createFlowManager(
            accountStore: VaultKeyringAccountStore,
            userKeyStore: VaultUserKeyStore,
            authDiskSource: AuthDiskSource? = null,
            settingsDiskSource: FakeSettingsDiskSource? = null,
            biometricsEncryptionManager: BiometricsEncryptionManager? = null,
            awaitPendingLogoutCleanup: (suspend (String) -> Unit)? = null,
            elapsedRealtimeMs: () -> Long = { System.nanoTime() / 1_000_000L },
            seedTtlMs: Long = VaultKeyringProtocol.SEED_TTL_MS,
        ): VaultKeyringFlowManager = VaultKeyringFlowManager(
            apiClient = VaultKeyringApiClient(),
            accountStore = accountStore,
            userKeyStore = userKeyStore,
            elapsedRealtimeMs = elapsedRealtimeMs,
            isHostedBrand = true,
            hostedVaultOrigin = origin,
            hostedVaultHost = "127.0.0.1",
            hostedIssuerOrigin = issuer,
            expectedClientId = "kyvault",
            ioDispatcher = Executors.newSingleThreadExecutor().asCoroutineDispatcher(),
            seedTtlMs = seedTtlMs,
            authDiskSource = authDiskSource,
            settingsDiskSource = settingsDiskSource,
            biometricsEncryptionManager = biometricsEncryptionManager,
            awaitPendingLogoutCleanup = awaitPendingLogoutCleanup,
        )

        suspend fun runStartAndCallback(flowManager: VaultKeyringFlowManager): Long {
            flowManager.startNativeFlow(allowLoopbackHttp = true)
            val startedEpoch = flowManager.currentFlowEpoch
            val bindingForSeal = VaultKeyringBinding(
                handoffExpected = true,
                issuer = issuer,
                orgId = orgId,
                userId = kyUserId,
                clientId = "kyvault",
                redirectUri = redirectUri,
                code = idpCode,
                nonce = nonce,
                keyringPk = capturedKeyringPk,
            )
            val (info, aad) = VaultCanonicalTranscript.handoffTranscript(
                binding = bindingForSeal,
                keyVersion = 1,
                keyringVersion = keyringVersion,
            )
            val pubKey = VaultXWing.parsePublicKey(
                VaultKeyringProtocol.decodeStrictBase64UrlNoPad(capturedKeyringPk)!!,
            )
            val khB64 = VaultKeyringProtocol.encodeBase64UrlNoPad(
                VaultXWing.seal(pubKey, info, aad, subkey),
            )
            val accepted = flowManager.deliverCallback(
                rawUri = "$redirectUri?code=$idpCode&state=$capturedState" +
                    "#kh=$khB64&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion",
                allowLoopbackHttp = true,
            ).await()
            assertTrue(accepted)
            val event = flowManager.events.value as FlowEvent.ReadyForTokenExchange
            assertEquals(startedEpoch, event.flowEpoch)
            return startedEpoch
        }
    }

    private fun createSingleAccountState(userId: String): UserStateJson = UserStateJson(
        activeUserId = userId,
        accounts = mapOf(
            userId to AccountJson(
                profile = AccountJson.Profile(
                    userId = userId,
                    email = "member@krotri.example",
                    isEmailVerified = true,
                    name = "Member",
                    hasPremiumPersonally = false,
                    hasPremiumFromOrganization = null,
                    stamp = "stamp",
                    organizationId = testOrgId,
                    avatarColorHex = null,
                    forcePasswordResetReason = null,
                    kdfType = KdfTypeJson.PBKDF2_SHA256,
                    kdfIterations = 600_000,
                    kdfMemory = null,
                    kdfParallelism = null,
                    userDecryptionOptions = null,
                    isTwoFactorEnabled = false,
                    creationDate = Instant.parse("2024-09-13T01:00:00.00Z"),
                ),
                tokens = AccountTokensJson(
                    accessToken = "old-access",
                    refreshToken = "old-refresh",
                ),
                settings = AccountJson.Settings(
                    environmentUrlData = EnvironmentUrlDataJson.DEFAULT_US,
                ),
            ),
        ),
    )

    private fun mockJwtForSubject(subject: String): String {
        val enc = Base64.getUrlEncoder().withoutPadding()
        val header = enc.encodeToString("""{"alg":"none"}""".toByteArray(StandardCharsets.UTF_8))
        val payload = enc.encodeToString(
            """{"sub":"$subject","exp":9999999999}""".toByteArray(StandardCharsets.UTF_8),
        )
        return "$header.$payload.sig"
    }

    private fun enc(v: String): String = URLEncoder.encode(v, StandardCharsets.UTF_8.name())

    private fun sendJson(ex: HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private class FakeKeyStoreBackend : VaultUserKeyStore.KeyStoreBackend {
        private val keys = mutableMapOf<String, SecretKey>()

        override fun getKey(alias: String): SecretKey? = keys[alias]

        override fun generateKey(alias: String): SecretKey {
            val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            keys[alias] = key
            return key
        }

        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }

        override fun createEncryptCipher(key: SecretKey): Cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }

        override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher =
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
    }

    private class ControllableSharedPreferences : SharedPreferences {
        private val map = linkedMapOf<String, Any?>()
        val failNextCommit = AtomicBoolean(false)

        override fun getAll(): MutableMap<String, *> = map.toMutableMap()
        override fun getString(key: String?, defValue: String?): String? =
            map[key] as? String ?: defValue

        override fun getStringSet(
            key: String?,
            defValues: MutableSet<String>?,
        ): MutableSet<String>? = defValues

        override fun getInt(key: String?, defValue: Int): Int = map[key] as? Int ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = map[key] as? Long ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float =
            map[key] as? Float ?: defValue

        override fun getBoolean(key: String?, defValue: Boolean): Boolean =
            map[key] as? Boolean ?: defValue

        override fun contains(key: String?): Boolean = map.containsKey(key)
        override fun registerOnSharedPreferenceChangeListener(
            l: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        override fun unregisterOnSharedPreferenceChangeListener(
            l: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = linkedMapOf<String, Any?>()
            private var clearAll = false

            override fun putString(key: String?, value: String?) = apply {
                if (key != null) pending[key] = value
            }

            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { }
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

            override fun remove(key: String?) = apply { if (key != null) pending[key] = null }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                if (failNextCommit.compareAndSet(true, false)) {
                    return false
                }
                if (clearAll) map.clear()
                pending.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
                return true
            }

            override fun apply() {
                commit()
            }
        }
    }
}
