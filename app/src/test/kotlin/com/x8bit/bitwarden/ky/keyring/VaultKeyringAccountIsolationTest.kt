package com.x8bit.bitwarden.ky.keyring

import android.content.SharedPreferences
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.network.model.KdfTypeJson
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountTokensJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager.ExistingAccountReplacementHooks
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager.FlowEvent
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager.UnlockWithKeyringOutcome
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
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
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Unit and integration tests for keyring account isolation, immutable kind persistence,
 * existing-account replacement sequencing, process-death recovery, monotonic deadlines,
 * flow-epoch concurrency, and response validation.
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
    fun `orphaned kinds are cleaned on startup reconciliation and corrupted records fail closed`() {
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

        // Corrupted keyring record fails closed (isKeyringAccount=true, validKind=false).
        val corruptUuid = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
        prefs.edit().putString("vault_kr_${corruptUuid}_kind", "keyring/1").commit()
        assertTrue(store.isKeyringAccount(corruptUuid))
        assertTrue(store.isKeyringRecordCorrupted(corruptUuid))
        assertFalse(store.hasValidKindRecord(corruptUuid))
        assertNull(store.getAccountKind(corruptUuid))
        assertNull(store.getMetadata(corruptUuid))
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

                assertTrue(outcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed)
                assertEquals(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    (outcome as VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed).code,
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
    fun `existing non-keyring account requires key proof, online check, and confirmation`() =
        runBlocking {
            val prefs = ControllableSharedPreferences()
            val accountStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
            val userKeyStore = VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend())
            val authDiskSource = FakeAuthDiskSource().apply {
                userState = createSingleAccountState(testVaultUserUuid)
                storeEncryptedPin(testVaultUserUuid, "existing-pin")
            }
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                val flowManager = harness.createFlowManager(
                    accountStore = accountStore,
                    userKeyStore = userKeyStore,
                    authDiskSource = authDiskSource,
                )

                // 1. Missing hooks when account exists fails closed and keeps account untouched.
                val epoch0 = harness.runStartAndCallback(flowManager)
                val missingHooksOutcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch0,
                    generateFirstOpenKeys = { error("not first open") },
                )
                assertEquals(
                    VaultKeyringErrorCode.KEY_VERIFICATION_FAILED,
                    (missingHooksOutcome as UnlockWithKeyringOutcome.Failed).code,
                )
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))
                assertEquals("existing-pin", authDiskSource.getEncryptedPin(testVaultUserUuid))

                // 2. Key fails proof -> STOP before logout; existing account stays intact.
                val logoutCalled = AtomicInteger(0)
                val epoch1 = harness.runStartAndCallback(flowManager)
                val badProofOutcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch1,
                    generateFirstOpenKeys = { error("not first open") },
                    existingAccountReplacement = ExistingAccountReplacementHooks(
                        isExistingNonKeyringAccount = { it == testVaultUserUuid },
                        proveKeyOpensExistingVault = { false },
                        isOnlineForReplacement = { true },
                        confirmReplaceLocalAccount = { true },
                        logoutExistingLocalAccount = { logoutCalled.incrementAndGet() },
                    ),
                )
                assertEquals(
                    VaultKeyringErrorCode.KEY_VERIFICATION_FAILED,
                    (badProofOutcome as UnlockWithKeyringOutcome.Failed).code,
                )
                assertEquals(0, logoutCalled.get())
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))
                assertEquals("existing-pin", authDiskSource.getEncryptedPin(testVaultUserUuid))

                // 3. Offline -> refuses replacement before logout.
                val epoch2 = harness.runStartAndCallback(flowManager)
                val offlineOutcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch2,
                    generateFirstOpenKeys = { error("not first open") },
                    existingAccountReplacement = ExistingAccountReplacementHooks(
                        isExistingNonKeyringAccount = { it == testVaultUserUuid },
                        proveKeyOpensExistingVault = { true },
                        isOnlineForReplacement = { false },
                        confirmReplaceLocalAccount = { true },
                        logoutExistingLocalAccount = { logoutCalled.incrementAndGet() },
                    ),
                )
                assertEquals(
                    VaultKeyringErrorCode.OFFLINE_REPLACEMENT_REFUSED,
                    (offlineOutcome as UnlockWithKeyringOutcome.Failed).code,
                )
                assertEquals(0, logoutCalled.get())
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))

                // 4. User declines confirmation -> refuses replacement before logout.
                val epoch3 = harness.runStartAndCallback(flowManager)
                val declinedOutcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch3,
                    generateFirstOpenKeys = { error("not first open") },
                    existingAccountReplacement = ExistingAccountReplacementHooks(
                        isExistingNonKeyringAccount = { it == testVaultUserUuid },
                        proveKeyOpensExistingVault = { true },
                        isOnlineForReplacement = { true },
                        confirmReplaceLocalAccount = { false },
                        logoutExistingLocalAccount = { logoutCalled.incrementAndGet() },
                    ),
                )
                assertEquals(
                    VaultKeyringErrorCode.REPLACEMENT_CANCELLED,
                    (declinedOutcome as UnlockWithKeyringOutcome.Failed).code,
                )
                assertEquals(0, logoutCalled.get())
                assertFalse(accountStore.isKeyringAccount(testVaultUserUuid))

                // 5. Proof + online + confirmed -> logout BEFORE kind write, then fresh account.
                val steps = mutableListOf<String>()
                val epoch4 = harness.runStartAndCallback(flowManager)
                val successOutcome = flowManager.completeKeyringUnlock(
                    accessToken = mockJwtForSubject(testVaultUserUuid),
                    vaultUserUuid = testVaultUserUuid,
                    expectedFlowEpoch = epoch4,
                    generateFirstOpenKeys = { error("not first open") },
                    existingAccountReplacement = ExistingAccountReplacementHooks(
                        isExistingNonKeyringAccount = { it == testVaultUserUuid },
                        proveKeyOpensExistingVault = { verifiedKey ->
                            steps.add("prove")
                            verifiedKey.vaultUserUuid == testVaultUserUuid &&
                                verifiedKey.copyRawKeyBytes().contentEquals(harness.userKey)
                        },
                        isOnlineForReplacement = {
                            steps.add("online")
                            true
                        },
                        confirmReplaceLocalAccount = {
                            steps.add("confirm")
                            true
                        },
                        logoutExistingLocalAccount = { userId ->
                            steps.add("logout")
                            assertFalse(accountStore.isKeyringAccount(userId))
                            authDiskSource.clearData(userId)
                            authDiskSource.userState = null
                        },
                    ),
                    onAccountKindCommitted = { _, _ ->
                        steps.add("write-account")
                        assertTrue(accountStore.hasValidKindRecord(testVaultUserUuid))
                        authDiskSource.userState = createSingleAccountState(testVaultUserUuid)
                    },
                )
                assertTrue(successOutcome is UnlockWithKeyringOutcome.Unlocked)
                val unlocked = successOutcome as UnlockWithKeyringOutcome.Unlocked
                assertEquals(listOf("prove", "online", "confirm", "logout", "write-account"), steps)
                assertTrue(accountStore.hasValidKindRecord(testVaultUserUuid))
                assertArrayEquals(harness.userKey, unlocked.userKey)
                unlocked.verifiedKey.wipe()
            } finally {
                harness.stop()
            }
        }

    @Test
    fun `process death between every step of account replacement recovers cleanly`() =
        runBlocking {
            val harness = KeyringTestServer(testOrgId, testKyUserId, testKeyringVersion)
            harness.start()
            try {
                // Crash 1: after proof, before logout -> old account intact, no kind written.
                run {
                    val prefs = ControllableSharedPreferences()
                    val authDiskSource = FakeAuthDiskSource().apply {
                        userState = createSingleAccountState(testVaultUserUuid)
                        storeEncryptedPin(testVaultUserUuid, "legacy-pin")
                    }
                    val storeBeforeCrash = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    val fm = harness.createFlowManager(
                        storeBeforeCrash,
                        VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                        authDiskSource,
                    )
                    val epoch = harness.runStartAndCallback(fm)
                    val outcome = fm.completeKeyringUnlock(
                        accessToken = mockJwtForSubject(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = epoch,
                        generateFirstOpenKeys = { error("not first open") },
                        existingAccountReplacement = ExistingAccountReplacementHooks(
                            isExistingNonKeyringAccount = { true },
                            proveKeyOpensExistingVault = { true },
                            isOnlineForReplacement = { true },
                            confirmReplaceLocalAccount = { throw SimulatedProcessDeath() },
                            logoutExistingLocalAccount = { error("must not reach logout") },
                        ),
                    )
                    assertTrue(outcome is UnlockWithKeyringOutcome.Failed)
                    val restartedStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    assertFalse(restartedStore.isKeyringAccount(testVaultUserUuid))
                    assertNotNull(authDiskSource.userState?.accounts?.get(testVaultUserUuid))
                    assertEquals("legacy-pin", authDiskSource.getEncryptedPin(testVaultUserUuid))
                }

                // Crash 2: after logout, before kind write -> logged-out state, no kind record.
                run {
                    val prefs = ControllableSharedPreferences()
                    val authDiskSource = FakeAuthDiskSource().apply {
                        userState = createSingleAccountState(testVaultUserUuid)
                    }
                    val storeBeforeCrash = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    val fm = harness.createFlowManager(
                        storeBeforeCrash,
                        VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                        authDiskSource,
                    )
                    val epoch = harness.runStartAndCallback(fm)
                    val outcome = fm.completeKeyringUnlock(
                        accessToken = mockJwtForSubject(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = epoch,
                        generateFirstOpenKeys = { error("not first open") },
                        existingAccountReplacement = ExistingAccountReplacementHooks(
                            isExistingNonKeyringAccount = { true },
                            proveKeyOpensExistingVault = { true },
                            isOnlineForReplacement = { true },
                            confirmReplaceLocalAccount = { true },
                            logoutExistingLocalAccount = {
                                authDiskSource.clearData(it)
                                authDiskSource.userState = null
                                throw SimulatedProcessDeath()
                            },
                        ),
                    )
                    assertTrue(outcome is UnlockWithKeyringOutcome.Failed)
                    val restartedStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    assertFalse(restartedStore.isKeyringAccount(testVaultUserUuid))
                    assertNull(authDiskSource.userState)
                }

                // Crash 3: after kind commit, before account write -> startup cleans orphan kind.
                run {
                    val prefs = ControllableSharedPreferences()
                    val authDiskSource = FakeAuthDiskSource()
                    val storeBeforeCrash = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    val fm = harness.createFlowManager(
                        storeBeforeCrash,
                        VaultUserKeyStore(tempDir, { true }, FakeKeyStoreBackend()),
                        authDiskSource,
                    )
                    val epoch = harness.runStartAndCallback(fm)
                    val outcome = fm.completeKeyringUnlock(
                        accessToken = mockJwtForSubject(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = epoch,
                        generateFirstOpenKeys = { error("not first open") },
                        onAccountKindCommitted = { _, _ -> throw SimulatedProcessDeath() },
                    )
                    assertTrue(outcome is UnlockWithKeyringOutcome.Failed)
                    assertTrue(storeBeforeCrash.hasValidKindRecord(testVaultUserUuid))

                    // Restart: reconcileOrphanedAccounts sees no account and clears orphan kind.
                    val restartedStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    val removed = restartedStore.reconcileOrphanedAccounts(
                        authDiskSource.userState?.accounts?.keys.orEmpty(),
                    )
                    assertEquals(setOf(testVaultUserUuid), removed)
                    assertFalse(restartedStore.isKeyringAccount(testVaultUserUuid))
                }

                // Crash 4: after kind + account write, before cache save -> valid keyring account.
                run {
                    val prefs = ControllableSharedPreferences()
                    val authDiskSource = FakeAuthDiskSource()
                    val backend = FakeKeyStoreBackend()
                    val keyStoreDir = File(tempDir, "crash4").apply { mkdirs() }
                    val storeBeforeCrash = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    val fm = harness.createFlowManager(
                        storeBeforeCrash,
                        VaultUserKeyStore(keyStoreDir, { true }, backend),
                        authDiskSource,
                    )
                    val epoch = harness.runStartAndCallback(fm)
                    val outcome = fm.completeKeyringUnlock(
                        accessToken = mockJwtForSubject(testVaultUserUuid),
                        vaultUserUuid = testVaultUserUuid,
                        expectedFlowEpoch = epoch,
                        generateFirstOpenKeys = { error("not first open") },
                        onAccountKindCommitted = { _, _ ->
                            authDiskSource.userState = createSingleAccountState(testVaultUserUuid)
                        },
                    )
                    assertTrue(outcome is UnlockWithKeyringOutcome.Unlocked)
                    (outcome as UnlockWithKeyringOutcome.Unlocked).verifiedKey.wipe()

                    // Process dies before VaultUserKeyStore.commitSave runs.
                    val restartedStore = VaultKeyringAccountStore(prefs, "org.kysecurity.vault")
                    val restartedKeyStore = VaultUserKeyStore(keyStoreDir, { true }, backend)
                    val activeIds = authDiskSource.userState!!.accounts.keys
                    assertTrue(restartedStore.reconcileOrphanedAccounts(activeIds).isEmpty())
                    assertTrue(restartedStore.hasValidKindRecord(testVaultUserUuid))
                    assertFalse(
                        restartedKeyStore.hasCachedKeyFor(testVaultUserUuid, harness.issuer),
                    )
                }
            } finally {
                harness.stop()
            }
        }

    @Test
    fun `cancel during in-flight startNativeFlow throws CANCELLED and leaves no pending flow`() {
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
            assertEquals(VaultKeyringFlowManager.FlowEvent.Idle, flowManager.events.value)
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
                    (wrongSub as VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed).code,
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
                    (wrongEpoch as VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed).code,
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
                        flowManager.completeKeyringUnlock(
                            accessToken = mockJwtForSubject(testVaultUserUuid),
                            vaultUserUuid = testVaultUserUuid,
                            expectedFlowEpoch = epoch,
                            generateFirstOpenKeys = { error("not first open") },
                        ),
                    )
                    done1.countDown()
                }
                assertTrue(enteredClaim.await(5, TimeUnit.SECONDS))
                executor.execute {
                    secondOutcome.set(
                        flowManager.completeKeyringUnlock(
                            accessToken = mockJwtForSubject(testVaultUserUuid),
                            vaultUserUuid = testVaultUserUuid,
                            expectedFlowEpoch = epoch,
                            generateFirstOpenKeys = { error("not first open") },
                        ),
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

                val outcomeRef = AtomicReference<VaultKeyringFlowManager.UnlockWithKeyringOutcome>()
                val done = CountDownLatch(1)
                worker.execute {
                    outcomeRef.set(
                        flowManager.completeKeyringUnlock(
                            accessToken = mockJwtForSubject(testVaultUserUuid),
                            vaultUserUuid = testVaultUserUuid,
                            expectedFlowEpoch = epoch,
                            generateFirstOpenKeys = { error("not first open") },
                        ),
                    )
                    done.countDown()
                }
                assertTrue(enteredGetKeyring.await(5, TimeUnit.SECONDS))

                // Advance monotonic clock past TTL while completion is blocked on HTTP I/O.
                monotonicMs.addAndGet(200L)
                val waitDeadline = System.currentTimeMillis() + 3_000L
                while (flowManager.events.value !is VaultKeyringFlowManager.FlowEvent.Failed &&
                    System.currentTimeMillis() < waitDeadline
                ) {
                    kotlinx.coroutines.delay(20L)
                }
                val expiredEvent = flowManager.events.value
                assertTrue(
                    expiredEvent is VaultKeyringFlowManager.FlowEvent.Failed &&
                        expiredEvent.code == VaultKeyringErrorCode.SEED_MISSING,
                    "Active expiry timer must fire while completion is blocked, got $expiredEvent",
                )

                releaseGetKeyring.countDown()
                assertTrue(done.await(5, TimeUnit.SECONDS))
                val outcome = outcomeRef.get()
                assertTrue(outcome is VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed)
                assertEquals(
                    VaultKeyringErrorCode.SEED_MISSING,
                    (outcome as VaultKeyringFlowManager.UnlockWithKeyringOutcome.Failed).code,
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
                        flowManager.completeKeyringUnlock(
                            accessToken = mockJwtForSubject(testVaultUserUuid),
                            vaultUserUuid = testVaultUserUuid,
                            expectedFlowEpoch = epoch1,
                            generateFirstOpenKeys = { error("not first open") },
                        ),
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
                        event is VaultKeyringFlowManager.FlowEvent.Failed &&
                            event.code == VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                        "Expected Failed(INVALID_TRANSCRIPT), got $event",
                    )
                }
            } finally {
                harness.stop()
            }
        }

    private class SimulatedProcessDeath : RuntimeException("simulated process death")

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

        fun createFlowManager(
            accountStore: VaultKeyringAccountStore,
            userKeyStore: VaultUserKeyStore,
            authDiskSource: FakeAuthDiskSource? = null,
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
