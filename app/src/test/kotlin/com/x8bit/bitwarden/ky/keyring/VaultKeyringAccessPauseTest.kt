package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.ky.keyring.VaultAccessClock.Companion.LIMIT_MS
import com.x8bit.bitwarden.ky.keyring.VaultAccessClock.PhoneTime
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore.AccessPause
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore.EndedNotice
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.io.File

/**
 * Tests for the pause and sign-out records in [VaultKeyringAccountStore].
 */
class VaultKeyringAccessPauseTest {

    @TempDir
    lateinit var tempDir: File

    private var prefs = RestartablePreferences()
    private var time = PhoneTime(elapsedMs = 5_000L, boot = 7)

    @Test
    fun `access ends 24 hours after the last success without any failure in between`() {
        val store = createSignedInStore()
        pass(LIMIT_MS - 1L)
        assertNull(store.accessPause(USER_A))
        assertEquals(1L, store.accessTimeLeftMs(USER_A))

        pass(1L)
        assertEquals(AccessPause.OUTAGE, store.accessPause(USER_A.uppercase()))
        assertEquals(AccessPause.OUTAGE, restart().accessPause(USER_A))
        // Another account has no limit while it isn't a keyring account.
        assertNull(store.accessPause(USER_B))
        assertNull(store.accessTimeLeftMs(USER_B))

        store.acceptNow(USER_A)
        assertNull(store.accessPause(USER_A))
        assertNull(restart().accessPause(USER_A))
    }

    @Test
    fun `refresh is due once the last success is six hours old, but never after a refusal`() {
        val store = createSignedInStore()
        val sixHours = 6L * 60L * 60L * 1000L
        pass(sixHours - 1L)
        assertFalse(store.isRefreshDue(USER_A))
        pass(1L)
        assertTrue(store.isRefreshDue(USER_A.uppercase()))
        assertTrue(restart().isRefreshDue(USER_A))
        // Another account has no limit while it isn't a keyring account.
        assertFalse(store.isRefreshDue(USER_B))

        store.acceptNow(USER_A)
        assertFalse(store.isRefreshDue(USER_A))

        pass(LIMIT_MS)
        assertTrue(store.isRefreshDue(USER_A))
        assertTrue(store.recordRefusal(USER_A))
        assertFalse(store.isRefreshDue(USER_A))
    }

    @Test
    fun `a success counts from the moment its request was sent`() {
        val store = createSignedInStore()
        val askedAt = store.currentTime()
        pass(LIMIT_MS - 1L)
        store.acceptNow(USER_A, at = askedAt)

        pass(1L)
        assertEquals(AccessPause.OUTAGE, store.accessPause(USER_A))
    }

    @Test
    fun `after a restart of the phone a keyring account waits for the next success`() {
        val store = createSignedInStore()
        // An account without a keyring opens as before.
        assertNull(store.accessPause(USER_B))
        // The app was started again, the phone wasn't.
        assertNull(restart().accessPause(USER_A))

        // More or less time since the start than at the success says nothing.
        for ((boot, elapsedMs) in listOf(8 to 1L, 9 to time.elapsedMs, 10 to LIMIT_MS)) {
            time = PhoneTime(elapsedMs = elapsedMs, boot = boot)
            for (restarted in listOf(restart(), restart())) {
                assertEquals(AccessPause.RESTART, restarted.accessPause(USER_A.uppercase()))
                assertEquals(0L, restarted.accessTimeLeftMs(USER_A))
                pass(LIMIT_MS)
                assertEquals(AccessPause.RESTART, restarted.accessPause(USER_A))
                assertTrue(restarted.hasValidKindRecord(USER_A))
                assertNull(restarted.accessPause(USER_B))
                assertNull(restarted.accessTimeLeftMs(USER_B))
            }
        }

        // The next success opens it again, without a new sign-in.
        val restarted = restart()
        restarted.acceptNow(USER_A)
        assertNull(restarted.accessPause(USER_A))
        assertEquals(LIMIT_MS, restart().accessTimeLeftMs(USER_A))
        pass(LIMIT_MS)
        assertEquals(AccessPause.OUTAGE, restarted.accessPause(USER_A))
    }

    @Test
    fun `without the number of the phone's start only this process's own clock counts`() {
        time = time.copy(boot = -1)
        val store = createSignedInStore()
        pass(LIMIT_MS - 1L)
        assertNull(store.accessPause(USER_A))
        pass(1L)
        assertEquals(AccessPause.OUTAGE, store.accessPause(USER_A))

        store.acceptNow(USER_A)
        assertNull(store.accessPause(USER_A))
        val restarted = restart()
        assertEquals(AccessPause.RESTART, restarted.accessPause(USER_A))
        restarted.acceptNow(USER_A)
        assertNull(restarted.accessPause(USER_A))

        // One of the two numbers alone proves nothing either.
        time = time.copy(boot = 7)
        assertEquals(AccessPause.RESTART, restart().accessPause(USER_A))
        store.acceptNow(USER_A)
        time = time.copy(boot = -1)
        assertEquals(AccessPause.RESTART, restart().accessPause(USER_A))
    }

    @Test
    fun `a prepared success counts only once it is confirmed and leaves nothing otherwise`() {
        val store = createSignedInStore()
        assertTrue(store.recordRefusal(USER_A))
        store.prepareAccess(USER_A).use {
            assertEquals(1, accessDir().listFiles().orEmpty().size)
            assertEquals(0L, store.accessTimeLeftMs(USER_A))
            assertEquals(0L, restart().accessTimeLeftMs(USER_A))
        }
        assertTrue(accessDir().listFiles().orEmpty().isEmpty())

        // The app ended before it could throw the file away.
        store.prepareAccess(USER_A)
        assertEquals(0L, restart().accessTimeLeftMs(USER_A))
        assertTrue(accessDir().listFiles().orEmpty().isEmpty())
    }

    @Test
    fun `access that is over stays so after a restart of the phone`() {
        val store = createSignedInStore()
        pass(LIMIT_MS)
        assertEquals(AccessPause.OUTAGE, store.accessPause(USER_A))

        time = PhoneTime(elapsedMs = 1L, boot = 8)
        assertEquals(AccessPause.OUTAGE, restart().accessPause(USER_A))
        time = PhoneTime(elapsedMs = 5_000L, boot = 7)
        assertEquals(AccessPause.OUTAGE, restart().accessPause(USER_A))
    }

    @Test
    fun `a pending sign-out closes a keyring account until it signs in again`() {
        val store = createSignedInStore()
        assertTrue(store.recordSignOut(USER_A))
        for (current in listOf(store, restart())) {
            assertEquals(AccessPause.REFUSED, current.accessPause(USER_A))
        }
        store.completeSignIn(USER_A)
        assertNull(store.accessPause(USER_A))
    }

    @Test
    fun `a time of the last success that cannot be read gives no access`() {
        createSignedInStore()
        accessDir().listFiles().orEmpty().single().writeText("damaged")

        assertEquals(AccessPause.OUTAGE, restart().accessPause(USER_A))
    }

    @Test
    fun `refusal outlasts a later success until a new sign-in`() {
        val store = createSignedInStore()
        store.registerOrVerifyAccount(metadata(USER_B))
        store.completeSignIn(USER_B)
        assertTrue(store.recordRefusal(USER_A))
        store.acceptNow(USER_A)
        assertEquals(AccessPause.REFUSED, restart().accessPause(USER_A))
        assertNull(store.accessPause(USER_B))

        store.completeSignIn(USER_B)
        assertEquals(AccessPause.REFUSED, store.accessPause(USER_A))
        store.completeSignIn(USER_A)
        assertNull(restart().accessPause(USER_A))
    }

    @Test
    fun `sign-in ends the notice about its own account only, a failed one does not`() {
        val prefs = RestartablePreferences()
        val store = VaultKeyringAccountStore(prefs = prefs, packageName = "test")
        fun end(userId: String) {
            assertTrue(store.recordSignOut(userId, isEnded = true))
            store.finishSignOut(userId)
        }
        end(USER_A)

        prefs.isDiskFull = true
        assertThrows<VaultKeyringException> { store.commitSignIn(USER_A) }
        prefs.isDiskFull = false
        assertTrue(store.isEnded(USER_A))

        store.commitSignIn(USER_B)
        assertTrue(store.isEnded(USER_A))
        assertFalse(store.isEnded(USER_B))
        store.commitSignIn(USER_A)
        assertFalse(store.isEnded(USER_A))
        assertNull(store.takeEndedNotice())

        end(USER_A)
        assertEquals(VaultKeyringAccountStore.EndedNotice.DELETED, store.takeEndedNotice())
        assertNull(store.takeEndedNotice())
    }

    @Test
    fun `finished deletion leaves nothing with the account ID once the user was told`() {
        val store = createSignedInStore()
        assertTrue(store.recordSignOut(USER_A, isEnded = true))
        assertTrue(store.clearAccount(USER_A))
        // Written again after the account record was gone.
        store.commitSignIn(USER_A)
        store.recordSuspension(USER_A)
        store.recordRefusal(USER_A)
        store.acceptNow(USER_A)
        assertTrue(store.recordSignOut(USER_A, isEnded = true))

        prefs.isDiskFull = true
        store.finishSignOut(USER_A)
        // Nothing or everything: the next start repeats the deletion.
        assertEquals(listOf(USER_A), restart().pendingSignOuts())

        prefs = prefs.restarted()
        val restarted = createStore()
        restarted.finishSignOut(USER_A)
        assertFalse(restarted.isSignOutPending(USER_A))
        assertEquals(EndedNotice.DELETED, restarted.takeEndedNotice())
        assertTrue(prefs.all.keys.none { it.contains(USER_A) }, prefs.all.keys.toString())
        assertTrue(accessDir().listFiles().orEmpty().isEmpty())
    }

    @Test
    fun `finished sign-out of an earlier sign-in keeps the later one`() {
        val store = createSignedInStore()
        assertTrue(store.recordSignOut(USER_A))
        val record = prefs.all.entries.single { it.value.toString().endsWith("/$USER_A") }
        store.completeSignIn(USER_A)
        prefs.edit().putString(record.key, record.value.toString()).commit()

        store.finishSignOut(USER_A)

        assertNull(store.accessPause(USER_A))
        assertNull(restart().accessPause(USER_A))
        // The later sign-in still has its name, so the earlier record can't fit it.
        prefs.edit().putString(record.key, record.value.toString()).commit()
        assertFalse(store.isSignOutPending(USER_A))
    }

    @Test
    fun `each ended account has its own notice`() {
        val store = VaultKeyringAccountStore(
            prefs = RestartablePreferences(),
            packageName = "test",
        )
        store.recordSignOut(USER_A, isEnded = true)
        store.recordSignOut(USER_B, isEnded = true)
        assertEquals(VaultKeyringAccountStore.EndedNotice.INCOMPLETE, store.takeEndedNotice())

        store.finishSignOut(USER_B)
        assertEquals(VaultKeyringAccountStore.EndedNotice.DELETED, store.takeEndedNotice())
        assertEquals(VaultKeyringAccountStore.EndedNotice.INCOMPLETE, store.takeEndedNotice())

        store.finishSignOut(USER_A)
        assertEquals(VaultKeyringAccountStore.EndedNotice.DELETED, store.takeEndedNotice())
        assertNull(store.takeEndedNotice())
    }

    @Test
    fun `failed record of an end changes nothing`() {
        val prefs = RestartablePreferences()
        val store = VaultKeyringAccountStore(prefs = prefs, packageName = "test")
        prefs.isDiskFull = true
        assertFalse(store.recordSignOut(USER_A, isEnded = true))
        assertFalse(store.isEnded(USER_A))
        assertFalse(store.isSignOutPending(USER_A))

        // An unfinished sign-out by the user goes on as one.
        prefs.isDiskFull = false
        store.recordSignOut(USER_A)
        prefs.isDiskFull = true
        assertFalse(store.recordSignOut(USER_A, isEnded = true))
        assertFalse(store.isEnded(USER_A))
        assertTrue(store.isSignOutPending(USER_A))
    }

    @Test
    fun `suspension ends with the next success and a refusal counts first`() {
        val store = createSignedInStore()
        assertTrue(store.recordSuspension(USER_A))
        assertEquals(AccessPause.SUSPENDED, restart().accessPause(USER_A))
        store.acceptNow(USER_A)
        assertNull(restart().accessPause(USER_A))

        store.recordSuspension(USER_A)
        store.recordRefusal(USER_A)
        assertEquals(AccessPause.REFUSED, restart().accessPause(USER_A))

        // An earlier refusal is not forgotten when the organisation is active again.
        store.recordSuspension(USER_A)
        assertEquals(AccessPause.REFUSED, store.accessPause(USER_A))
        assertEquals(AccessPause.REFUSED, restart().accessPause(USER_A))
        store.acceptNow(USER_A)
        assertEquals(AccessPause.REFUSED, restart().accessPause(USER_A))

        store.recordSuspension(USER_A)
        store.completeSignIn(USER_A)
        assertNull(restart().accessPause(USER_A))
    }

    @Test
    fun `refusal that cannot be written keeps the account closed after a restart`() {
        val store = createSignedInStore()
        prefs.isDiskFull = true

        assertTrue(store.recordRefusal(USER_A))
        assertEquals(AccessPause.REFUSED, store.accessPause(USER_A))

        val restarted = restart()
        assertEquals(AccessPause.OUTAGE, restarted.accessPause(USER_A))
        assertTrue(restarted.hasValidKindRecord(USER_A))
    }

    @Test
    fun `sign-in that cannot be written changes nothing`() {
        val store = createSignedInStore()
        store.recordRefusal(USER_A)
        assertTrue(store.recordSignOut(USER_A))
        prefs.isDiskFull = true

        assertThrows<VaultKeyringException> { store.commitSignIn(USER_A) }

        for (current in listOf(store, restart())) {
            assertEquals(AccessPause.REFUSED, current.accessPause(USER_A))
            assertEquals(listOf(USER_A), current.pendingSignOuts())
        }
    }

    @Test
    fun `sign-out that cannot be written is not pending`() {
        val store = createSignedInStore()
        prefs.isDiskFull = true

        assertFalse(store.recordSignOut(USER_A))

        assertFalse(store.isSignOutPending(USER_A))
        assertTrue(restart().pendingSignOuts().isEmpty())
    }

    @Test
    fun `sign-out record of an earlier sign-in never counts for a later one`() {
        val store = createSignedInStore()
        assertTrue(store.recordSignOut(USER_A))
        val key = prefs.all.keys.single { it.startsWith("vault_sign_out") }
        val oldRecord = prefs.getString(key, null)
        assertTrue(store.isSignOutPending(USER_A))

        // The old record comes back in every way, first beside only the new account record.
        store.clearAccount(USER_A)
        assertTrue(store.isSignOutPending(USER_A))
        store.registerOrVerifyAccount(metadata(USER_A))
        assertFalse(store.isSignOutPending(USER_A))
        store.completeSignIn(USER_A)
        prefs.edit().putString(key, oldRecord).commit()

        for (current in listOf(store, restart())) {
            assertFalse(current.isSignOutPending(USER_A))
            assertTrue(current.pendingSignOuts().isEmpty())
        }
    }

    @Test
    fun `sign-out record survives clearing the account and ends once finished`() {
        val store = createSignedInStore()
        store.recordRefusal(USER_A)
        store.recordRefusal(USER_B)
        assertTrue(store.recordSignOut(USER_A))
        assertTrue(store.clearAccount(USER_A))

        assertNull(store.accessPause(USER_A))
        assertEquals(AccessPause.REFUSED, store.accessPause(USER_B))
        assertTrue(accessDir().listFiles().orEmpty().isEmpty())
        assertEquals(listOf(USER_A), restart().pendingSignOuts())
        assertTrue(store.isSignOutPending(USER_A))
        assertFalse(store.isSignOutPending(USER_B))

        store.finishSignOut(USER_A)
        assertTrue(restart().pendingSignOuts().isEmpty())
    }

    @Test
    fun `wipeRemainingAccountData succeeds only when every part is gone`() = runTest {
        val store = createStore()
        store.registerOrVerifyAccount(metadata(USER_A))
        store.registerOrVerifyAccount(metadata(USER_B))
        val authDiskSource = FakeAuthDiskSource().apply {
            storeKeyringAccountProvenance(userId = USER_A, isKeyring = true)
            storeKeyringAccountProvenance(userId = USER_B, isKeyring = true)
        }
        var isKeyWiped = false
        var isVaultWiped = false
        val flowManager = VaultKeyringFlowManager(
            lifecycleGate = VaultKeyringLifecycleGate(),
            apiClient = VaultKeyringApiClient(),
            accountStore = store,
            userKeyStore = mockk {
                every { wipeAndVerifyForAccount(USER_A) } answers { isKeyWiped }
            },
            authDiskSource = authDiskSource,
            purgeLocalVaultData = { isVaultWiped },
        )

        assertFalse(flowManager.wipeRemainingAccountData(USER_A))
        isKeyWiped = true
        assertFalse(flowManager.wipeRemainingAccountData(USER_A))
        isVaultWiped = true
        // A directory with something in it can't be deleted.
        store.completeSignIn(USER_A)
        val accessFile = accessDir().listFiles().orEmpty().single()
        assertTrue(accessFile.delete())
        val obstacle = File(accessFile, "obstacle").apply { mkdirs() }
        assertFalse(flowManager.wipeRemainingAccountData(USER_A))
        assertTrue(obstacle.delete())
        assertTrue(flowManager.wipeRemainingAccountData(USER_A))

        assertFalse(store.isKeyringAccount(USER_A))
        assertFalse(authDiskSource.hasKeyringAccountProvenance(USER_A))
        assertTrue(store.hasValidKindRecord(USER_B))
        assertTrue(authDiskSource.hasKeyringAccountProvenance(USER_B))
    }

    private fun accessDir() = File(tempDir, "access")

    private fun createStore(): VaultKeyringAccountStore = VaultKeyringAccountStore(
        prefs = prefs,
        packageName = "org.kysecurity.vault",
        accessClock = VaultAccessClock(dir = accessDir(), now = { time }),
    )

    private fun createSignedInStore(): VaultKeyringAccountStore = createStore().apply {
        registerOrVerifyAccount(metadata(USER_A))
        completeSignIn(USER_A)
    }

    /** The store after the app was started again: only what is on the disk is left. */
    private fun restart(): VaultKeyringAccountStore = VaultKeyringAccountStore(
        prefs = prefs.restarted(),
        packageName = "org.kysecurity.vault",
        accessClock = VaultAccessClock(dir = accessDir(), now = { time }),
    )

    private fun pass(ms: Long) {
        time = time.copy(elapsedMs = time.elapsedMs + ms)
    }

    private fun metadata(userId: String) = VaultKeyringAccountStore.KeyringAccountMetadata(
        vaultUserUuid = userId,
        issuer = "https://id.krotri.app",
        orgId = "org-1",
        kyUserId = "ky-1",
        keyVersion = 1,
        hasMasterPassword = false,
    )
}

private const val USER_A = "2a135b23-e1fb-42c9-bec3-573857bc8181"
private const val USER_B = "b9d32ec0-6497-4582-9798-b350f53bfa02"
