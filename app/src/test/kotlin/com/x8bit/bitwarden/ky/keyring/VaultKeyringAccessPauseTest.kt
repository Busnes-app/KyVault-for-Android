package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.data.datasource.disk.base.FakeSharedPreferences
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore.AccessPause
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Tests for the pause and sign-out records in [VaultKeyringAccountStore].
 */
class VaultKeyringAccessPauseTest {

    private val prefs = FakeSharedPreferences()
    private var nowMs = 5_000L

    @Test
    fun `outage pauses 24 hours after the first failure, also across a restart`() {
        val store = createStore()
        store.recordOutage(USER_A)
        nowMs += VaultKeyringAccountStore.OUTAGE_LIMIT_MS - 1L
        store.recordOutage(USER_A)
        assertNull(store.accessPause(USER_A))

        nowMs += 1L
        assertEquals(AccessPause.OUTAGE, createStore().accessPause(USER_A.uppercase()))
        assertNull(store.accessPause(USER_B))

        store.endOutage(USER_A)
        assertNull(store.accessPause(USER_A))
    }

    @Test
    fun `setting the clock back does not extend an outage`() {
        val store = createStore()
        store.recordOutage(USER_A)
        nowMs -= 1L

        assertEquals(AccessPause.OUTAGE, store.accessPause(USER_A))
    }

    @Test
    fun `refusal outlasts outages and their end until a new sign-in`() {
        val store = createStore()
        store.recordRefusal(USER_A)
        store.recordOutage(USER_A)
        assertEquals(AccessPause.REFUSED, store.accessPause(USER_A))
        store.endOutage(USER_A)
        assertEquals(AccessPause.REFUSED, createStore().accessPause(USER_A))

        store.advanceRegistrationEpoch(USER_B)
        assertEquals(AccessPause.REFUSED, store.accessPause(USER_A))
        store.advanceRegistrationEpoch(USER_A)
        assertNull(createStore().accessPause(USER_A))
    }

    @Test
    fun `sign-out record survives clearing the account and ends once finished`() {
        val store = createStore()
        store.recordRefusal(USER_A)
        store.recordRefusal(USER_B)
        store.recordSignOut(USER_A)
        store.registerOrVerifyAccount(metadata(USER_A))
        assertTrue(store.clearAccount(USER_A))

        assertNull(store.accessPause(USER_A))
        assertEquals(AccessPause.REFUSED, store.accessPause(USER_B))
        assertEquals(listOf(USER_A), createStore().pendingSignOuts())
        assertTrue(store.isSignOutPending(USER_A))
        assertFalse(store.isSignOutPending(USER_B))

        store.finishSignOut(USER_A)
        assertTrue(createStore().pendingSignOuts().isEmpty())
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
        assertTrue(flowManager.wipeRemainingAccountData(USER_A))

        assertFalse(store.isKeyringAccount(USER_A))
        assertFalse(authDiskSource.hasKeyringAccountProvenance(USER_A))
        assertTrue(store.hasValidKindRecord(USER_B))
        assertTrue(authDiskSource.hasKeyringAccountProvenance(USER_B))
    }

    private fun createStore(): VaultKeyringAccountStore = VaultKeyringAccountStore(
        prefs = prefs,
        packageName = "org.kysecurity.vault",
        nowMs = { nowMs },
    )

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
