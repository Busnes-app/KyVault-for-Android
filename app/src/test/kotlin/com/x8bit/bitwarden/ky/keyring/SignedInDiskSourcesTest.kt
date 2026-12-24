package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.EventDiskSource
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.PasswordHistoryDiskSource
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.entity.PasswordHistoryEntity
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import io.mockk.coVerify
import io.mockk.confirmVerified
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class SignedInDiskSourcesTest {
    private val authDiskSource = FakeAuthDiskSource().apply {
        userState = UserStateJson(activeUserId = USER, accounts = mapOf(USER to mockk()))
    }
    private val accountStore = VaultKeyringAccountStore(
        prefs = RestartablePreferences(),
        packageName = "test",
    )
    private val writer = SignedInWriter(
        authDiskSource = authDiskSource,
        accountStore = accountStore,
    )
    private val vaultSource = mockk<VaultDiskSource>(relaxed = true)
    private val eventSource = mockk<EventDiskSource>(relaxed = true)
    private val vault = SignedInVaultDiskSource(source = vaultSource, writer = writer)
    private val events = SignedInEventDiskSource(source = eventSource, writer = writer)

    private val historySource = mockk<PasswordHistoryDiskSource>(relaxed = true)
    private val history = SignedInPasswordHistoryDiskSource(
        source = historySource,
        writer = writer,
    )

    private fun historyOf(userId: String) =
        PasswordHistoryEntity(userId = userId, encryptedPassword = "text", generatedDateTimeMs = 1L)

    private suspend fun writeAll(userId: String) {
        vault.saveCipher(userId, mockk())
        vault.saveCiphers(userId, emptyList())
        vault.saveCollection(userId, mockk())
        vault.saveFolder(userId, mockk())
        vault.saveFolders(userId, emptyList())
        vault.saveSend(userId, mockk())
        vault.replaceVaultData(userId, mockk())
        events.addOrganizationEvent(userId, mockk())
        history.insertPasswordHistory(historyOf(userId))
    }

    @Test
    fun `nothing is stored for an account that is not on this phone`() = runTest {
        writeAll(OTHER_USER)
        authDiskSource.userState = null
        writeAll(USER)

        confirmVerified(vaultSource, eventSource, historySource)
        vault.deleteVaultData(USER)
        coVerify(exactly = 1) { vaultSource.deleteVaultData(USER) }
    }

    @Test
    fun `account on this phone stores everything, however its ID is written`() = runTest {
        writeAll(USER)
        writeAll(USER.uppercase())

        for (userId in listOf(USER, USER.uppercase())) {
            coVerify(exactly = 1) {
                vaultSource.saveCipher(userId, any())
                vaultSource.saveCiphers(userId, any())
                vaultSource.saveCollection(userId, any())
                vaultSource.saveFolder(userId, any())
                vaultSource.saveFolders(userId, any())
                vaultSource.saveSend(userId, any())
                vaultSource.replaceVaultData(userId, any())
                eventSource.addOrganizationEvent(userId, any())
                historySource.insertPasswordHistory(historyOf(userId))
            }
        }
    }

    @Test
    fun `write that waits for a deletion is not done after it`() = runTest {
        val deletion = CompletableDeferred<Unit>()
        launch { accountStore.withAccountCreationLock { deletion.await() } }
        runCurrent()
        launch { writeAll(USER) }
        runCurrent()

        authDiskSource.userState = null
        deletion.complete(Unit)
        testScheduler.advanceUntilIdle()

        confirmVerified(vaultSource, eventSource, historySource)
    }
}

private const val USER = "2a135b23-e1fb-42c9-bec3-573857bc8181"
private const val OTHER_USER = "b9d32ec0-6497-4582-9798-b350f53bfa02"
