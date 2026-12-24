package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.data.auth.manager.UserLogoutManager
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class VaultAccountDeletionWorkerTest {
    private var pending = listOf("user")
    private var isRetryUseful = false
    private val accountStore = mockk<VaultKeyringAccountStore> {
        every { pendingSignOuts() } answers { pending }
    }
    private val logoutManager = mockk<UserLogoutManager> {
        every { resumePendingSignOuts() } answers { if (isRetryUseful) pending = emptyList() }
    }

    @Test
    fun `deletion under way is waited for and not started twice`() = runTest {
        launch {
            delay(30_000L)
            pending = emptyList()
        }

        assertTrue(finishAccountDeletions(logoutManager, accountStore))

        verify(exactly = 0) { logoutManager.resumePendingSignOuts() }
    }

    @Test
    fun `failed deletion is tried once more, then again by a later run`() = runTest {
        assertFalse(finishAccountDeletions(logoutManager, accountStore))
        verify(exactly = 1) { logoutManager.resumePendingSignOuts() }

        isRetryUseful = true
        assertTrue(finishAccountDeletions(logoutManager, accountStore))
    }
}
