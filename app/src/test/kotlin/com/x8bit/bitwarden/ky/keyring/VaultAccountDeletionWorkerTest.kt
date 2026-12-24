package com.x8bit.bitwarden.ky.keyring

import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequest
import androidx.work.WorkManager
import com.x8bit.bitwarden.data.auth.manager.UserLogoutManager
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.unmockkObject
import io.mockk.verify
import io.mockk.verifyOrder
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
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
    fun `what is left is started at once and then waited for`() = runTest {
        launch {
            delay(30_000L)
            pending = emptyList()
        }

        assertTrue(finishAccountDeletions(logoutManager, accountStore))

        assertEquals(30_000L, currentTime)
        verify(exactly = 1) { logoutManager.resumePendingSignOuts() }
    }

    @Test
    fun `deletion that failed before the job ran is finished without waiting`() = runTest {
        isRetryUseful = true

        assertTrue(finishAccountDeletions(logoutManager, accountStore))

        assertEquals(0L, currentTime)
    }

    @Test
    fun `failed deletion is tried once more, then again by a later run`() = runTest {
        assertFalse(finishAccountDeletions(logoutManager, accountStore))
        assertEquals(60_000L, currentTime)
        verify(exactly = 1) { logoutManager.resumePendingSignOuts() }

        isRetryUseful = true
        assertTrue(finishAccountDeletions(logoutManager, accountStore))
    }

    @Test
    fun `new end replaces a job that waits, a start of the app keeps it`() {
        val workManager = mockk<WorkManager>(relaxed = true)
        mockkObject(WorkManager.Companion)
        try {
            every { WorkManager.getInstance(any()) } returns workManager
            scheduleAccountDeletion(context = mockk(), isNew = true)
            scheduleAccountDeletion(context = mockk(), isNew = false)
        } finally {
            unmockkObject(WorkManager.Companion)
        }
        verifyOrder {
            workManager
                .enqueueUniqueWork(any(), ExistingWorkPolicy.REPLACE, any<OneTimeWorkRequest>())
            workManager
                .enqueueUniqueWork(any(), ExistingWorkPolicy.KEEP, any<OneTimeWorkRequest>())
        }
    }
}
