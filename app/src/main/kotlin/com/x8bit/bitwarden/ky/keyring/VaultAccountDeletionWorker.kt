package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.x8bit.bitwarden.data.auth.manager.UserLogoutManager
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull

private const val WORK_NAME = "ky_vault_account_deletion"
private const val WAIT_LIMIT_MS = 60_000L
private const val WAIT_POLL_MS = 100L

/**
 * Keeps the app running until the data of an ended account is verified gone, and tries again
 * later if it isn't. The hourly check can't do that: its timetable ends with the last account.
 */
class VaultAccountDeletionWorker(
    appContext: Context,
    workerParams: WorkerParameters,
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        val dependencies = EntryPointAccessors
            .fromApplication(applicationContext, Dependencies::class.java)
        val isFinished = finishAccountDeletions(
            // First: creating it resumes what an earlier start of the app left unfinished.
            logoutManager = dependencies.userLogoutManager(),
            accountStore = dependencies.vaultKeyringAccountStore(),
        )
        return if (isFinished) Result.success() else Result.retry()
    }

    /** What the worker needs, because Android creates it and not Hilt. */
    @EntryPoint
    @InstallIn(SingletonComponent::class)
    interface Dependencies {
        /** Deletes the accounts. */
        fun userLogoutManager(): UserLogoutManager

        /** Knows which deletions are unfinished. */
        fun vaultKeyringAccountStore(): VaultKeyringAccountStore
    }
}

/** Waits for the deletions under way and tries failed ones once more. Returns whether all ended. */
internal suspend fun finishAccountDeletions(
    logoutManager: UserLogoutManager,
    accountStore: VaultKeyringAccountStore,
): Boolean {
    if (accountStore.awaitNoPendingSignOuts()) return true
    logoutManager.resumePendingSignOuts()
    return accountStore.awaitNoPendingSignOuts()
}

private suspend fun VaultKeyringAccountStore.awaitNoPendingSignOuts(): Boolean =
    withTimeoutOrNull(WAIT_LIMIT_MS) {
        while (pendingSignOuts().isNotEmpty()) delay(WAIT_POLL_MS)
        true
    } ?: false

/**
 * Runs [VaultAccountDeletionWorker] soon, also after a restart of the phone. With [isNew], a job
 * that waits to try again for an earlier account is replaced, so this one doesn't wait with it.
 * The job only waits for the deletions, which don't run in it, so replacing it interrupts none, and
 * the new job covers every account. Otherwise a job that exists already is kept.
 */
internal fun scheduleAccountDeletion(context: Context, isNew: Boolean) {
    WorkManager.getInstance(context).enqueueUniqueWork(
        WORK_NAME,
        if (isNew) ExistingWorkPolicy.REPLACE else ExistingWorkPolicy.KEEP,
        OneTimeWorkRequestBuilder<VaultAccountDeletionWorker>().build(),
    )
}
