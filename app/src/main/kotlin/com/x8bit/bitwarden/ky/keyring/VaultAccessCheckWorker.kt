package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequest
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.components.SingletonComponent
import java.util.concurrent.TimeUnit
import kotlin.random.Random

private const val WORK_NAME = "ky_vault_access_check"
private const val INTERVAL_MINUTES = 60L

/** Runs [VaultAccessCheck] in the background. */
class VaultAccessCheckWorker(
    appContext: Context,
    workerParams: WorkerParameters,
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        val check = EntryPointAccessors
            .fromApplication(applicationContext, Dependencies::class.java)
            .vaultAccessCheck()
        return when (check.run()) {
            VaultAccessCheck.Outcome.DONE -> Result.success()
            // Waits an hour, then twice as long each time, up to WorkManager's five hours.
            VaultAccessCheck.Outcome.BUSY -> Result.retry()
        }
    }

    /** What the worker needs, because Android creates it and not Hilt. */
    @EntryPoint
    @InstallIn(SingletonComponent::class)
    interface Dependencies {
        /** The check to run. */
        fun vaultAccessCheck(): VaultAccessCheck
    }
}

/** [VaultAccessCheck.Schedule] with WorkManager, which also keeps it across a restart. */
class WorkManagerAccessCheckSchedule(
    private val context: Context,
) : VaultAccessCheck.Schedule {
    override fun start() {
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            accessCheckRequest(),
        )
    }

    override fun stop() {
        WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
    }
}

/** An hourly request whose first run is at a random minute, so not all phones ask at once. */
internal fun accessCheckRequest(): PeriodicWorkRequest =
    PeriodicWorkRequestBuilder<VaultAccessCheckWorker>(INTERVAL_MINUTES, TimeUnit.MINUTES)
        .setInitialDelay(Random.nextLong(until = INTERVAL_MINUTES * 60L), TimeUnit.SECONDS)
        .setConstraints(
            Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build(),
        )
        .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, INTERVAL_MINUTES, TimeUnit.MINUTES)
        .build()
