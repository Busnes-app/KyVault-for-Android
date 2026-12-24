package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.manager.toast.ToastManager
import com.bitwarden.data.manager.appstate.AppStateManager
import com.bitwarden.data.manager.appstate.model.AppForegroundState
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore.EndedNotice
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Asks the server every hour whether the Krotri keyring accounts on this phone still have access,
 * also while they are locked or paused and the app isn't open. [requestStatus] only reads: it uses
 * no token up, starts no new 24 hours and doesn't keep the sign-in in use. A token refresh follows
 * a `401`, and a `204` once the last success is six hours old, because the server ends a sign-in
 * that wasn't refreshed for eight. [AuthRepository.refreshAccessTokenSynchronously] is the one
 * place that acts on an answer. Every other answer, and none, changes nothing.
 */
class VaultAccessCheck(
    private val authDiskSource: AuthDiskSource,
    private val authRepository: AuthRepository,
    private val accountStore: VaultKeyringAccountStore,
    private val appStateManager: AppStateManager,
    private val toastManager: ToastManager,
    private val schedule: Schedule,
    private val dispatcherManager: DispatcherManager,
    private val requestStatus: (refreshToken: String) -> VaultKeyringApiClient.DeviceStatus?,
) {
    private val unconfinedScope = CoroutineScope(dispatcherManager.unconfined)

    /** Android's timetable for [run]. */
    interface Schedule {
        /** Runs the check every hour. Keeps a timetable that already exists. */
        fun start()

        /** Ends the timetable. */
        fun stop()
    }

    /** What [run] found out about the server, not about an account. */
    enum class Outcome {
        /** The server answered, or can't be reached from here. */
        DONE,

        /** The server asked for fewer requests (`429` or `503`). */
        BUSY,
    }

    /** Keeps the timetable for as long as there is a keyring account on this phone. */
    fun initialize() {
        authDiskSource
            .userStateFlow
            .map { keyringAccounts().isNotEmpty() }
            .distinctUntilChanged()
            .onEach { hasAccounts -> if (hasAccounts) schedule.start() else schedule.stop() }
            .launchIn(unconfinedScope)
        merge(
            appStateManager.appForegroundStateFlow,
            // For an app that is open while the account ends.
            accountStore.finishedSignOutFlow.map { appStateManager.appForegroundStateFlow.value },
        )
            .filter { it == AppForegroundState.FOREGROUNDED }
            .mapNotNull { accountStore.takeEndedNotice() }
            .onEach { notice ->
                val message = when (notice) {
                    EndedNotice.DELETED -> DELETED_MESSAGE
                    EndedNotice.INCOMPLETE -> INCOMPLETE_MESSAGE
                }
                withContext(dispatcherManager.main) { toastManager.show(message = message) }
            }
            .launchIn(unconfinedScope)
    }

    /**
     * Asks once for each account and returns when the answers are handled, also a deletion. After
     * that, Android may stop the app.
     */
    suspend fun run(): Outcome = withContext(dispatcherManager.io) {
        val isBusy = keyringAccounts()
            .map { userId ->
                val status = authDiskSource
                    .getAccountTokens(userId = userId)
                    ?.refreshToken
                    ?.let(requestStatus)
                    ?.statusCode
                val isRefreshNeeded = status == HTTP_UNAUTHORIZED ||
                    status == HTTP_NO_CONTENT && accountStore.isRefreshDue(userId)
                if (isRefreshNeeded) {
                    authRepository.refreshAccessTokenSynchronously(userId = userId)
                }
                awaitDeletion(userId = userId)
                status in BUSY_CODES
            }
            .any { it }
        if (isBusy) Outcome.BUSY else Outcome.DONE
    }

    private fun keyringAccounts(): List<String> = authDiskSource
        .userState
        ?.accounts
        ?.keys
        .orEmpty()
        .filter {
            accountStore.isKeyringAccount(it) || authDiskSource.hasKeyringAccountProvenance(it)
        }

    private suspend fun awaitDeletion(userId: String) {
        withTimeoutOrNull(DELETION_LIMIT_MS) {
            while (accountStore.isSignOutPending(userId)) delay(DELETION_POLL_MS)
        }
    }

    private companion object {
        const val DELETION_LIMIT_MS = 60_000L
        const val DELETION_POLL_MS = 100L
        const val HTTP_NO_CONTENT = 204
        const val HTTP_UNAUTHORIZED = 401
        val BUSY_CODES: Set<Int?> = setOf(429, 503)

        // Android cuts a toast after two lines.
        const val DELETED_MESSAGE =
            "Your account was disabled or removed. Its vault was deleted from this phone."
        const val INCOMPLETE_MESSAGE =
            "Your account was disabled or removed. Not all of its data is deleted yet."
    }
}
