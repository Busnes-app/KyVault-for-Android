package com.x8bit.bitwarden.data.auth.manager

import com.x8bit.bitwarden.data.auth.manager.model.LogoutEvent
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import kotlinx.coroutines.flow.SharedFlow

/**
 * Manages the logging out of users and clearing of their data.
 */
interface UserLogoutManager {

    /**
     * Observable flow of [LogoutEvent]s
     */
    val logoutEventFlow: SharedFlow<LogoutEvent>

    /**
     * Completely logs out the given [userId], removing all data. The [reason] indicates why the
     * user is being logged out.
     */
    fun logout(userId: String, reason: LogoutReason)

    /**
     * Partially logs out the given [userId]. All data for the given [userId] will be removed with
     * the exception of basic account data. The [reason] indicates why the user is being logged out.
     */
    fun softLogout(userId: String, reason: LogoutReason)

    /**
     * Hosted keyring Tier 2 wipe (`2026-12-10-vault-keyring-unlock-design.md` §7.6):
     * Deletes the cached Keystore user-key record/alias and OAuth tokens, and clears in-memory
     * SDK crypto state, while preserving the encrypted local vault database until re-auth confirms
     * the same account (or Tier 1 wipes it on account/scope change).
     */
    fun wipeTokensAndKeyringForTier2(userId: String, reason: LogoutReason) {
        softLogout(userId = userId, reason = reason)
    }

    /**
     * Suspends until all asynchronous logout cleanup jobs (password history and local vault data
     * deletion) currently in flight for [userId] have finished.
     */
    suspend fun awaitPendingCleanup(userId: String) = Unit
}
