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
     * user is being logged out. A Krotri keyring account is only paused, see
     * [pauseKeyringAccount], unless the user asked for the logout.
     */
    fun logout(userId: String, reason: LogoutReason)

    /**
     * Partially logs out the given [userId]. All data for the given [userId] will be removed with
     * the exception of basic account data. The [reason] indicates why the user is being logged out.
     * A Krotri keyring account is only paused unless its own timeout action asked for this.
     */
    fun softLogout(userId: String, reason: LogoutReason)

    /**
     * Locks a Krotri keyring account until the user signs in to it again, or for
     * [LogoutReason.OrganizationSuspended] until the server accepts it again. Deletes nothing: its
     * cached key, tokens and encrypted vault stay on the device.
     */
    fun pauseKeyringAccount(userId: String, reason: LogoutReason)

    /**
     * Deletes the local data of a Krotri keyring account because the server confirmed that it was
     * disabled or removed. Only pauses it while that is switched off, or if the deletion can't be
     * recorded first; the next answer tries again.
     */
    fun endKeyringAccount(userId: String)
}
