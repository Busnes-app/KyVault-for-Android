package com.x8bit.bitwarden.ky.keyring

/** The server accepts [userId] right now, or in a request sent at [at]. */
internal fun VaultKeyringAccountStore.acceptNow(
    userId: String,
    at: VaultAccessClock.PhoneTime? = currentTime(),
) = prepareAccess(userId, at).use { confirmAccess(userId, it) }

/** The last steps of a complete sign-in of [userId]. */
internal fun VaultKeyringAccountStore.completeSignIn(userId: String) {
    commitSignIn(userId)
    acceptNow(userId)
}
