package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource

/**
 * Single source of truth for classifying whether an account is a keyring account across auth,
 * user-state, and vault lock managers.
 *
 * An account is classified as keyring ONLY on its own evidence (durable keyring provenance,
 * keyring store metadata/wipe marker, or a cached key record explicitly owned by `userId`).
 * Any cache artifact without a provable owner (`CORRUPT_OR_UNOWNED`) is quietly deleted and is
 * never treated as evidence about any account.
 */
object VaultKeyringAccountPolicy {

    /**
     * Returns `true` when [userId] has account-specific keyring evidence: durable keyring
     * provenance, any keyring kind/corrupted/wipe-pending record in [vaultKeyringAccountStore],
     * or a cached key record explicitly owned by [userId] in [vaultUserKeyStore].
     */
    fun hasAccountSpecificKeyringEvidence(
        userId: String,
        authDiskSource: AuthDiskSource?,
        vaultKeyringAccountStore: VaultKeyringAccountStore?,
        vaultUserKeyStore: VaultUserKeyStore?,
    ): Boolean {
        if (authDiskSource?.hasKeyringAccountProvenance(userId) == true) return true
        if (vaultKeyringAccountStore?.isKeyringAccount(userId) == true) return true
        return vaultUserKeyStore?.hasCachedRecordForAccount(userId) == true
    }

    /**
     * Returns `true` when [userId] is classified as a keyring account on its own evidence.
     *
     * If [vaultUserKeyStore] contains an unowned or corrupt cache artifact (`CORRUPT_OR_UNOWNED`),
     * quietly removes only that unowned/corrupt cache artifact without modifying any account's
     * tokens, metadata, or provenance, and treats cache evidence for [userId] as `false`.
     */
    fun isKeyringOrCorruptedAccount(
        userId: String,
        authDiskSource: AuthDiskSource?,
        vaultKeyringAccountStore: VaultKeyringAccountStore?,
        vaultUserKeyStore: VaultUserKeyStore?,
    ): Boolean {
        if (vaultUserKeyStore?.inspectOwnershipForAccount(userId) ==
            VaultUserKeyStore.CacheOwnershipState.CORRUPT_OR_UNOWNED
        ) {
            vaultUserKeyStore.wipeCorruptOrUnowned()
        }
        return hasAccountSpecificKeyringEvidence(
            userId = userId,
            authDiskSource = authDiskSource,
            vaultKeyringAccountStore = vaultKeyringAccountStore,
            vaultUserKeyStore = vaultUserKeyStore,
        )
    }
}
