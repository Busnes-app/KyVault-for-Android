package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource

/**
 * Single source of truth for classifying whether an account must be treated as a keyring account
 * (or fails closed due to a keyring metadata/cache anomaly) across auth, user-state, and vault
 * lock managers.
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
        return vaultUserKeyStore?.inspectOwnershipForAccount(userId) ==
            VaultUserKeyStore.CacheOwnershipState.OWNED_BY_USER
    }

    /**
     * Returns `true` when [userId] is a valid keyring account OR must fail closed because of
     * missing/corrupted keyring metadata, unfinished wipe, or unprovable/corrupt cached keyring
     * material.
     *
     * Multi-account safe: a valid cache owned by a different account (`OWNED_BY_OTHER`) returns
     * `false` for an ordinary account.
     */
    fun isKeyringOrCorruptedAccount(
        userId: String,
        authDiskSource: AuthDiskSource?,
        vaultKeyringAccountStore: VaultKeyringAccountStore?,
        vaultUserKeyStore: VaultUserKeyStore?,
    ): Boolean {
        if (authDiskSource?.hasKeyringAccountProvenance(userId) == true) return true
        if (vaultKeyringAccountStore?.isKeyringAccount(userId) == true) return true
        val hasValidKind = vaultKeyringAccountStore?.hasValidKindRecord(userId) == true
        return !hasValidKind &&
            vaultUserKeyStore?.hasUnprovableOrOwnedCacheForAccount(userId) == true
    }

    /**
     * Returns `true` when [userId] is failing closed due to a keyring anomaly (corrupt/unowned
     * cache, or keyring provenance/metadata/owned cache without a complete valid kind record)
     * rather than a healthy keyring account.
     */
    fun isKeyringAnomaly(
        userId: String,
        authDiskSource: AuthDiskSource?,
        vaultKeyringAccountStore: VaultKeyringAccountStore?,
        vaultUserKeyStore: VaultUserKeyStore?,
    ): Boolean {
        if (vaultUserKeyStore?.inspectOwnershipForAccount(userId) ==
            VaultUserKeyStore.CacheOwnershipState.CORRUPT_OR_UNOWNED
        ) {
            return true
        }
        val hasEvidence = hasAccountSpecificKeyringEvidence(
            userId = userId,
            authDiskSource = authDiskSource,
            vaultKeyringAccountStore = vaultKeyringAccountStore,
            vaultUserKeyStore = vaultUserKeyStore,
        )
        return hasEvidence && vaultKeyringAccountStore?.hasValidKindRecord(userId) != true
    }
}
