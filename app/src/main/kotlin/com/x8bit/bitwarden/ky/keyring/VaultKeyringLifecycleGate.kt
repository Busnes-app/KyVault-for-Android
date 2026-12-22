package com.x8bit.bitwarden.ky.keyring

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Single synchronous lifecycle gate and monotonic epoch coordinator for all Krotri keyring
 * sign-in, account-commit, vault-unlock, and biometric-cache transitions.
 *
 * The gate owns the canonical [currentActiveUserId] alongside monotonic epochs:
 * - [cancelEpoch]: raised on explicit sign-in cancellation, starting a new sign-in flow, or an
 *   external/direct account switch.
 * - [accountEpochs]: per-account monotonic counter raised on lock, logout, soft-logout, account
 *   removal, revocation, or switch involving that account.
 * - [unlockEpochs]: per-account monotonic counter raised whenever an in-flight unlock for that
 *   account must be invalidated (lock, switch away, logout, removal, revocation).
 *
 * Every sign-in flow captures a [FlowSnapshot] before opening the browser. When the flow commits
 * its account inside [withGate], it atomically updates [currentActiveUserId] to the target user
 * and transitions to a post-commit [FlowSnapshot] bound only to [cancelEpoch] and the target
 * account's epoch. Subsequent timeout locks or soft-logouts on the previously active account only
 * advance the previous account's epochs and never invalidate the newly committed account, while
 * any in-flight unlock for the previous account is immediately invalidated.
 *
 * Direct active-account writers (`switchAccount`, `handleLoginCommonSuccess`, `logout`, and
 * keyring commit/rollback) update [currentActiveUserId] synchronously inside [withGate]. The
 * `VaultLockManagerImpl` switch observer compares the observed active account against the gate's
 * own [currentActiveUserId]: matching transitions are already accounted for and ignored without
 * timing-dependent one-shot state, while unmatched transitions matching disk state are treated as
 * external switches and raise switch epochs.
 *
 * ### Strict Lock Ordering (Acyclic) & Deadlock-Freedom Proof
 * Never hold [gateLock] across suspending calls, network I/O, SDK crypto initialization,
 * `BiometricPrompt`, biometric AES-GCM `Cipher.doFinal`, temp-file writes/`fd.sync()`, directory
 * `force()`, or Keystore alias cleanup after a biometric save. Whenever multiple locks are held on
 * the same thread, they MUST be acquired strictly in this order:
 * 1. `VaultKeyringAccountStore.accountCreationMutex` (suspending outer `Mutex`)
 * 2. `VaultKeyringLifecycleGate.gateLock` (reentrant JVM monitor)
 * 3. Leaf locks (NEVER acquire Level 1 or Level 2, and NEVER call back into this gate):
 *    - `VaultKeyringFlowManager.lock`
 *    - `VaultKeyringAccountStore.stateLock`
 *    - `VaultKeyringSignInCoordinator.stateLock`
 *    - `VaultUserKeyStore.lock` (inside [gateLock], only atomic pointer `Files.move` on publish,
 *      `cancelSave`, and `wipeForAccount` run; encryption and staging I/O run outside [gateLock])
 *    - `SdkClientManagerImpl.userIdToClientMap` (`vaultSdkSource.clearCrypto`: in-memory map
 *      remove + native client close; stays inside [gateLock] so lock/logout and `UNLOCKED`
 *      publication are strictly atomic)
 *    - `AuthDiskSource` / `SharedPreferences` (`userState`, `storeAccountTokens`,
 *      `storeKeyringAccountProvenance`, `clearData`: stays inside [gateLock] so commit/rollback
 *      and logout cannot interleave)
 *
 * Deadlock is impossible because the lock graph is strictly acyclic (`1 -> 2 -> 3`):
 * - No Level 3 leaf lock ever acquires Level 2 (`gateLock`) or Level 1 (`accountCreationMutex`).
 * - When `authDiskSource.userState = ...` runs inside [gateLock] and triggers the synchronous
 *   `unconfinedScope` switch observer on the same thread, `withGate` re-enters the JVM monitor
 *   without blocking; any async vault DB deletion spawned from `softLogout` suspends non-blockingly
 *   on `accountCreationMutex` until Level 1 is released.
 */
@Suppress("TooManyFunctions")
class VaultKeyringLifecycleGate {

    /**
     * Snapshot of sign-in cancellation and tracked-account epochs.
     *
     * Before commit, [trackedUserId] is the active account when the flow started (or `null` if
     * signed out). After commit, [commitActiveUserForFlowInsideGate] returns a post-commit
     * snapshot whose [trackedUserId] is the committed target account so subsequent timeout locks
     * or soft-logouts on the previous account do not invalidate the newly committed account.
     */
    data class FlowSnapshot(
        val cancelEpoch: Long,
        val trackedUserId: String?,
        val trackedAccountEpoch: Long,
    ) {
        /** Alias retained for callers inspecting the initial/tracked active user ID. */
        val initialActiveUserId: String? get() = trackedUserId
    }

    /**
     * Snapshot of a single account's monotonic epoch captured at the start of a commit, unlock, or
     * biometric-cache enrollment prompt.
     */
    data class AccountSnapshot(
        val canonicalUserId: String,
        val accountEpoch: Long,
    )

    /**
     * Snapshot of a single account's monotonic epochs captured when `VaultLockManagerImpl` begins
     * unlocking a vault. Invalidated by any lock, account switch away from that user, logout,
     * account removal, or revocation.
     */
    data class UnlockSnapshot(
        val canonicalUserId: String,
        val unlockEpoch: Long,
        val accountEpoch: Long,
    )

    private val gateLock = Any()
    private val cancelEpoch = AtomicLong(0L)
    private val accountEpochs = ConcurrentHashMap<String, AtomicLong>()
    private val unlockEpochs = ConcurrentHashMap<String, AtomicLong>()
    private var activeUserInitialized: Boolean = false
    private var currentActiveUserId: String? = null

    private fun canonicalOrNull(userId: String?): String? =
        userId?.takeIf { it.isNotBlank() }?.let(VaultKeyringUuid::canonicalize)

    private fun accountEpochAtom(userId: String): AtomicLong {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        return accountEpochs.computeIfAbsent(canonical) { AtomicLong(0L) }
    }

    private fun unlockEpochAtom(userId: String): AtomicLong {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        return unlockEpochs.computeIfAbsent(canonical) { AtomicLong(0L) }
    }

    /**
     * Captures the current cancellation and active-account epochs before opening the browser.
     * When [syncActiveUser] is `true` (used at sign-in start after cancelling any prior flow) or
     * before the gate's active user has been initialized, aligns [currentActiveUserId] with
     * [activeUserId].
     */
    fun captureFlowSnapshot(
        activeUserId: String? = null,
        syncActiveUser: Boolean = false,
    ): FlowSnapshot = synchronized(gateLock) {
        val canonicalActive = canonicalOrNull(activeUserId)
        if (syncActiveUser || !activeUserInitialized) {
            currentActiveUserId = canonicalActive
            activeUserInitialized = true
        }
        FlowSnapshot(
            cancelEpoch = cancelEpoch.get(),
            trackedUserId = canonicalActive,
            trackedAccountEpoch = canonicalActive?.let { accountEpochAtom(it).get() } ?: 0L,
        )
    }

    /** Captures the current per-account epoch for [userId]. */
    fun captureAccountSnapshot(userId: String): AccountSnapshot = synchronized(gateLock) {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        AccountSnapshot(
            canonicalUserId = canonical,
            accountEpoch = accountEpochAtom(canonical).get(),
        )
    }

    /** Captures the current per-account unlock and lifecycle epochs for [userId]. */
    fun captureUnlockSnapshot(userId: String): UnlockSnapshot = synchronized(gateLock) {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        UnlockSnapshot(
            canonicalUserId = canonical,
            unlockEpoch = unlockEpochAtom(canonical).get(),
            accountEpoch = accountEpochAtom(canonical).get(),
        )
    }

    /**
     * Returns a post-commit [FlowSnapshot] tracking [original.cancelEpoch] and the newly active
     * [committedTarget] account (rather than any previously active account switched away from).
     */
    fun postCommitFlowSnapshot(
        original: FlowSnapshot,
        committedTarget: AccountSnapshot,
    ): FlowSnapshot = FlowSnapshot(
        cancelEpoch = original.cancelEpoch,
        trackedUserId = committedTarget.canonicalUserId,
        trackedAccountEpoch = committedTarget.accountEpoch,
    )

    /** Returns the gate's current active user ID; must be called inside [withGate]. */
    fun currentActiveUserIdInsideGate(): String? = synchronized(gateLock) {
        currentActiveUserId
    }

    /** Returns the current cancellation epoch (primarily for deterministic test assertions). */
    fun currentCancelEpoch(): Long = cancelEpoch.get()

    /** Returns the current per-account epoch for [userId]. */
    fun currentAccountEpoch(userId: String): Long = accountEpochAtom(userId).get()

    /**
     * Returns `true` when [snapshot] has not been invalidated by any cancel, external switch, or
     * (when [snapshot.trackedUserId] is non-null) lock/logout/removal/revocation on the tracked
     * account, and when [checkActiveUserUnchanged] is `true`, both [currentActiveUserId] (disk)
     * and the gate's owned active user still match [snapshot.trackedUserId].
     */
    @Suppress("ReturnCount")
    fun isFlowCurrent(
        snapshot: FlowSnapshot,
        currentActiveUserId: String? = null,
        checkActiveUserUnchanged: Boolean = false,
    ): Boolean {
        if (cancelEpoch.get() != snapshot.cancelEpoch) return false
        val tracked = snapshot.trackedUserId
        if (tracked != null &&
            accountEpochAtom(tracked).get() != snapshot.trackedAccountEpoch
        ) {
            return false
        }
        if (checkActiveUserUnchanged) {
            val currentCanonical = canonicalOrNull(currentActiveUserId)
            if (currentCanonical != tracked) return false
            val gateMatches = synchronized(gateLock) {
                !activeUserInitialized || this.currentActiveUserId == tracked
            }
            if (!gateMatches) return false
        }
        return true
    }

    /** Returns `true` when [snapshot]'s per-account epoch has not advanced. */
    fun isAccountCurrent(snapshot: AccountSnapshot): Boolean =
        accountEpochAtom(snapshot.canonicalUserId).get() == snapshot.accountEpoch

    /** Returns `true` when [snapshot]'s unlock and per-account epochs have not advanced. */
    fun isUnlockCurrent(snapshot: UnlockSnapshot): Boolean =
        unlockEpochAtom(snapshot.canonicalUserId).get() == snapshot.unlockEpoch &&
            accountEpochAtom(snapshot.canonicalUserId).get() == snapshot.accountEpoch

    /**
     * Atomically bumps [cancelEpoch] before acquiring [gateLock] so any commit currently executing
     * inside [withGate] observes the cancellation immediately and rolls back.
     */
    fun requestCancel(): Long = cancelEpoch.incrementAndGet()

    /**
     * Atomically bumps per-account and unlock epochs for [userId] before acquiring [gateLock] so
     * any in-flight commit, unlock, or biometric save for [userId] observes the invalidation
     * immediately without disturbing an unrelated account's post-commit flow.
     */
    fun requestAccountInvalidation(userId: String?): Long {
        if (!userId.isNullOrBlank()) {
            unlockEpochAtom(userId).incrementAndGet()
            return accountEpochAtom(userId).incrementAndGet()
        }
        return cancelEpoch.get()
    }

    /**
     * Atomically bumps switch epochs before acquiring [gateLock] during an explicit account switch
     * so any in-flight sign-in commit observes the switch immediately and rolls back.
     */
    fun requestAccountSwitch(previousUserId: String?, newActiveUserId: String?): Long {
        if (!previousUserId.isNullOrBlank()) {
            accountEpochAtom(previousUserId).incrementAndGet()
            unlockEpochAtom(previousUserId).incrementAndGet()
        }
        if (!newActiveUserId.isNullOrBlank() &&
            !VaultKeyringUuid.equalsCanonical(previousUserId, newActiveUserId)
        ) {
            accountEpochAtom(newActiveUserId).incrementAndGet()
            unlockEpochAtom(newActiveUserId).incrementAndGet()
        }
        return cancelEpoch.incrementAndGet()
    }

    /**
     * Runs [block] while holding [gateLock] (Level 2). Never run suspending calls, network I/O,
     * SDK crypto initialization, or biometric encryption inside.
     */
    fun <T> withGate(block: () -> T): T = synchronized(gateLock) { block() }

    /**
     * Atomically records this flow's own active-account commit inside [withGate] before writing
     * `authDiskSource.userState`, invalidates any in-flight unlock for [fromUserId] when switching
     * away from a different user, and returns the post-commit [FlowSnapshot] bound solely to
     * [toUserId] and [originalFlowSnapshot.cancelEpoch].
     */
    fun commitActiveUserForFlowInsideGate(
        fromUserId: String?,
        toUserId: String,
        originalFlowSnapshot: FlowSnapshot,
        targetAccountSnapshot: AccountSnapshot,
    ): FlowSnapshot = synchronized(gateLock) {
        val canonicalFrom = canonicalOrNull(fromUserId)
        val canonicalTo = VaultKeyringUuid.canonicalize(toUserId)
        if (canonicalFrom != null && canonicalFrom != canonicalTo) {
            unlockEpochAtom(canonicalFrom).incrementAndGet()
        }
        currentActiveUserId = canonicalTo
        activeUserInitialized = true
        postCommitFlowSnapshot(
            original = originalFlowSnapshot,
            committedTarget = targetAccountSnapshot,
        )
    }

    /**
     * Restores [currentActiveUserId] inside [withGate] when a flow's account commit rolls back.
     */
    fun restoreActiveUserOnRollbackInsideGate(previousActiveUserId: String?) {
        synchronized(gateLock) {
            currentActiveUserId = canonicalOrNull(previousActiveUserId)
            activeUserInitialized = true
        }
    }

    /**
     * Records a direct active-account update inside [withGate] (such as logout auto-switching to a
     * remaining account or clearing `userState` to `null`) without bumping unrelated accounts.
     */
    fun setActiveUserInsideGate(activeUserId: String?) {
        synchronized(gateLock) {
            val canonicalNew = canonicalOrNull(activeUserId)
            val previous = currentActiveUserId
            if (activeUserInitialized && previous != null && previous != canonicalNew) {
                unlockEpochAtom(previous).incrementAndGet()
            }
            currentActiveUserId = canonicalNew
            activeUserInitialized = true
        }
    }

    /**
     * Must be called inside [withGate] when `VaultLockManagerImpl` observes an active-account
     * switch from [previousUserId] to [observedNewUserId].
     *
     * Because the gate owns [currentActiveUserId], this needs no timing-dependent one-shot state:
     * - If [observedNewUserId] already equals the gate's [currentActiveUserId], the switch was
     *   already recorded synchronously by the committing or direct path (even if the observer ran
     *   late after being paused); only [previousUserId]'s unlock epoch is ensured bumped.
     * - If [observedNewUserId] differs from [currentActiveUserId] AND matches
     *   [actualDiskActiveUserId], it is an untracked external `userState` switch: update
     *   [currentActiveUserId] and raise full switch epochs.
     * - If [observedNewUserId] differs from both [currentActiveUserId] and
     *   [actualDiskActiveUserId], it is a stale delayed emission superseded by a newer direct
     *   switch: do not overwrite [currentActiveUserId].
     */
    fun onObservedUserSwitchInsideGate(
        previousUserId: String,
        observedNewUserId: String,
        actualDiskActiveUserId: String? = observedNewUserId,
    ) {
        synchronized(gateLock) {
            val canonicalPrev = VaultKeyringUuid.canonicalize(previousUserId)
            val canonicalObservedNew = VaultKeyringUuid.canonicalize(observedNewUserId)
            val canonicalDiskActive = canonicalOrNull(actualDiskActiveUserId)

            if (activeUserInitialized && currentActiveUserId == canonicalObservedNew) {
                if (canonicalPrev != canonicalObservedNew) {
                    unlockEpochAtom(canonicalPrev).incrementAndGet()
                }
                return
            }

            if (activeUserInitialized &&
                canonicalDiskActive != null &&
                canonicalObservedNew != canonicalDiskActive
            ) {
                // Stale delayed observer delivery superseded by a newer direct switch.
                return
            }

            unlockEpochAtom(canonicalPrev).incrementAndGet()
            bumpAccountSwitchInsideGate(
                previousUserId = canonicalPrev,
                newActiveUserId = canonicalObservedNew,
            )
        }
    }

    /**
     * Must be called inside [withGate] on sign-in cancellation.
     */
    fun bumpSignInCancelledInsideGate() {
        cancelEpoch.incrementAndGet()
    }

    /**
     * Must be called inside [withGate] during an explicit or external account switch so the epoch
     * bump, gate active user, and `userState` update are atomic.
     */
    fun bumpAccountSwitchInsideGate(previousUserId: String?, newActiveUserId: String?) {
        synchronized(gateLock) {
            if (!previousUserId.isNullOrBlank()) {
                accountEpochAtom(previousUserId).incrementAndGet()
                unlockEpochAtom(previousUserId).incrementAndGet()
            }
            if (!newActiveUserId.isNullOrBlank() &&
                !VaultKeyringUuid.equalsCanonical(previousUserId, newActiveUserId)
            ) {
                accountEpochAtom(newActiveUserId).incrementAndGet()
                unlockEpochAtom(newActiveUserId).incrementAndGet()
            }
            currentActiveUserId = canonicalOrNull(newActiveUserId)
            activeUserInitialized = true
            cancelEpoch.incrementAndGet()
        }
    }

    /**
     * Must be called inside [withGate] during a vault lock so the epoch bump, `clearCrypto`,
     * and `UNLOCKED` removal are atomic.
     */
    fun bumpVaultLockedInsideGate(userId: String) {
        accountEpochAtom(userId).incrementAndGet()
        unlockEpochAtom(userId).incrementAndGet()
    }

    /**
     * Must be called inside [withGate] during logout, soft-logout, account removal, or revocation.
     * Bumps only [userId]'s account and unlock epochs so a switched-away user's immediate timeout
     * soft-logout does not invalidate an unrelated newly active account's post-commit flow.
     */
    fun bumpAccountInvalidatedInsideGate(userId: String) {
        accountEpochAtom(userId).incrementAndGet()
        unlockEpochAtom(userId).incrementAndGet()
    }

    /** Synchronously invalidates any in-flight flow for [userId] on logout, removal, or wipe. */
    fun onAccountInvalidated(userId: String) {
        requestAccountInvalidation(userId)
        synchronized(gateLock) {
            bumpAccountInvalidatedInsideGate(userId)
        }
    }
}
