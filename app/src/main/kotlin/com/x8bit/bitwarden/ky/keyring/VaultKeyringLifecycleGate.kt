package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.BuildConfig
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong

/**
 * Single synchronous lifecycle gate and monotonic epoch coordinator for all Krotri keyring
 * sign-in, account-commit, token-refresh, vault-unlock, and biometric-cache transitions.
 *
 * The gate owns the canonical [currentActiveUserId] alongside four orthogonal monotonic epochs:
 * - [userCancelEpoch]: raised ONLY on explicit sign-in cancellation (`cancelSignIn`,
 *   `cancelPendingFlow`) or starting a new sign-in flow (`startSignIn`).
 * - [switchEpoch]: raised ONLY on an explicit or external active-account switch
 *   (`switchAccount`, ordinary login switching the active user, or an untracked external
 *   `userState` change observed by `VaultLockManagerImpl`).
 * - [sessionEpochs]: per-account monotonic counter raised ONLY on logout, soft-logout, account
 *   removal, wipe, or revocation of **that** account — NEVER on a plain vault lock or account
 *   switch. Used by token refresh (`AuthRepositoryImpl.refreshAccessTokenSynchronously`) and as
 *   part of commit / unlock / biometric checks.
 * - [unlockEpochs]: per-account monotonic counter raised on vault lock, switch away from that
 *   account, logout, soft-logout, account removal, wipe, or revocation of **that** account.
 *
 * Every sign-in flow captures a pre-commit [FlowSnapshot] before opening the browser. Pre-commit
 * snapshots track only [userCancelEpoch] and [switchEpoch] (plus untracked external switches), so
 * a background timeout lock or logout on an unrelated active account `A` while the Custom Tab is
 * open never aborts a sign-in flow adding or unlocking `B`. When the flow commits `B` inside
 * [withGate], [commitActiveUserForFlowInsideGate] atomically updates [currentActiveUserId] to `B`
 * and returns a post-commit [FlowSnapshot] bound to [userCancelEpoch], [switchEpoch], and `B`'s
 * own [sessionEpochs] and [unlockEpochs].
 *
 * ### Strict Lock Ordering (Acyclic) & Deadlock-Freedom Proof
 * Never hold [gateLock] across suspending calls, network I/O, SDK crypto initialization,
 * `BiometricPrompt`, biometric AES-GCM `Cipher.doFinal`, temp-file writes/`fd.sync()`, directory
 * `force()`, or Keystore alias cleanup after a biometric save. Whenever multiple locks are held on
 * the same thread, they MUST be acquired strictly in this order:
 * 1. `VaultKeyringAccountStore.accountCreationMutex` (suspending outer `Mutex`)
 * 2. `VaultKeyringLifecycleGate.gateLock` (reentrant JVM monitor)
 * 3. `VaultKeyringFlowManager.lock` and `VaultKeyringSignInCoordinator.stateLock` (NEVER acquire
 *    Level 1 or Level 2, and NEVER call back into [VaultKeyringLifecycleGate])
 * 4. Leaf storage / SDK locks (NEVER acquire Levels 1–3):
 *    - `VaultKeyringAccountStore.stateLock` (note: `withAccountRegistrationLock` releases
 *      `stateLock` before invoking its `block`)
 *    - `VaultUserKeyStore.lock` (inside [gateLock], only atomic pointer `Files.move` on publish,
 *      `cancelSave`, and `wipeForAccount` run; encryption and staging I/O run outside [gateLock])
 *    - `SdkClientManagerImpl.userIdToClientMap` (`vaultSdkSource.clearCrypto`: in-memory map
 *      remove + native client close; stays inside [gateLock] so lock/logout and `UNLOCKED`
 *      publication are strictly atomic)
 *    - `AuthDiskSource` / `SharedPreferences` (`userState`, `storeAccountTokens`,
 *      `storeKeyringAccountProvenance`, `clearData`: stays inside [gateLock] so commit/rollback
 *      and logout cannot interleave)
 *
 * In debug and unit-test builds (`BuildConfig.DEBUG`), Level 3/4 monitors register via
 * [registerDisallowedOuterLock], and every acquisition of [gateLock] fails fast via
 * `Thread.holdsLock` if any registered inner lock is already held on the calling thread.
 *
 * Deadlock is impossible because the lock graph is strictly acyclic (`1 -> 2 -> 3 -> 4`):
 * - No Level 3 or Level 4 lock ever acquires Level 2 (`gateLock`) or Level 1
 *   (`accountCreationMutex`).
 * - When `authDiskSource.userState = ...` runs inside [gateLock] and triggers the synchronous
 *   `unconfinedScope` switch observer on the same thread, `withGate` re-enters the JVM monitor
 *   without blocking; any async vault DB deletion spawned from `softLogout` suspends non-blockingly
 *   on `accountCreationMutex` until Level 1 is released.
 */
@Suppress("TooManyFunctions")
class VaultKeyringLifecycleGate {

    /** Categorizes whether a sign-in flow is still live, explicitly cancelled, or interrupted. */
    enum class FlowStatus {
        /** Flow is still valid and may continue. */
        CURRENT,

        /** Flow was explicitly cancelled by `cancelSignIn()` or superseded by a new `startSignIn()`. */
        CANCELLED,

        /** Flow was interrupted by an account switch, target logout/removal/revocation, or post-commit target lock. */
        INTERRUPTED,
    }

    /**
     * Snapshot of sign-in flow epochs.
     *
     * Before commit (`committedUserId == null`), the flow depends only on [userCancelEpoch] and
     * [switchEpoch] — never on [initialActiveUserId]'s lock or session epochs, so an unrelated
     * active account locking or logging out in the background while the browser is open cannot
     * abort the flow.
     *
     * After commit (`committedUserId != null`), [commitActiveUserForFlowInsideGate] binds the
     * snapshot to [committedUserId]'s own [committedSessionEpoch] and [committedUnlockEpoch] in
     * addition to [userCancelEpoch] and [switchEpoch].
     */
    data class FlowSnapshot(
        val userCancelEpoch: Long,
        val switchEpoch: Long,
        val initialActiveUserId: String?,
        val committedUserId: String? = null,
        val committedSessionEpoch: Long = 0L,
        val committedUnlockEpoch: Long = 0L,
    ) {
        val trackedUserId: String? get() = committedUserId ?: initialActiveUserId
    }

    /**
     * Snapshot of a single account's session-invalidation epoch. Advances ONLY on logout,
     * soft-logout, account removal, wipe, or revocation of [canonicalUserId] — NEVER on a vault
     * lock or account switch.
     */
    data class SessionSnapshot(
        val canonicalUserId: String,
        val sessionEpoch: Long,
    )

    /**
     * Snapshot of a single account's monotonic unlock and session epochs captured when
     * `VaultLockManagerImpl` begins unlocking a vault. Invalidated by any lock, account switch
     * away from that user, logout, soft-logout, account removal, wipe, or revocation.
     */
    data class UnlockSnapshot(
        val canonicalUserId: String,
        val unlockEpoch: Long,
        val sessionEpoch: Long,
    )

    private val gateLock = Any()
    private val disallowedOuterLocks = CopyOnWriteArrayList<Pair<String, Any>>()
    private val enforceLockOrder: Boolean = BuildConfig.DEBUG
    private val userCancelEpoch = AtomicLong(0L)
    private val switchEpoch = AtomicLong(0L)
    private val sessionEpochs = ConcurrentHashMap<String, AtomicLong>()
    private val unlockEpochs = ConcurrentHashMap<String, AtomicLong>()
    private var activeUserInitialized: Boolean = false
    private var currentActiveUserId: String? = null

    /**
     * Registers a lower-level monitor (e.g., `VaultKeyringFlowManager.lock`,
     * `VaultKeyringSignInCoordinator.stateLock`) that MUST NEVER be held when requesting
     * [gateLock]. Enforced in debug and unit-test builds via `Thread.holdsLock`.
     */
    fun registerDisallowedOuterLock(name: String, monitor: Any) {
        if (!enforceLockOrder) return
        if (disallowedOuterLocks.none { it.second === monitor }) {
            disallowedOuterLocks.add(name to monitor)
        }
    }

    private fun <T> withGateLock(block: () -> T): T {
        if (enforceLockOrder) {
            for ((name, monitor) in disallowedOuterLocks) {
                check(!Thread.holdsLock(monitor)) {
                    "Lock-order violation: VaultKeyringLifecycleGate.gateLock requested while " +
                        "$name is already held on thread ${Thread.currentThread().name}."
                }
            }
        }
        return synchronized(gateLock) { block() }
    }

    private fun canonicalOrNull(userId: String?): String? =
        userId?.takeIf { it.isNotBlank() }?.let(VaultKeyringUuid::canonicalize)

    private fun sessionEpochAtom(userId: String): AtomicLong {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        return sessionEpochs.computeIfAbsent(canonical) { AtomicLong(0L) }
    }

    private fun unlockEpochAtom(userId: String): AtomicLong {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        return unlockEpochs.computeIfAbsent(canonical) { AtomicLong(0L) }
    }

    /**
     * Captures the current pre-commit flow epochs before opening the browser. When
     * [syncActiveUser] is `true` (used at sign-in start after cancelling any prior flow) or before
     * the gate's active user has been initialized, aligns [currentActiveUserId] with
     * [activeUserId].
     */
    fun captureFlowSnapshot(
        activeUserId: String? = null,
        syncActiveUser: Boolean = false,
    ): FlowSnapshot = withGateLock {
        val canonicalActive = canonicalOrNull(activeUserId)
        if (syncActiveUser || !activeUserInitialized) {
            currentActiveUserId = canonicalActive
            activeUserInitialized = true
        }
        FlowSnapshot(
            userCancelEpoch = userCancelEpoch.get(),
            switchEpoch = switchEpoch.get(),
            initialActiveUserId = canonicalActive,
        )
    }

    /**
     * Captures the current per-account session-invalidation epoch for [userId]. Moves ONLY on
     * logout, soft-logout, account removal, wipe, or revocation of [userId].
     */
    fun captureSessionSnapshot(userId: String): SessionSnapshot = withGateLock {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        SessionSnapshot(
            canonicalUserId = canonical,
            sessionEpoch = sessionEpochAtom(canonical).get(),
        )
    }

    /** Captures the current per-account unlock and session epochs for [userId]. */
    fun captureUnlockSnapshot(userId: String): UnlockSnapshot = withGateLock {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        UnlockSnapshot(
            canonicalUserId = canonical,
            unlockEpoch = unlockEpochAtom(canonical).get(),
            sessionEpoch = sessionEpochAtom(canonical).get(),
        )
    }

    /**
     * Returns a post-commit [FlowSnapshot] tracking [original.userCancelEpoch],
     * [original.switchEpoch], and the newly committed [committedTarget] account's session and
     * unlock epochs.
     */
    fun postCommitFlowSnapshot(
        original: FlowSnapshot,
        committedTarget: SessionSnapshot,
        committedUnlockEpoch: Long = unlockEpochAtom(committedTarget.canonicalUserId).get(),
    ): FlowSnapshot = FlowSnapshot(
        userCancelEpoch = original.userCancelEpoch,
        switchEpoch = original.switchEpoch,
        initialActiveUserId = original.initialActiveUserId,
        committedUserId = committedTarget.canonicalUserId,
        committedSessionEpoch = committedTarget.sessionEpoch,
        committedUnlockEpoch = committedUnlockEpoch,
    )

    /** Returns the gate's current active user ID; must be called inside [withGate]. */
    fun currentActiveUserIdInsideGate(): String? = withGateLock {
        currentActiveUserId
    }

    /** Returns the current cancellation epoch (primarily for deterministic test assertions). */
    fun currentCancelEpoch(): Long = userCancelEpoch.get()

    /** Returns the current per-account session-invalidation epoch for [userId]. */
    fun currentSessionEpoch(userId: String): Long = sessionEpochAtom(userId).get()

    /** Returns the current per-account unlock epoch for [userId]. */
    fun currentUnlockEpoch(userId: String): Long = unlockEpochAtom(userId).get()

    /**
     * Evaluates whether [snapshot] is still [FlowStatus.CURRENT], was explicitly
     * [FlowStatus.CANCELLED], or was [FlowStatus.INTERRUPTED] by an account switch, target
     * session invalidation, or post-commit target lock.
     */
    @Suppress("ReturnCount")
    fun flowStatus(
        snapshot: FlowSnapshot,
        currentActiveUserId: String? = null,
        checkActiveUserUnchanged: Boolean = false,
    ): FlowStatus {
        if (userCancelEpoch.get() != snapshot.userCancelEpoch) return FlowStatus.CANCELLED
        if (switchEpoch.get() != snapshot.switchEpoch) return FlowStatus.INTERRUPTED

        val committed = snapshot.committedUserId
        if (committed != null) {
            if (sessionEpochAtom(committed).get() != snapshot.committedSessionEpoch) {
                return FlowStatus.INTERRUPTED
            }
            if (unlockEpochAtom(committed).get() != snapshot.committedUnlockEpoch) {
                return FlowStatus.INTERRUPTED
            }
            if (checkActiveUserUnchanged) {
                val currentCanonical = canonicalOrNull(currentActiveUserId)
                if (currentCanonical != committed) return FlowStatus.INTERRUPTED
                val gateMatches = withGateLock {
                    !activeUserInitialized || this.currentActiveUserId == committed
                }
                if (!gateMatches) return FlowStatus.INTERRUPTED
            }
            return FlowStatus.CURRENT
        }

        // Pre-commit: never check initialActiveUserId's lock or session epoch so an unrelated
        // active account locking or logging out in the background cannot abort this flow.
        // Detect an untracked external userState switch (disk active user differs from what the
        // gate owns and switched to a different non-null account).
        if (checkActiveUserUnchanged) {
            val currentCanonical = canonicalOrNull(currentActiveUserId)
            val untrackedExternalSwitch = withGateLock {
                activeUserInitialized &&
                    currentCanonical != this.currentActiveUserId &&
                    currentCanonical != null &&
                    currentCanonical != snapshot.initialActiveUserId
            }
            if (untrackedExternalSwitch) return FlowStatus.INTERRUPTED
        }
        return FlowStatus.CURRENT
    }

    /** Returns `true` iff [flowStatus] is [FlowStatus.CURRENT]. */
    fun isFlowCurrent(
        snapshot: FlowSnapshot,
        currentActiveUserId: String? = null,
        checkActiveUserUnchanged: Boolean = false,
    ): Boolean = flowStatus(
        snapshot = snapshot,
        currentActiveUserId = currentActiveUserId,
        checkActiveUserUnchanged = checkActiveUserUnchanged,
    ) == FlowStatus.CURRENT

    /**
     * Returns `true` when [snapshot]'s per-account session-invalidation epoch has not advanced
     * (unaffected by plain vault locks or account switches).
     */
    fun isSessionCurrent(snapshot: SessionSnapshot): Boolean =
        sessionEpochAtom(snapshot.canonicalUserId).get() == snapshot.sessionEpoch

    /** Returns `true` when [snapshot]'s unlock and session epochs have not advanced. */
    fun isUnlockCurrent(snapshot: UnlockSnapshot): Boolean =
        unlockEpochAtom(snapshot.canonicalUserId).get() == snapshot.unlockEpoch &&
            sessionEpochAtom(snapshot.canonicalUserId).get() == snapshot.sessionEpoch

    /**
     * Atomically bumps [userCancelEpoch] before acquiring [gateLock] so any commit currently
     * executing inside [withGate] observes explicit cancellation immediately and rolls back.
     */
    fun requestCancel(): Long = userCancelEpoch.incrementAndGet()

    /**
     * Atomically bumps session and unlock epochs for [userId] before acquiring [gateLock] so any
     * in-flight commit, token refresh, unlock, or biometric save for [userId] observes logout,
     * removal, wipe, or revocation immediately without disturbing unrelated accounts.
     */
    fun requestAccountInvalidation(userId: String?): Long {
        if (!userId.isNullOrBlank()) {
            unlockEpochAtom(userId).incrementAndGet()
            return sessionEpochAtom(userId).incrementAndGet()
        }
        return userCancelEpoch.get()
    }

    /**
     * Atomically bumps switch and unlock epochs before acquiring [gateLock] during an explicit
     * account switch so any in-flight sign-in commit observes the switch immediately and rolls
     * back, while leaving per-account [sessionEpochs] untouched so in-flight token refreshes are
     * preserved.
     */
    fun requestAccountSwitch(previousUserId: String?, newActiveUserId: String?): Long {
        if (!previousUserId.isNullOrBlank()) {
            unlockEpochAtom(previousUserId).incrementAndGet()
        }
        if (!newActiveUserId.isNullOrBlank() &&
            !VaultKeyringUuid.equalsCanonical(previousUserId, newActiveUserId)
        ) {
            unlockEpochAtom(newActiveUserId).incrementAndGet()
        }
        return switchEpoch.incrementAndGet()
    }

    /**
     * Runs [block] while holding [gateLock] (Level 2). Never run suspending calls, network I/O,
     * SDK crypto initialization, or biometric encryption inside.
     */
    fun <T> withGate(block: () -> T): T = withGateLock { block() }

    /**
     * Atomically records this flow's own active-account commit inside [withGate] before writing
     * `authDiskSource.userState`, invalidates any in-flight unlock for [fromUserId] when switching
     * away from a different user, and returns the post-commit [FlowSnapshot] bound solely to
     * [toUserId] and [originalFlowSnapshot]'s cancel/switch epochs.
     */
    fun commitActiveUserForFlowInsideGate(
        fromUserId: String?,
        toUserId: String,
        originalFlowSnapshot: FlowSnapshot,
        targetSessionSnapshot: SessionSnapshot,
    ): FlowSnapshot = withGateLock {
        val canonicalFrom = canonicalOrNull(fromUserId)
        val canonicalTo = VaultKeyringUuid.canonicalize(toUserId)
        if (canonicalFrom != null && canonicalFrom != canonicalTo) {
            unlockEpochAtom(canonicalFrom).incrementAndGet()
        }
        val targetUnlockEpoch = unlockEpochAtom(canonicalTo).get()
        currentActiveUserId = canonicalTo
        activeUserInitialized = true
        postCommitFlowSnapshot(
            original = originalFlowSnapshot,
            committedTarget = targetSessionSnapshot,
            committedUnlockEpoch = targetUnlockEpoch,
        )
    }

    /**
     * Restores [currentActiveUserId] inside [withGate] when a flow's account commit rolls back.
     */
    fun restoreActiveUserOnRollbackInsideGate(previousActiveUserId: String?) {
        withGateLock {
            currentActiveUserId = canonicalOrNull(previousActiveUserId)
            activeUserInitialized = true
        }
    }

    /**
     * Records a direct active-account update inside [withGate] (such as logout auto-switching to a
     * remaining account or clearing `userState` to `null`) without bumping [switchEpoch] or
     * unrelated accounts' [sessionEpochs].
     */
    fun setActiveUserInsideGate(activeUserId: String?) {
        withGateLock {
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
     */
    fun onObservedUserSwitchInsideGate(
        previousUserId: String,
        observedNewUserId: String,
        actualDiskActiveUserId: String? = observedNewUserId,
    ) {
        withGateLock {
            val canonicalPrev = VaultKeyringUuid.canonicalize(previousUserId)
            val canonicalObservedNew = VaultKeyringUuid.canonicalize(observedNewUserId)
            val canonicalDiskActive = canonicalOrNull(actualDiskActiveUserId)

            if (activeUserInitialized && currentActiveUserId == canonicalObservedNew) {
                if (canonicalPrev != canonicalObservedNew) {
                    unlockEpochAtom(canonicalPrev).incrementAndGet()
                }
                return@withGateLock
            }

            if (activeUserInitialized &&
                canonicalDiskActive != null &&
                canonicalObservedNew != canonicalDiskActive
            ) {
                // Stale delayed observer delivery superseded by a newer direct switch.
                return@withGateLock
            }

            unlockEpochAtom(canonicalPrev).incrementAndGet()
            bumpAccountSwitchInsideGate(
                previousUserId = canonicalPrev,
                newActiveUserId = canonicalObservedNew,
            )
        }
    }

    /** Must be called inside [withGate] on explicit sign-in cancellation or new sign-in start. */
    fun bumpSignInCancelledInsideGate() {
        userCancelEpoch.incrementAndGet()
    }

    /**
     * Must be called inside [withGate] during an explicit or external account switch so the
     * [switchEpoch] bump, [unlockEpochs] bump, gate active user, and `userState` update are
     * atomic. Leaves [sessionEpochs] untouched so in-flight token refreshes succeed.
     */
    fun bumpAccountSwitchInsideGate(previousUserId: String?, newActiveUserId: String?) {
        withGateLock {
            if (!previousUserId.isNullOrBlank()) {
                unlockEpochAtom(previousUserId).incrementAndGet()
            }
            if (!newActiveUserId.isNullOrBlank() &&
                !VaultKeyringUuid.equalsCanonical(previousUserId, newActiveUserId)
            ) {
                unlockEpochAtom(newActiveUserId).incrementAndGet()
            }
            currentActiveUserId = canonicalOrNull(newActiveUserId)
            activeUserInitialized = true
            switchEpoch.incrementAndGet()
        }
    }

    /**
     * Must be called inside [withGate] during a plain vault lock so the [unlockEpochs] bump,
     * `clearCrypto`, and `UNLOCKED` removal are atomic. Leaves [sessionEpochs], [userCancelEpoch],
     * and [switchEpoch] untouched so token refreshes and unrelated sign-in flows are never broken.
     */
    fun bumpVaultLockedInsideGate(userId: String) {
        unlockEpochAtom(userId).incrementAndGet()
    }

    /**
     * Must be called inside [withGate] during logout, soft-logout, account removal, wipe, or
     * revocation. Bumps only [userId]'s [sessionEpochs] and [unlockEpochs] so an unrelated
     * account's sign-in flow or token refresh is never disrupted.
     */
    fun bumpAccountInvalidatedInsideGate(userId: String) {
        sessionEpochAtom(userId).incrementAndGet()
        unlockEpochAtom(userId).incrementAndGet()
    }

    /** Synchronously invalidates any in-flight flow/refresh/unlock for [userId] on logout, removal, or wipe. */
    fun onAccountInvalidated(userId: String) {
        requestAccountInvalidation(userId)
        withGateLock {
            bumpAccountInvalidatedInsideGate(userId)
        }
    }
}
