package com.x8bit.bitwarden.ky.keyring

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Single synchronous lifecycle gate and monotonic epoch coordinator for all Krotri keyring
 * sign-in, account-commit, vault-unlock, and biometric-cache transitions.
 *
 * Every sign-in flow captures a [FlowSnapshot] before opening the browser. Account switches,
 * vault locks, sign-in cancellations, logouts, account removals, and revocations all raise the
 * epoch synchronously (first atomically before acquiring [gateLock] so an in-flight commit
 * observes the invalidation immediately and rolls back, and again serialized under [gateLock]).
 *
 * Every sensitive state commit (keyring kind/provenance, account tokens, `userState`/active
 * account, vault `UNLOCKED` publication, and biometric cache persistence) runs inside [withGate],
 * checking the captured snapshot and writing in the same critical section.
 *
 * ### Strict Lock Ordering (Acyclic)
 * Never hold [gateLock] across suspending calls, network I/O, SDK crypto initialization, or
 * biometric prompts. Whenever multiple locks are held on the same thread, they MUST be acquired
 * strictly in this order:
 * 1. `VaultKeyringAccountStore.accountCreationMutex` (suspending outer lock)
 * 2. `VaultKeyringLifecycleGate.gateLock` (synchronous commit/invalidation gate)
 * 3. Leaf locks (never calling back into Level 1 or Level 2):
 *    - `VaultKeyringFlowManager.lock`
 *    - `VaultKeyringAccountStore.stateLock`
 *    - `VaultUserKeyStore.lock`
 *    - `SharedPreferences.Editor.commit()`
 */
@Suppress("TooManyFunctions")
class VaultKeyringLifecycleGate {

    /**
     * Snapshot of global and initial active-account lifecycle epochs captured before a sign-in
     * flow opens the browser.
     */
    data class FlowSnapshot(
        val globalEpoch: Long,
        val initialActiveUserId: String?,
        val initialAccountEpoch: Long,
    )

    /**
     * Snapshot of a single account's monotonic epoch captured at the start of an unlock or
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

    private data class ExpectedFlowSwitch(
        val fromUserId: String?,
        val toUserId: String,
    )

    private val gateLock = Any()
    private val globalEpoch = AtomicLong(0L)
    private val accountEpochs = ConcurrentHashMap<String, AtomicLong>()
    private val unlockEpochs = ConcurrentHashMap<String, AtomicLong>()
    private var expectedFlowSwitch: ExpectedFlowSwitch? = null

    private fun accountEpochAtom(userId: String): AtomicLong {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        return accountEpochs.computeIfAbsent(canonical) { AtomicLong(0L) }
    }

    private fun unlockEpochAtom(userId: String): AtomicLong {
        val canonical = VaultKeyringUuid.canonicalize(userId)
        return unlockEpochs.computeIfAbsent(canonical) { AtomicLong(0L) }
    }

    /** Captures the current global and active-account epochs before opening the browser. */
    fun captureFlowSnapshot(activeUserId: String? = null): FlowSnapshot = synchronized(gateLock) {
        val canonicalActive = activeUserId
            ?.takeIf { it.isNotBlank() }
            ?.let(VaultKeyringUuid::canonicalize)
        FlowSnapshot(
            globalEpoch = globalEpoch.get(),
            initialActiveUserId = canonicalActive,
            initialAccountEpoch = canonicalActive?.let { accountEpochAtom(it).get() } ?: 0L,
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
     * Returns a post-commit [FlowSnapshot] tracking [original.globalEpoch] and the newly active
     * [committedTarget] account (rather than the previously active account switched away from).
     */
    fun postCommitFlowSnapshot(
        original: FlowSnapshot,
        committedTarget: AccountSnapshot,
    ): FlowSnapshot = FlowSnapshot(
        globalEpoch = original.globalEpoch,
        initialActiveUserId = committedTarget.canonicalUserId,
        initialAccountEpoch = committedTarget.accountEpoch,
    )

    /** Returns the current per-account epoch for [userId]. */
    fun currentAccountEpoch(userId: String): Long = accountEpochAtom(userId).get()

    /**
     * Returns `true` when [snapshot] has not been invalidated by any cancel, switch, logout,
     * account removal, revocation, or (when [snapshot.initialActiveUserId] is non-null) lock on
     * that active account or change of [currentActiveUserId].
     */
    @Suppress("ReturnCount")
    fun isFlowCurrent(
        snapshot: FlowSnapshot,
        currentActiveUserId: String? = null,
        checkActiveUserUnchanged: Boolean = false,
    ): Boolean {
        if (globalEpoch.get() != snapshot.globalEpoch) return false
        val initialActive = snapshot.initialActiveUserId
        if (initialActive != null &&
            accountEpochAtom(initialActive).get() != snapshot.initialAccountEpoch
        ) {
            return false
        }
        if (checkActiveUserUnchanged) {
            val currentCanonical = currentActiveUserId
                ?.takeIf { it.isNotBlank() }
                ?.let(VaultKeyringUuid::canonicalize)
            if (currentCanonical != initialActive) return false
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
     * Atomically bumps the global epoch before acquiring [gateLock] so any commit currently
     * executing inside [withGate] observes the cancellation immediately and rolls back.
     */
    fun requestCancel(): Long = globalEpoch.incrementAndGet()

    /**
     * Atomically bumps both global and per-account epochs before acquiring [gateLock] so any
     * commit or biometric save currently inside [withGate] observes the invalidation immediately
     * and rolls back.
     */
    fun requestAccountInvalidation(userId: String?): Long {
        if (!userId.isNullOrBlank()) {
            accountEpochAtom(userId).incrementAndGet()
            unlockEpochAtom(userId).incrementAndGet()
        }
        return globalEpoch.incrementAndGet()
    }

    /** Runs [block] while holding [gateLock] (Level 2). Never run suspending or I/O work inside. */
    fun <T> withGate(block: () -> T): T = synchronized(gateLock) { block() }

    /**
     * Registers a one-shot expected active-account transition from [fromUserId] to [toUserId]
     * while holding [gateLock] so the synchronous `userState` switch observer allows this flow's
     * own commit switch once without invalidating the flow itself. Any other switch (including
     * switching back immediately afterwards) still invalidates.
     */
    fun <T> withExpectedFlowSwitchInsideGate(
        fromUserId: String?,
        toUserId: String,
        block: () -> T,
    ): T = synchronized(gateLock) {
        val canonicalFrom = fromUserId
            ?.takeIf { it.isNotBlank() }
            ?.let(VaultKeyringUuid::canonicalize)
        val canonicalTo = VaultKeyringUuid.canonicalize(toUserId)
        expectedFlowSwitch = ExpectedFlowSwitch(
            fromUserId = canonicalFrom,
            toUserId = canonicalTo,
        )
        try {
            block()
        } finally {
            expectedFlowSwitch = null
        }
    }

    /**
     * Must be called inside [withGate] when `VaultLockManagerImpl` observes an active-account
     * switch from [previousUserId] to [newActiveUserId]. Always invalidates any in-flight vault
     * unlock for [previousUserId]; consumes a matching one-shot [withExpectedFlowSwitchInsideGate]
     * without failing that flow's own commit, and bumps full switch epochs for every other switch.
     */
    fun onObservedUserSwitchInsideGate(previousUserId: String, newActiveUserId: String) {
        val canonicalPrev = VaultKeyringUuid.canonicalize(previousUserId)
        val canonicalNew = VaultKeyringUuid.canonicalize(newActiveUserId)
        unlockEpochAtom(canonicalPrev).incrementAndGet()
        val expected = expectedFlowSwitch
        if (expected != null &&
            expected.fromUserId == canonicalPrev &&
            expected.toUserId == canonicalNew
        ) {
            expectedFlowSwitch = null
            return
        }
        bumpAccountSwitchInsideGate(
            previousUserId = canonicalPrev,
            newActiveUserId = canonicalNew,
        )
    }

    /**
     * Must be called inside [withGate] on sign-in cancellation.
     */
    fun bumpSignInCancelledInsideGate() {
        globalEpoch.incrementAndGet()
    }

    /**
     * Must be called inside [withGate] during an account switch so the epoch bump and
     * `userState` update are atomic.
     */
    fun bumpAccountSwitchInsideGate(previousUserId: String?, newActiveUserId: String?) {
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
        globalEpoch.incrementAndGet()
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
     * Must be called inside [withGate] during logout, account removal, or revocation.
     */
    fun bumpAccountInvalidatedInsideGate(userId: String) {
        accountEpochAtom(userId).incrementAndGet()
        unlockEpochAtom(userId).incrementAndGet()
        globalEpoch.incrementAndGet()
    }

    /** Synchronously invalidates any in-flight flow for [userId] on logout, removal, or wipe. */
    fun onAccountInvalidated(userId: String) {
        requestAccountInvalidation(userId)
        synchronized(gateLock) {
            bumpAccountInvalidatedInsideGate(userId)
        }
    }
}
