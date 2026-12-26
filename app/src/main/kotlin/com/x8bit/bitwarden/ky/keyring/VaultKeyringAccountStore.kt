package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.content.SharedPreferences
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.StandardOpenOption
import java.util.Base64
import java.util.UUID

/**
 * Non-secret per-account keyring store (`2026-12-10-vault-keyring-unlock-design.md` §7.4–§7.5).
 *
 * Stores two separate records per account:
 * - An immutable account kind & identity scope (`vaultUserUuid`, `issuer`, `orgId`, `kyUserId`)
 *   persisted via synchronous `SharedPreferences.Editor.commit()`. Once written, re-registering
 *   the same `vaultUserUuid` with a different identity is refused.
 * - A separate mutable, monotonic `keyVersion` that only advances forward and rejects downgrades.
 *
 * Security invariant (Spec §7.9 Test A5): NEVER stores any subkey, seed, `#kh=`, or user key.
 */
@Suppress("TooManyFunctions")
class VaultKeyringAccountStore(
    private val prefs: SharedPreferences,
    private val packageName: String,
    private val pendingWipeDir: File? = null,
    private val accessClock: VaultAccessClock? = null,
) {
    constructor(context: Context) : this(
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        packageName = context.packageName,
        pendingWipeDir = File(context.filesDir, PENDING_WIPE_DIR_NAME),
        accessClock = VaultAccessClock(context),
    )

    /**
     * Immutable account kind and identity scope for a keyring account.
     */
    data class KeyringAccountIdentity(
        val vaultUserUuid: String,
        val issuer: String,
        val orgId: String,
        val kyUserId: String,
    )

    /**
     * Combined public coordinates and current [keyVersion] for a keyring account.
     */
    data class KeyringAccountMetadata(
        val vaultUserUuid: String,
        val issuer: String,
        val orgId: String,
        val kyUserId: String,
        val keyVersion: Int,
        val hasMasterPassword: Boolean,
    ) {
        /**
         * Returns the immutable identity scope portion of this metadata.
         */
        fun toIdentity(): KeyringAccountIdentity = KeyringAccountIdentity(
            vaultUserUuid = vaultUserUuid,
            issuer = issuer,
            orgId = orgId,
            kyUserId = kyUserId,
        )

        /**
         * Builds the canonical AAD scope for [VaultUserKeyStore].
         */
        fun toRecordScope(packageName: String): VaultUserKeyRecordFormat.Scope =
            VaultUserKeyRecordFormat.Scope(
                packageName = packageName,
                issuer = issuer,
                orgId = orgId,
                userId = kyUserId,
                vaultUserUuid = vaultUserUuid,
                keyVersion = keyVersion,
            )
    }

    /** Why access to an account is paused. A pause locks the account and deletes nothing. */
    enum class AccessPause {
        /** The server refused the session, or it is being signed out. A new sign-in ends this. */
        REFUSED,

        /**
         * The server said that the organisation is suspended. A successful refresh or a new sign-in
         * ends this.
         */
        SUSPENDED,

        /**
         * No success for [VaultAccessClock.LIMIT_MS]. A successful refresh or a new sign-in ends
         * this, nothing else does.
         */
        OUTAGE,

        /** The phone was restarted since the last success. This ends as [OUTAGE] does. */
        RESTART,
        ;

        /** Whether the next success ends the pause, without a new sign-in. */
        val endsWithSuccess: Boolean get() = this != REFUSED
    }

    /** What the user is told about an account that the server ended. */
    enum class EndedNotice {
        /** Its data is being deleted, or could not all be deleted yet. */
        INCOMPLETE,

        /** Its data is verified gone. */
        DELETED,
    }

    private val stateLock = Any()
    private val accountCreationMutex = Mutex()
    private val inProgressRegistrations = mutableSetOf<String>()
    private val inFlightOrdinaryLogins = mutableMapOf<String, Int>()
    private val accountRegistrationEpochs = mutableMapOf<String, Long>()
    private val pendingWipeUserIds = mutableSetOf<String>()
    private var pendingWipeAll = false
    private val _changesFlow = MutableStateFlow(0L)

    /** Monotonic revision emitted whenever keyring account metadata is saved or cleared. */
    val changesFlow: StateFlow<Long> = _changesFlow.asStateFlow()

    private val mutableSignOutResultFlow = bufferedMutableSharedFlow<Unit>()

    /**
     * Emits whenever the data of a signed-out or ended account is verified gone, or an attempt to
     * delete that of an ended one has failed.
     */
    val signOutResultFlow: SharedFlow<Unit> = mutableSignOutResultFlow.asSharedFlow()

    init {
        loadPendingWipeMarkersLocked()
        migrateLegacyMixedCaseKeysLocked()
    }

    /**
     * Single canonical predicate answering whether [vaultUserUuid] is a keyring account.
     *
     * Fails closed: if a truncated/corrupted keyring record or an unfinished wipe marker exists
     * for [vaultUserUuid], returns `true` so callers never fall back to ordinary password, PIN,
     * auto-unlock, or legacy biometric paths.
     */
    fun isKeyringAccount(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        isWipePendingLocked(canonicalId) ||
            getAccountKindLocked(canonicalId) != null ||
            isKeyringRecordCorruptedLocked(canonicalId)
    }

    /**
     * Compatibility alias delegating to [isKeyringAccount].
     */
    fun hasKeyringWrap(vaultUserUuid: String): Boolean = isKeyringAccount(vaultUserUuid)

    /**
     * Returns `true` when [vaultUserUuid] has a complete, valid immutable kind record and no
     * unfinished wipe marker.
     */
    fun hasValidKindRecord(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        !isWipePendingLocked(canonicalId) && getAccountKindLocked(canonicalId) != null
    }

    /**
     * Returns `true` when partial, legacy, or malformed keyring metadata keys exist for
     * [vaultUserUuid] without a complete, valid kind record.
     */
    fun isKeyringRecordCorrupted(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        isKeyringRecordCorruptedLocked(VaultKeyringUuid.canonicalize(vaultUserUuid))
    }

    /**
     * Returns `true` when a previous [clearAccount] or [clearAll] failed to commit for
     * [vaultUserUuid] and cleanup is still pending.
     */
    fun isWipePending(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        isWipePendingLocked(VaultKeyringUuid.canonicalize(vaultUserUuid))
    }

    /**
     * Returns `true` when any account wipe or full wipe is pending retry.
     */
    fun hasPendingWipes(): Boolean = synchronized(stateLock) {
        pendingWipeAll || pendingWipeUserIds.isNotEmpty()
    }

    /**
     * Returns the immutable identity scope for [vaultUserUuid], or `null` if absent, corrupted,
     * or pending wipe.
     */
    fun getAccountKind(vaultUserUuid: String): KeyringAccountIdentity? = synchronized(stateLock) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        if (isWipePendingLocked(canonicalId)) return@synchronized null
        getAccountKindLocked(canonicalId)
    }

    /**
     * Returns full public coordinates and current `keyVersion` for [vaultUserUuid], or `null` if
     * absent, incomplete, or pending wipe.
     */
    fun getMetadata(vaultUserUuid: String): KeyringAccountMetadata? = synchronized(stateLock) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        if (isWipePendingLocked(canonicalId)) return@synchronized null
        getMetadataLocked(canonicalId)
    }

    /**
     * Returns the AAD scope for [VaultUserKeyStore], or `null` if metadata is absent/incomplete.
     */
    fun getRecordScope(vaultUserUuid: String): VaultUserKeyRecordFormat.Scope? =
        getMetadata(vaultUserUuid)?.toRecordScope(packageName)

    /**
     * Registers a new keyring account's immutable kind record or verifies an existing account's
     * immutable identity and advances its mutable monotonic `keyVersion`.
     *
     * Uses synchronous `SharedPreferences.Editor.commit()` and throws [VaultKeyringException] if
     * persistence returns `false`, if identity does not match an existing record, if a wipe is
     * pending, or if `keyVersion` would downgrade.
     */
    @Suppress("ThrowsCount")
    fun registerOrVerifyAccount(metadata: KeyringAccountMetadata) {
        validateMetadataInput(metadata)
        val canonicalMetadata = metadata.copy(
            vaultUserUuid = VaultKeyringUuid.canonicalize(metadata.vaultUserUuid),
        )
        synchronized(stateLock) {
            val userId = canonicalMetadata.vaultUserUuid
            if (isWipePendingLocked(userId)) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    "Previous keyring account wipe is still pending.",
                )
            }
            if (isKeyringRecordCorruptedLocked(userId)) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    "Corrupted keyring account record for account.",
                )
            }
            val existingKind = getAccountKindLocked(userId)
            if (existingKind == null) {
                persistNewKindAndVersionLocked(canonicalMetadata)
            } else {
                verifyIdentityAndAdvanceVersionLocked(existingKind, canonicalMetadata)
            }
            _changesFlow.update { it + 1L }
        }
    }

    /**
     * Alias for [registerOrVerifyAccount] preserving caller ergonomics.
     */
    fun saveMetadata(metadata: KeyringAccountMetadata) {
        registerOrVerifyAccount(metadata)
    }

    /**
     * Restores exact pre-commit metadata when an atomic unlock commit rolls back after modifying
     * an existing keyring account record. Never deletes the existing record.
     */
    internal fun restoreMetadataOnRollback(previous: KeyringAccountMetadata) {
        synchronized(stateLock) {
            val canonicalId = VaultKeyringUuid.canonicalize(previous.vaultUserUuid)
            val storageId = resolveStoredIdLocked(canonicalId)
            val committed = prefs.edit()
                .putString(key(storageId, FIELD_KIND), KIND_KEYRING_V1)
                .putString(key(storageId, FIELD_ISSUER), previous.issuer)
                .putString(key(storageId, FIELD_ORG_ID), previous.orgId)
                .putString(key(storageId, FIELD_KY_USER_ID), previous.kyUserId)
                .putInt(key(storageId, FIELD_KEY_VERSION), previous.keyVersion)
                .putBoolean(key(storageId, FIELD_HAS_MP), previous.hasMasterPassword)
                .commit()
            if (committed) {
                _changesFlow.update { it + 1L }
            }
        }
    }

    /**
     * Advances the mutable `keyVersion` for an existing keyring account. Rejects downgrades and
     * fails if synchronous `commit()` returns `false`.
     */
    @Suppress("ThrowsCount")
    fun updateKeyVersion(vaultUserUuid: String, newKeyVersion: Int) {
        if (newKeyVersion < 1) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.DOWNGRADE_REFUSED,
                "Keyring keyVersion must be at least 1.",
            )
        }
        synchronized(stateLock) {
            val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
            if (isWipePendingLocked(canonicalId)) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    "Cannot update keyVersion while account wipe is pending.",
                )
            }
            val existingKind = getAccountKindLocked(canonicalId)
                ?: throw VaultKeyringException(
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    "Cannot update keyVersion without a valid keyring account record.",
                )
            val storageId = resolveStoredIdLocked(canonicalId)
            val currentVersion = prefs.getInt(key(storageId, FIELD_KEY_VERSION), 0)
            if (newKeyVersion < currentVersion) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.DOWNGRADE_REFUSED,
                    "Refusing keyring keyVersion downgrade from $currentVersion to $newKeyVersion.",
                )
            }
            if (newKeyVersion == currentVersion && storageId == canonicalId) return
            val committed = prefs.edit()
                .putInt(key(storageId, FIELD_KEY_VERSION), newKeyVersion)
                .commit()
            if (!committed) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    "Failed to persist keyring keyVersion.",
                )
            }
            _changesFlow.update { it + 1L }
        }
    }

    /**
     * Serializes account creation across both ordinary sign-in and keyring registration so
     * concurrent logins for the same account cannot interleave state writes.
     */
    suspend fun <T> withAccountCreationLock(block: suspend () -> T): T =
        accountCreationMutex.withLock { block() }

    /**
     * Marks an ordinary (non-keyring) login as actively in progress for [vaultUserUuid].
     *
     * Must be paired with [endOrdinaryLogin] in a `finally` block so leftover tokens from a
     * failed or crashed ordinary login without a persisted account do not permanently block
     * subsequent Krotri sign-in.
     */
    fun beginOrdinaryLogin(vaultUserUuid: String) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        synchronized(stateLock) {
            inFlightOrdinaryLogins[canonicalId] = (inFlightOrdinaryLogins[canonicalId] ?: 0) + 1
        }
    }

    /**
     * Marks a previously started ordinary login as finished for [vaultUserUuid].
     */
    fun endOrdinaryLogin(vaultUserUuid: String) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        synchronized(stateLock) {
            val remaining = (inFlightOrdinaryLogins[canonicalId] ?: 0) - 1
            if (remaining <= 0) {
                inFlightOrdinaryLogins.remove(canonicalId)
            } else {
                inFlightOrdinaryLogins[canonicalId] = remaining
            }
        }
    }

    /**
     * Returns `true` when an ordinary login for [vaultUserUuid] is currently in progress.
     */
    fun isOrdinaryLoginInProgress(vaultUserUuid: String): Boolean {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        return synchronized(stateLock) {
            (inFlightOrdinaryLogins[canonicalId] ?: 0) > 0
        }
    }

    /**
     * Returns the current per-account registration epoch for [vaultUserUuid].
     *
     * Asynchronous logout cleanup snapshots this value before launching and skips deleting local
     * vault data if [advanceRegistrationEpoch] has since been called for the same UUID.
     */
    fun currentRegistrationEpoch(vaultUserUuid: String): Long {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        return synchronized(stateLock) {
            accountRegistrationEpochs[canonicalId] ?: 0L
        }
    }

    /**
     * Pauses access to [vaultUserUuid] because the server refused its session. If the refusal
     * can't be written, the deleted time of the last success keeps the account closed after a
     * restart. Returns `false` if neither reached the disk; access is closed until then anyway.
     */
    fun recordRefusal(vaultUserUuid: String): Boolean = recordPause(
        vaultUserUuid = vaultUserUuid,
        prefix = REFUSED_PREFIX,
        // The latest refusal gives the reason, and this one names no organisation.
        replacedPrefix = SUSPENDED_PREFIX,
    )

    /**
     * As [recordRefusal], because the organisation is suspended. An earlier refusal stays and
     * counts first.
     */
    fun recordSuspension(vaultUserUuid: String): Boolean =
        recordPause(vaultUserUuid = vaultUserUuid, prefix = SUSPENDED_PREFIX)

    private fun recordPause(
        vaultUserUuid: String,
        prefix: String,
        replacedPrefix: String? = null,
    ): Boolean = synchronized(stateLock) {
        val isWritten = prefs.edit()
            .putBoolean(accessKey(prefix, vaultUserUuid), true)
            .apply { replacedPrefix?.let { remove(accessKey(it, vaultUserUuid)) } }
            .commit()
        val isClosed = accessClock?.close(VaultKeyringUuid.canonicalize(vaultUserUuid)) == true
        isWritten || isClosed
    }

    /** The current time, to be read before sending the request [prepareAccess] is about. */
    fun currentTime(): VaultAccessClock.PhoneTime? = accessClock?.currentTime()

    /**
     * Writes that the server accepted [vaultUserUuid] in a request sent at [at], without letting
     * it count yet. This waits for the disk: call it before taking the lifecycle gate, check the
     * session again and call [confirmAccess] inside the gate, and close the result after it.
     */
    fun prepareAccess(
        vaultUserUuid: String,
        at: VaultAccessClock.PhoneTime? = currentTime(),
    ): VaultAccessClock.Prepared? = at?.let {
        accessClock?.prepare(userId = VaultKeyringUuid.canonicalize(vaultUserUuid), at = it)
    }

    /**
     * Lets the [prepared] success of [vaultUserUuid] count. This ends a suspension, also when the
     * time could not be written; a recorded refusal stays.
     */
    fun confirmAccess(vaultUserUuid: String, prepared: VaultAccessClock.Prepared?) {
        synchronized(stateLock) {
            val suspendedKey = accessKey(SUSPENDED_PREFIX, vaultUserUuid)
            if (prefs.contains(suspendedKey)) prefs.edit().remove(suspendedKey).commit()
            prepared?.let { accessClock?.confirm(it) }
        }
    }

    /** Returns why access to [vaultUserUuid] is paused, or `null` when it is not. */
    fun accessPause(vaultUserUuid: String): AccessPause? = synchronized(stateLock) {
        when {
            // First, because a success ends every other pause and only a new sign-in ends this one.
            prefs.getBoolean(accessKey(REFUSED_PREFIX, vaultUserUuid), false) -> AccessPause.REFUSED
            // Its data is about to be deleted, so nothing may use it any more.
            isKeyringAccount(vaultUserUuid) && isSignOutPending(vaultUserUuid) -> {
                AccessPause.REFUSED
            }
            prefs.getBoolean(accessKey(SUSPENDED_PREFIX, vaultUserUuid), false) ->
                AccessPause.SUSPENDED

            accessTimeLeftMs(vaultUserUuid) != 0L -> null
            accessClock?.isWaitingAfterRestart(
                VaultKeyringUuid.canonicalize(vaultUserUuid),
            ) == true -> AccessPause.RESTART

            else -> AccessPause.OUTAGE
        }
    }

    /** Deletes the time of the last success. Returns `true` once it is gone from the disk. */
    fun deleteAccessTime(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        accessClock?.close(VaultKeyringUuid.canonicalize(vaultUserUuid)) ?: true
    }

    /**
     * Returns how long [vaultUserUuid] may still be used without a new success, or `null` when
     * there is no limit because it is not a keyring account.
     */
    fun accessTimeLeftMs(vaultUserUuid: String): Long? = synchronized(stateLock) {
        accessClock
            ?.takeIf { isKeyringAccount(vaultUserUuid) }
            ?.timeLeftMs(VaultKeyringUuid.canonicalize(vaultUserUuid))
    }

    /**
     * Whether the last success of [vaultUserUuid] is so old that the server would soon end the
     * sign-in as unused. Never after a refusal, which only a new sign-in ends.
     */
    fun isRefreshDue(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        val timeLeftMs = accessTimeLeftMs(vaultUserUuid) ?: return@synchronized false
        timeLeftMs <= VaultAccessClock.LIMIT_MS - REFRESH_AFTER_MS &&
            accessPause(vaultUserUuid) != AccessPause.REFUSED
    }

    /**
     * Records a user's sign-out before it deletes anything, so an unfinished one is resumed. It
     * names the sign-in it ends. [isEnded] means that the server ended the account: then all of
     * its data goes, and the user is told. Returns `false`, with nothing changed, if it can't be
     * written.
     */
    fun recordSignOut(
        vaultUserUuid: String,
        isEnded: Boolean = false,
    ): Boolean = synchronized(stateLock) {
        val key = accessKey(SIGN_OUT_PREFIX, vaultUserUuid)
        val endedKey = accessKey(ENDED_PREFIX, vaultUserUuid)
        val previous = prefs.getString(key, null)
        val wasEnded = prefs.contains(endedKey)
        val signInId = prefs.getString(accessKey(SIGN_IN_PREFIX, vaultUserUuid), null).orEmpty()
        val isWritten = prefs.edit()
            .putString(key, "$signInId/$vaultUserUuid")
            .apply { if (isEnded) putBoolean(endedKey, true) }
            .commit()
        if (!isWritten) {
            // A failed commit has still changed the values in memory.
            prefs.edit()
                .putString(key, previous)
                .apply { if (!wasEnded) remove(endedKey) }
                .commit()
        }
        isWritten
    }

    /** Whether the server ended [vaultUserUuid], from its record until the user was told. */
    fun isEnded(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        prefs.contains(accessKey(ENDED_PREFIX, vaultUserUuid))
    }

    /**
     * Returns `true` while a sign-out of [vaultUserUuid] has not finished deleting its data. The
     * record of an earlier sign-in's end never counts for a later sign-in.
     */
    fun isSignOutPending(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        val record = prefs.getString(accessKey(SIGN_OUT_PREFIX, vaultUserUuid), null)
            ?: return@synchronized false
        val signInId = prefs.getString(accessKey(SIGN_IN_PREFIX, vaultUserUuid), null)
        signInId == null || signInId == record.substringBefore('/')
    }

    /** Returns every account whose sign-out has not finished deleting its data. */
    fun pendingSignOuts(): List<String> = synchronized(stateLock) {
        prefs.all
            .filterKeys { it.startsWith(SIGN_OUT_PREFIX) }
            .values
            .filterIsInstance<String>()
            .map { it.substringAfter('/') }
            .filter { isSignOutPending(it) }
    }

    /**
     * Forgets the sign-out of [vaultUserUuid] once its data is verified gone, together with the
     * sign-in it ended. If that can't be written, the next start only repeats a finished deletion,
     * never one of a later sign-in.
     */
    fun finishSignOut(vaultUserUuid: String) {
        synchronized(stateLock) {
            // Whatever belongs to a later sign-in stays.
            val isLastSignIn = isSignOutPending(vaultUserUuid)
            // One commit: a record without the name of its sign-in would count for the next one.
            prefs.edit()
                .remove(accessKey(SIGN_OUT_PREFIX, vaultUserUuid))
                .apply { if (isLastSignIn) removeSignInKeys(this, vaultUserUuid) }
                .commit()
        }
        mutableSignOutResultFlow.tryEmit(Unit)
    }

    /** Has the user told about an ended account that some of its data couldn't be deleted yet. */
    fun reportUnfinishedSignOut() {
        mutableSignOutResultFlow.tryEmit(Unit)
    }

    /**
     * Forgets an unfinished sign-out, and its notice, because [vaultUserUuid] is signed in again
     * as an ordinary account, which owns the data now. A failure never stops that sign-in: a record
     * that comes back is dropped again before it can delete anything.
     */
    fun dropSignOut(vaultUserUuid: String) {
        synchronized(stateLock) {
            runCatching {
                prefs.edit()
                    .remove(accessKey(SIGN_OUT_PREFIX, vaultUserUuid))
                    .remove(accessKey(ENDED_PREFIX, vaultUserUuid))
                    .apply { removeSignInKeys(this, vaultUserUuid) }
                    .commit()
            }
        }
    }

    /**
     * Returns what the user should be told now about ended accounts, or `null`. Nothing calls one
     * deleted before all of it is verified gone; until then its notice stays recorded.
     */
    fun takeEndedNotice(): EndedNotice? = synchronized(stateLock) {
        val userIds = prefs.all.keys
            .filter { it.startsWith(ENDED_PREFIX) }
            .map { it.removePrefix(ENDED_PREFIX) }
        val deletedIds = userIds.filterNot { isSignOutPending(it) }
        if (deletedIds.isEmpty()) {
            return@synchronized EndedNotice.INCOMPLETE.takeIf { userIds.isNotEmpty() }
        }
        prefs.edit()
            .apply { deletedIds.forEach { remove(accessKey(ENDED_PREFIX, it)) } }
            .commit()
        EndedNotice.DELETED
    }

    /**
     * The last step of a new sign-in: names it, and ends any access pause and any unfinished
     * sign-out of [vaultUserUuid]. Throws, with the earlier state in place, if it can't be
     * written, so the caller rolls the sign-in back. Access starts with [confirmAccess] after it.
     */
    fun commitSignIn(vaultUserUuid: String) {
        synchronized(stateLock) {
            val refusedKey = accessKey(REFUSED_PREFIX, vaultUserUuid)
            val signOutKey = accessKey(SIGN_OUT_PREFIX, vaultUserUuid)
            val signInKey = accessKey(SIGN_IN_PREFIX, vaultUserUuid)
            val suspendedKey = accessKey(SUSPENDED_PREFIX, vaultUserUuid)
            val wasRefused = prefs.getBoolean(refusedKey, false)
            val wasSuspended = prefs.getBoolean(suspendedKey, false)
            val previousSignOut = prefs.getString(signOutKey, null)
            val previousSignIn = prefs.getString(signInKey, null)
            val endedKey = accessKey(ENDED_PREFIX, vaultUserUuid)
            val wasEnded = prefs.contains(endedKey)
            val isWritten = prefs.edit()
                .remove(refusedKey)
                .remove(suspendedKey)
                .remove(signOutKey)
                // This account is in use again. Notices about other accounts stay.
                .remove(endedKey)
                .putString(signInKey, UUID.randomUUID().toString())
                .commit()
            if (!isWritten) {
                // A failed commit has still changed the values in memory.
                prefs.edit()
                    .apply { if (wasRefused) putBoolean(refusedKey, true) }
                    .apply { if (wasSuspended) putBoolean(suspendedKey, true) }
                    .putString(signOutKey, previousSignOut)
                    .putString(signInKey, previousSignIn)
                    .apply { if (wasEnded) putBoolean(endedKey, true) }
                    .commit()
                throw VaultKeyringException(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    "Failed to persist the sign-in.",
                )
            }
        }
    }

    /**
     * Returns `true` when the person said no to device unlock for [vaultUserUuid] on this phone.
     * Kept until it is switched on in Account security or the account is logged out.
     */
    fun isDeviceUnlockDeclined(vaultUserUuid: String): Boolean =
        prefs.getBoolean(accessKey(DEVICE_UNLOCK_DECLINED_PREFIX, vaultUserUuid), false)

    /**
     * Records the answer read by [isDeviceUnlockDeclined]. A "no" that comes after the account was
     * logged out is dropped, so it can't wait for its next sign-in.
     */
    fun setDeviceUnlockDeclined(vaultUserUuid: String, isDeclined: Boolean) {
        val declinedKey = accessKey(DEVICE_UNLOCK_DECLINED_PREFIX, vaultUserUuid)
        synchronized(stateLock) {
            if (isDeclined && !hasValidKindRecord(vaultUserUuid)) return
            prefs.edit()
                .apply { if (isDeclined) putBoolean(declinedKey, true) else remove(declinedKey) }
                .commit()
        }
    }

    private fun accessKey(prefix: String, vaultUserUuid: String): String =
        prefix + VaultKeyringUuid.canonicalize(vaultUserUuid)

    /**
     * Advances the per-account registration epoch for [vaultUserUuid], invalidating any queued
     * asynchronous deletion job launched by an earlier logout for the same UUID.
     */
    fun advanceRegistrationEpoch(vaultUserUuid: String): Long {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        return synchronized(stateLock) {
            val next = (accountRegistrationEpochs[canonicalId] ?: 0L) + 1L
            accountRegistrationEpochs[canonicalId] = next
            next
        }
    }

    /**
     * Marks [vaultUserUuid] as having an account registration in progress while [block] executes
     * so concurrent startup orphan reconciliation will not delete its newly written kind record.
     */
    fun <T> withAccountRegistrationLock(vaultUserUuid: String, block: () -> T): T {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        synchronized(stateLock) {
            inProgressRegistrations.add(canonicalId)
        }
        return try {
            block()
        } finally {
            synchronized(stateLock) {
                inProgressRegistrations.remove(canonicalId)
            }
        }
    }

    /**
     * Retries any wipe-pending markers from earlier failed [clearAccount] or [clearAll] commits.
     *
     * Deletes each durable wipe-pending marker ONLY after `commit()` succeeds.
     * Returns `true` when no pending wipes remain.
     */
    @Suppress("ReturnCount")
    fun processPendingWipes(
        onUserWiped: ((vaultUserUuid: String) -> Unit)? = null,
        onAllWiped: (() -> Unit)? = null,
    ): Boolean = synchronized(stateLock) {
        var changed = false
        if (pendingWipeAll) {
            val storedIds = listStoredAccountIdsLocked()
            onAllWiped?.invoke()
            for (userId in storedIds) {
                onUserWiped?.invoke(userId)
            }
            accessClock?.closeAll()
            if (!prefs.edit().clear().commit()) {
                return@synchronized false
            }
            clearAllWipeMarkersLocked()
            changed = true
        }
        for (userId in pendingWipeUserIds.toList()) {
            onUserWiped?.invoke(userId)
            val editor = prefs.edit()
            removeAllKeysForUser(editor, userId)
            if (editor.commit()) {
                clearUserWipeMarkerLocked(userId)
                changed = true
            }
        }
        if (changed) {
            _changesFlow.update { it + 1L }
        }
        !pendingWipeAll && pendingWipeUserIds.isEmpty()
    }

    /**
     * Retries pending wipes and removes any stored keyring kind records whose `vaultUserUuid` is
     * not present in [activeAccountIds] and not currently inside [withAccountRegistrationLock].
     *
     * Returns the set of orphaned account IDs that were removed.
     */
    fun reconcileOrphanedAccounts(
        activeAccountIds: Set<String>,
        onUserWiped: ((vaultUserUuid: String) -> Unit)? = null,
        onAllWiped: (() -> Unit)? = null,
    ): Set<String> = synchronized(stateLock) {
        processPendingWipes(onUserWiped = onUserWiped, onAllWiped = onAllWiped)
        val canonicalActiveIds = activeAccountIds.mapTo(mutableSetOf()) {
            VaultKeyringUuid.canonicalize(it)
        }
        val orphans = listStoredAccountIdsLocked()
            .filter { storedId ->
                val canonicalStored = VaultKeyringUuid.canonicalize(storedId)
                canonicalStored !in canonicalActiveIds &&
                    canonicalStored !in inProgressRegistrations &&
                    !isWipePendingLocked(canonicalStored)
            }
            .toSet()
        if (orphans.isEmpty()) return@synchronized emptySet()
        val editor = prefs.edit()
        for (orphanId in orphans) {
            removeAllKeysForUser(editor, orphanId)
        }
        if (!editor.commit()) {
            return@synchronized emptySet()
        }
        _changesFlow.update { it + 1L }
        orphans
    }

    /**
     * Clears all keyring account keys for [vaultUserUuid] via synchronous `commit()`.
     *
     * Returns `true` if `commit()` succeeded. When `commit()` returns `false`, persists a durable
     * wipe-pending marker so callers fail closed until a subsequent retry succeeds, and returns
     * `false` without emitting a cleared change event.
     */
    fun clearAccount(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        if (!hasAnyKeyForUserLocked(canonicalId) && !isWipePendingLocked(canonicalId)) {
            return@synchronized true
        }
        val editor = prefs.edit()
        removeAllKeysForUser(editor, canonicalId)
        if (vaultUserUuid != canonicalId) {
            removeAllKeysForUser(editor, vaultUserUuid)
        }
        val committed = editor.commit()
        if (committed) {
            clearUserWipeMarkerLocked(canonicalId)
            _changesFlow.update { it + 1L }
            true
        } else {
            markUserWipePendingLocked(canonicalId)
            false
        }
    }

    /**
     * Clears all stored keyring records via synchronous `commit()`.
     *
     * Returns `true` if `commit()` succeeded. When `commit()` returns `false`, persists a durable
     * wipe-all pending marker so callers fail closed until a subsequent retry succeeds, and
     * returns `false` without emitting a cleared change event.
     */
    fun clearAll(): Boolean = synchronized(stateLock) {
        accessClock?.closeAll()
        val committed = prefs.edit().clear().commit()
        if (committed) {
            clearAllWipeMarkersLocked()
            _changesFlow.update { it + 1L }
            true
        } else {
            markAllWipePendingLocked()
            false
        }
    }

    private fun validateMetadataInput(metadata: KeyringAccountMetadata) {
        val hasBlankIdentity = metadata.vaultUserUuid.isBlank() ||
            metadata.issuer.isBlank() ||
            metadata.orgId.isBlank()
        if (hasBlankIdentity || metadata.kyUserId.isBlank() || metadata.keyVersion < 1) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                "Invalid keyring account metadata.",
            )
        }
    }

    private fun persistNewKindAndVersionLocked(metadata: KeyringAccountMetadata) {
        val userId = metadata.vaultUserUuid
        val kindCommitted = prefs.edit()
            .putString(key(userId, FIELD_KIND), KIND_KEYRING_V1)
            .putString(key(userId, FIELD_ISSUER), metadata.issuer)
            .putString(key(userId, FIELD_ORG_ID), metadata.orgId)
            .putString(key(userId, FIELD_KY_USER_ID), metadata.kyUserId)
            .putBoolean(key(userId, FIELD_HAS_MP), metadata.hasMasterPassword)
            .remove(key(userId, LEGACY_FIELD_HAS_WRAP))
            // Names this sign-in from its first write on, so no earlier sign-out can fit it.
            .putString(accessKey(SIGN_IN_PREFIX, userId), UUID.randomUUID().toString())
            .commit()
        if (!kindCommitted) {
            val rollback = prefs.edit()
            removeAllKeysForUser(rollback, userId)
            rollback.commit()
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Failed to persist keyring account kind record.",
            )
        }
        val versionCommitted = prefs.edit()
            .putInt(key(userId, FIELD_KEY_VERSION), metadata.keyVersion)
            .commit()
        if (!versionCommitted) {
            val rollback = prefs.edit()
            removeAllKeysForUser(rollback, userId)
            rollback.commit()
            throw VaultKeyringException(
                VaultKeyringErrorCode.UNAVAILABLE,
                "Failed to persist keyring keyVersion record.",
            )
        }
    }

    @Suppress("ThrowsCount")
    private fun verifyIdentityAndAdvanceVersionLocked(
        existingKind: KeyringAccountIdentity,
        metadata: KeyringAccountMetadata,
    ) {
        val userId = metadata.vaultUserUuid
        if (existingKind != metadata.toIdentity()) {
            throw VaultKeyringException(
                VaultKeyringErrorCode.ACCOUNT_IDENTITY_MISMATCH,
                "Existing keyring account identity does not match.",
            )
        }
        val storageId = resolveStoredIdLocked(userId)
        val existingVersion = prefs.getInt(key(storageId, FIELD_KEY_VERSION), 0)
        if (metadata.keyVersion < existingVersion) {
            val message = "Refusing keyring keyVersion downgrade from " +
                "$existingVersion to ${metadata.keyVersion}."
            throw VaultKeyringException(
                VaultKeyringErrorCode.DOWNGRADE_REFUSED,
                message,
            )
        }
        val existingHasMp = prefs.getBoolean(key(storageId, FIELD_HAS_MP), false)
        if (metadata.keyVersion > existingVersion ||
            metadata.hasMasterPassword != existingHasMp ||
            storageId != userId
        ) {
            val committed = prefs.edit()
                .putInt(key(storageId, FIELD_KEY_VERSION), metadata.keyVersion)
                .putBoolean(key(storageId, FIELD_HAS_MP), metadata.hasMasterPassword)
                .commit()
            if (!committed) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    "Failed to update keyring keyVersion.",
                )
            }
        }
    }

    private fun getAccountKindLocked(vaultUserUuid: String): KeyringAccountIdentity? = runCatching {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        val storageId = resolveStoredIdLocked(canonicalId)
        val kindMarker = prefs.getString(key(storageId, FIELD_KIND), null)
        if (kindMarker != KIND_KEYRING_V1) return@runCatching null
        val issuer = prefs.getString(key(storageId, FIELD_ISSUER), null)
            ?.takeIf { it.isNotBlank() } ?: return@runCatching null
        val orgId = prefs.getString(key(storageId, FIELD_ORG_ID), null)
            ?.takeIf { it.isNotBlank() } ?: return@runCatching null
        val kyUserId = prefs.getString(key(storageId, FIELD_KY_USER_ID), null)
            ?.takeIf { it.isNotBlank() } ?: return@runCatching null
        KeyringAccountIdentity(
            vaultUserUuid = canonicalId,
            issuer = issuer,
            orgId = orgId,
            kyUserId = kyUserId,
        )
    }.getOrNull()

    private fun getMetadataLocked(vaultUserUuid: String): KeyringAccountMetadata? = runCatching {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        val storageId = resolveStoredIdLocked(canonicalId)
        val identity = getAccountKindLocked(canonicalId) ?: return@runCatching null
        val keyVersion = prefs.getInt(key(storageId, FIELD_KEY_VERSION), 0)
        if (keyVersion < 1) return@runCatching null
        KeyringAccountMetadata(
            vaultUserUuid = identity.vaultUserUuid,
            issuer = identity.issuer,
            orgId = identity.orgId,
            kyUserId = identity.kyUserId,
            keyVersion = keyVersion,
            hasMasterPassword = prefs.getBoolean(key(storageId, FIELD_HAS_MP), false),
        )
    }.getOrNull()

    private fun hasAnyKeyForUserLocked(vaultUserUuid: String): Boolean = runCatching {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        if (ALL_FIELDS.any { field -> prefs.contains(key(canonicalId, field)) }) {
            return@runCatching true
        }
        findLegacyStoredIdsLocked(canonicalId).isNotEmpty()
    }.getOrDefault(false)

    private fun isKeyringRecordCorruptedLocked(vaultUserUuid: String): Boolean {
        if (!hasAnyKeyForUserLocked(vaultUserUuid)) return false
        return getMetadataLocked(vaultUserUuid) == null
    }

    private fun isWipePendingLocked(vaultUserUuid: String): Boolean =
        pendingWipeAll || vaultUserUuid in pendingWipeUserIds

    private fun loadPendingWipeMarkersLocked() {
        val dir = pendingWipeDir ?: return
        if (!dir.isDirectory) return
        if (File(dir, WIPE_ALL_MARKER_NAME).isFile) {
            pendingWipeAll = true
        }
        val files = dir.listFiles().orEmpty()
        for (file in files) {
            if (!file.isFile || !file.name.startsWith(WIPE_USER_MARKER_PREFIX)) continue
            val encoded = file.name.removePrefix(WIPE_USER_MARKER_PREFIX)
            val decoded = decodeMarkerName(encoded)
            if (!decoded.isNullOrBlank()) {
                pendingWipeUserIds.add(VaultKeyringUuid.canonicalize(decoded))
            }
        }
    }

    private fun markUserWipePendingLocked(vaultUserUuid: String) {
        pendingWipeUserIds.add(vaultUserUuid)
        writeMarkerFile(userWipeMarkerFile(vaultUserUuid))
    }

    private fun clearUserWipeMarkerLocked(vaultUserUuid: String) {
        pendingWipeUserIds.remove(vaultUserUuid)
        deleteMarkerFile(userWipeMarkerFile(vaultUserUuid))
    }

    private fun markAllWipePendingLocked() {
        pendingWipeAll = true
        writeMarkerFile(allWipeMarkerFile())
    }

    private fun clearAllWipeMarkersLocked() {
        pendingWipeAll = false
        val previousUsers = pendingWipeUserIds.toList()
        pendingWipeUserIds.clear()
        runCatching { allWipeMarkerFile()?.delete() }
        for (userId in previousUsers) {
            runCatching { userWipeMarkerFile(userId)?.delete() }
        }
        syncPendingWipeDir()
    }

    private fun allWipeMarkerFile(): File? =
        pendingWipeDir?.let { File(it, WIPE_ALL_MARKER_NAME) }

    private fun userWipeMarkerFile(vaultUserUuid: String): File? =
        pendingWipeDir?.let {
            File(it, "$WIPE_USER_MARKER_PREFIX${encodeMarkerName(vaultUserUuid)}")
        }

    private fun writeMarkerFile(file: File?) {
        if (file == null) return
        runCatching {
            file.parentFile?.mkdirs()
            FileOutputStream(file).use { out ->
                out.write(1)
                out.fd.sync()
            }
            syncPendingWipeDir()
        }
    }

    private fun deleteMarkerFile(file: File?) {
        if (file == null) return
        runCatching {
            if (file.delete()) {
                syncPendingWipeDir()
            }
        }
    }

    private fun syncPendingWipeDir() {
        val dir = pendingWipeDir ?: return
        if (!dir.isDirectory) return
        runCatching {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { channel ->
                channel.force(true)
            }
        }
    }

    private fun encodeMarkerName(vaultUserUuid: String): String =
        Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(vaultUserUuid.toByteArray(StandardCharsets.UTF_8))

    private fun decodeMarkerName(encoded: String): String? = runCatching {
        String(Base64.getUrlDecoder().decode(encoded), StandardCharsets.UTF_8)
    }.getOrNull()

    private fun listStoredAccountIdsLocked(): Set<String> = runCatching {
        prefs.all.keys
            .asSequence()
            .filter { it.startsWith(KEY_PREFIX) }
            .map { it.removePrefix(KEY_PREFIX) }
            .mapNotNull { remainder ->
                val matchedField = ALL_FIELDS.firstOrNull { remainder.endsWith("_$it") }
                matchedField?.let { remainder.removeSuffix("_$it") }?.takeIf { it.isNotBlank() }
            }
            .toSet()
    }.getOrDefault(emptySet())

    private fun findLegacyStoredIdsLocked(canonicalId: String): List<String> =
        listStoredAccountIdsLocked()
            .filter { storedId ->
                storedId != canonicalId &&
                    VaultKeyringUuid.equalsCanonical(storedId, canonicalId)
            }

    private fun resolveStoredIdLocked(canonicalId: String): String {
        if (ALL_FIELDS.any { field -> prefs.contains(key(canonicalId, field)) }) {
            return canonicalId
        }
        return findLegacyStoredIdsLocked(canonicalId).firstOrNull() ?: canonicalId
    }

    private fun migrateLegacyMixedCaseKeysLocked() {
        runCatching {
            val allEntries = prefs.all
            val legacyEntries = allEntries.entries.mapNotNull { (prefKey, value) ->
                if (!prefKey.startsWith(KEY_PREFIX)) return@mapNotNull null
                val remainder = prefKey.removePrefix(KEY_PREFIX)
                val matchedField = ALL_FIELDS.firstOrNull { remainder.endsWith("_$it") }
                    ?: return@mapNotNull null
                val rawUserId = remainder.removeSuffix("_$matchedField")
                if (rawUserId.isBlank()) return@mapNotNull null
                val canonicalId = VaultKeyringUuid.canonicalize(rawUserId)
                if (rawUserId == canonicalId) return@mapNotNull null
                Triple(prefKey, key(canonicalId, matchedField), value)
            }
            if (legacyEntries.isEmpty()) return
            val editor = prefs.edit()
            for ((legacyKey, canonicalKey, value) in legacyEntries) {
                if (!allEntries.containsKey(canonicalKey)) {
                    when (value) {
                        is String -> editor.putString(canonicalKey, value)
                        is Int -> editor.putInt(canonicalKey, value)
                        is Boolean -> editor.putBoolean(canonicalKey, value)
                        is Long -> editor.putLong(canonicalKey, value)
                        is Float -> editor.putFloat(canonicalKey, value)
                    }
                }
                editor.remove(legacyKey)
            }
            editor.commit()
        }
    }

    private fun removeAllKeysForUser(editor: SharedPreferences.Editor, vaultUserUuid: String) {
        val canonicalId = VaultKeyringUuid.canonicalize(vaultUserUuid)
        val idsToRemove = buildSet {
            add(canonicalId)
            add(vaultUserUuid)
            addAll(findLegacyStoredIdsLocked(canonicalId))
        }
        for (id in idsToRemove) {
            for (field in ALL_FIELDS) {
                editor.remove(key(id, field))
            }
        }
        removeSignInKeys(editor, canonicalId)
    }

    /** Removes what is kept about the last sign-in outside the kind record. */
    private fun removeSignInKeys(editor: SharedPreferences.Editor, vaultUserUuid: String) {
        editor.remove(accessKey(REFUSED_PREFIX, vaultUserUuid))
        editor.remove(accessKey(SUSPENDED_PREFIX, vaultUserUuid))
        editor.remove(accessKey(SIGN_IN_PREFIX, vaultUserUuid))
        editor.remove(accessKey(DEVICE_UNLOCK_DECLINED_PREFIX, vaultUserUuid))
        accessClock?.close(VaultKeyringUuid.canonicalize(vaultUserUuid))
    }

    private fun key(userId: String, field: String): String = "$KEY_PREFIX${userId}_$field"

    companion object {
        /** The server ends a sign-in after 8 hours without a refresh; the check runs hourly. */
        internal const val REFRESH_AFTER_MS: Long = 6L * 60L * 60L * 1000L

        private const val PREFS_NAME = "ky_vault_keyring_meta"
        private const val PENDING_WIPE_DIR_NAME = "ky_vault_keyring_pending_wipes"
        private const val WIPE_ALL_MARKER_NAME = "wipe_all.pending"
        private const val WIPE_USER_MARKER_PREFIX = "wipe_user_"
        private const val KEY_PREFIX = "vault_kr_"
        private const val KIND_KEYRING_V1 = "keyring/1"

        // Outside KEY_PREFIX, so these never count as part of a kind record.
        private const val REFUSED_PREFIX = "vault_access_refused_"
        private const val SUSPENDED_PREFIX = "vault_access_suspended_"
        private const val ENDED_PREFIX = "vault_ended_"
        private const val SIGN_IN_PREFIX = "vault_sign_in_id_"
        private const val SIGN_OUT_PREFIX = "vault_sign_out_pending_"
        private const val DEVICE_UNLOCK_DECLINED_PREFIX = "vault_device_unlock_declined_"

        private const val FIELD_KIND = "kind"
        private const val LEGACY_FIELD_HAS_WRAP = "has_wrap"
        private const val FIELD_ISSUER = "issuer"
        private const val FIELD_ORG_ID = "org_id"
        private const val FIELD_KY_USER_ID = "ky_user_id"
        private const val FIELD_KEY_VERSION = "key_version"
        private const val FIELD_HAS_MP = "has_mp"

        private val ALL_FIELDS = listOf(
            FIELD_KIND,
            LEGACY_FIELD_HAS_WRAP,
            FIELD_ISSUER,
            FIELD_ORG_ID,
            FIELD_KY_USER_ID,
            FIELD_KEY_VERSION,
            FIELD_HAS_MP,
        )
    }
}
