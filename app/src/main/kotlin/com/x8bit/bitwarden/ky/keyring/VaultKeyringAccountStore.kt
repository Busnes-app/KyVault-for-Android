package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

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
) {
    constructor(context: Context) : this(
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        packageName = context.packageName,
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

    private val stateLock = Any()
    private val inProgressRegistrations = mutableSetOf<String>()
    private val _changesFlow = MutableStateFlow(0L)

    /** Monotonic revision emitted whenever keyring account metadata is saved or cleared. */
    val changesFlow: StateFlow<Long> = _changesFlow.asStateFlow()

    /**
     * Single canonical predicate answering whether [vaultUserUuid] is a keyring account.
     *
     * Fails closed: if a truncated/corrupted keyring record exists for [vaultUserUuid], returns
     * `true` so callers never fall back to legacy password/PIN/auto-unlock paths.
     */
    fun isKeyringAccount(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        getAccountKindLocked(vaultUserUuid) != null || isKeyringRecordCorruptedLocked(vaultUserUuid)
    }

    /**
     * Compatibility alias delegating to [isKeyringAccount].
     */
    fun hasKeyringWrap(vaultUserUuid: String): Boolean = isKeyringAccount(vaultUserUuid)

    /**
     * Returns `true` when [vaultUserUuid] has a complete, valid immutable kind record.
     */
    fun hasValidKindRecord(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        getAccountKindLocked(vaultUserUuid) != null
    }

    /**
     * Returns `true` when partial or malformed keyring metadata keys exist for [vaultUserUuid]
     * without a complete, valid kind record.
     */
    fun isKeyringRecordCorrupted(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        isKeyringRecordCorruptedLocked(vaultUserUuid)
    }

    /**
     * Returns the immutable identity scope for [vaultUserUuid], or `null` if absent or corrupted.
     */
    fun getAccountKind(vaultUserUuid: String): KeyringAccountIdentity? = synchronized(stateLock) {
        getAccountKindLocked(vaultUserUuid)
    }

    /**
     * Returns full public coordinates and current `keyVersion` for [vaultUserUuid], or `null` if
     * absent or incomplete.
     */
    fun getMetadata(vaultUserUuid: String): KeyringAccountMetadata? = synchronized(stateLock) {
        getMetadataLocked(vaultUserUuid)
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
     * persistence returns `false`, if identity does not match an existing record, or if
     * `keyVersion` would downgrade.
     */
    fun registerOrVerifyAccount(metadata: KeyringAccountMetadata) {
        validateMetadataInput(metadata)
        synchronized(stateLock) {
            val userId = metadata.vaultUserUuid
            if (isKeyringRecordCorruptedLocked(userId)) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    "Corrupted keyring account record for account.",
                )
            }
            val existingKind = getAccountKindLocked(userId)
            if (existingKind == null) {
                persistNewKindAndVersionLocked(metadata)
            } else {
                verifyIdentityAndAdvanceVersionLocked(existingKind, metadata)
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
            val existingKind = getAccountKindLocked(vaultUserUuid)
                ?: throw VaultKeyringException(
                    VaultKeyringErrorCode.INVALID_TRANSCRIPT,
                    "Cannot update keyVersion without a valid keyring account record.",
                )
            val currentVersion = prefs.getInt(key(existingKind.vaultUserUuid, FIELD_KEY_VERSION), 0)
            if (newKeyVersion < currentVersion) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.DOWNGRADE_REFUSED,
                    "Refusing keyring keyVersion downgrade from $currentVersion to $newKeyVersion.",
                )
            }
            if (newKeyVersion == currentVersion) return
            val committed = prefs.edit()
                .putInt(key(vaultUserUuid, FIELD_KEY_VERSION), newKeyVersion)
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
     * Marks [vaultUserUuid] as having an account registration in progress while [block] executes
     * so concurrent startup orphan reconciliation will not delete its newly written kind record.
     */
    fun <T> withAccountRegistrationLock(vaultUserUuid: String, block: () -> T): T {
        synchronized(stateLock) {
            inProgressRegistrations.add(vaultUserUuid)
        }
        return try {
            block()
        } finally {
            synchronized(stateLock) {
                inProgressRegistrations.remove(vaultUserUuid)
            }
        }
    }

    /**
     * Removes any stored keyring kind records whose `vaultUserUuid` is not present in
     * [activeAccountIds] and not currently inside [withAccountRegistrationLock].
     *
     * Returns the set of orphaned account IDs that were removed.
     */
    fun reconcileOrphanedAccounts(activeAccountIds: Set<String>): Set<String> =
        synchronized(stateLock) {
            val orphans = listStoredAccountIdsLocked()
                .filter { it !in activeAccountIds && it !in inProgressRegistrations }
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
     */
    fun clearAccount(vaultUserUuid: String) {
        synchronized(stateLock) {
            val editor = prefs.edit()
            removeAllKeysForUser(editor, vaultUserUuid)
            editor.commit()
            _changesFlow.update { it + 1L }
        }
    }

    /**
     * Clears all stored keyring records via synchronous `commit()`.
     */
    fun clearAll() {
        synchronized(stateLock) {
            prefs.edit().clear().commit()
            _changesFlow.update { it + 1L }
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
            .putBoolean(key(userId, FIELD_HAS_WRAP), true)
            .putString(key(userId, FIELD_ISSUER), metadata.issuer)
            .putString(key(userId, FIELD_ORG_ID), metadata.orgId)
            .putString(key(userId, FIELD_KY_USER_ID), metadata.kyUserId)
            .putBoolean(key(userId, FIELD_HAS_MP), metadata.hasMasterPassword)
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
        val existingVersion = prefs.getInt(key(userId, FIELD_KEY_VERSION), 0)
        if (metadata.keyVersion < existingVersion) {
            val message = "Refusing keyring keyVersion downgrade from " +
                "$existingVersion to ${metadata.keyVersion}."
            throw VaultKeyringException(
                VaultKeyringErrorCode.DOWNGRADE_REFUSED,
                message,
            )
        }
        val existingHasMp = prefs.getBoolean(key(userId, FIELD_HAS_MP), false)
        if (metadata.keyVersion > existingVersion || metadata.hasMasterPassword != existingHasMp) {
            val committed = prefs.edit()
                .putInt(key(userId, FIELD_KEY_VERSION), metadata.keyVersion)
                .putBoolean(key(userId, FIELD_HAS_MP), metadata.hasMasterPassword)
                .commit()
            if (!committed) {
                throw VaultKeyringException(
                    VaultKeyringErrorCode.UNAVAILABLE,
                    "Failed to update keyring keyVersion.",
                )
            }
        }
    }

    private fun getAccountKindLocked(vaultUserUuid: String): KeyringAccountIdentity? {
        val kindMarker = prefs.getString(key(vaultUserUuid, FIELD_KIND), null)
        val hasWrap = prefs.getBoolean(key(vaultUserUuid, FIELD_HAS_WRAP), false)
        if (kindMarker != KIND_KEYRING_V1 && !hasWrap) return null
        val issuer = prefs.getString(key(vaultUserUuid, FIELD_ISSUER), null)
            ?.takeIf { it.isNotBlank() } ?: return null
        val orgId = prefs.getString(key(vaultUserUuid, FIELD_ORG_ID), null)
            ?.takeIf { it.isNotBlank() } ?: return null
        val kyUserId = prefs.getString(key(vaultUserUuid, FIELD_KY_USER_ID), null)
            ?.takeIf { it.isNotBlank() } ?: return null
        return KeyringAccountIdentity(
            vaultUserUuid = vaultUserUuid,
            issuer = issuer,
            orgId = orgId,
            kyUserId = kyUserId,
        )
    }

    private fun getMetadataLocked(vaultUserUuid: String): KeyringAccountMetadata? {
        val identity = getAccountKindLocked(vaultUserUuid) ?: return null
        val keyVersion = prefs.getInt(key(vaultUserUuid, FIELD_KEY_VERSION), 0)
        if (keyVersion < 1) return null
        return KeyringAccountMetadata(
            vaultUserUuid = identity.vaultUserUuid,
            issuer = identity.issuer,
            orgId = identity.orgId,
            kyUserId = identity.kyUserId,
            keyVersion = keyVersion,
            hasMasterPassword = prefs.getBoolean(key(vaultUserUuid, FIELD_HAS_MP), false),
        )
    }

    private fun isKeyringRecordCorruptedLocked(vaultUserUuid: String): Boolean {
        val hasAnyKey = ALL_FIELDS.any { field -> prefs.contains(key(vaultUserUuid, field)) }
        if (!hasAnyKey) return false
        return getMetadataLocked(vaultUserUuid) == null
    }

    private fun listStoredAccountIdsLocked(): Set<String> = prefs.all.keys
        .asSequence()
        .filter { it.startsWith(KEY_PREFIX) }
        .map { it.removePrefix(KEY_PREFIX) }
        .mapNotNull { remainder ->
            val matchedField = ALL_FIELDS.firstOrNull { remainder.endsWith("_$it") }
            matchedField?.let { remainder.removeSuffix("_$it") }?.takeIf { it.isNotBlank() }
        }
        .toSet()

    private fun removeAllKeysForUser(editor: SharedPreferences.Editor, vaultUserUuid: String) {
        for (field in ALL_FIELDS) {
            editor.remove(key(vaultUserUuid, field))
        }
    }

    private fun key(userId: String, field: String): String = "$KEY_PREFIX${userId}_$field"

    companion object {
        private const val PREFS_NAME = "ky_vault_keyring_meta"
        private const val KEY_PREFIX = "vault_kr_"
        private const val KIND_KEYRING_V1 = "keyring/1"

        private const val FIELD_KIND = "kind"
        private const val FIELD_HAS_WRAP = "has_wrap"
        private const val FIELD_ISSUER = "issuer"
        private const val FIELD_ORG_ID = "org_id"
        private const val FIELD_KY_USER_ID = "ky_user_id"
        private const val FIELD_KEY_VERSION = "key_version"
        private const val FIELD_HAS_MP = "has_mp"

        private val ALL_FIELDS = listOf(
            FIELD_KIND,
            FIELD_HAS_WRAP,
            FIELD_ISSUER,
            FIELD_ORG_ID,
            FIELD_KY_USER_ID,
            FIELD_KEY_VERSION,
            FIELD_HAS_MP,
        )
    }
}
