package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.content.SharedPreferences
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * Non-secret per-account keyring metadata store (`2026-12-10-vault-keyring-unlock-design.md` §7.4–§7.5).
 *
 * Security invariant (Spec §7.9 Test A5): NEVER stores any subkey, seed, `#kh=`, or user key.
 * Holds only public scope coordinates (`issuer`, `orgId`, `kyUserId`, `keyVersion`) needed to
 * bind AAD on [VaultUserKeyStore] and to enforce Spec Test A7 (hiding App PIN and *Never* timeout)
 * and §7.3 (skipping *Set master password*).
 */
class VaultKeyringAccountStore(
    private val prefs: SharedPreferences,
    private val packageName: String,
    private val legacyUnlockRetirer: KeyringLegacyUnlockRetirer? = null,
) {
    constructor(
        prefs: SharedPreferences,
        packageName: String,
        authDiskSource: AuthDiskSource?,
    ) : this(
        prefs = prefs,
        packageName = packageName,
        legacyUnlockRetirer = authDiskSource?.let { KeyringLegacyUnlockRetirer(authDiskSource = it) },
    )

    constructor(
        context: Context,
        legacyUnlockRetirer: KeyringLegacyUnlockRetirer? = null,
    ) : this(
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        packageName = context.packageName,
        legacyUnlockRetirer = legacyUnlockRetirer,
    )

    data class KeyringAccountMetadata(
        val vaultUserUuid: String,
        val issuer: String,
        val orgId: String,
        val kyUserId: String,
        val keyVersion: Int,
        val hasMasterPassword: Boolean,
    ) {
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
    private val _changesFlow = MutableStateFlow(0L)

    /** Monotonic revision emitted whenever keyring account metadata is saved or cleared. */
    val changesFlow: StateFlow<Long> = _changesFlow.asStateFlow()

    fun hasKeyringWrap(vaultUserUuid: String): Boolean = synchronized(stateLock) {
        prefs.getBoolean(key(vaultUserUuid, "has_wrap"), false)
    }

    fun getMetadata(vaultUserUuid: String): KeyringAccountMetadata? = synchronized(stateLock) {
        getMetadataLocked(vaultUserUuid)
    }

    private fun getMetadataLocked(vaultUserUuid: String): KeyringAccountMetadata? {
        if (!prefs.getBoolean(key(vaultUserUuid, "has_wrap"), false)) return null
        val issuer = prefs.getString(key(vaultUserUuid, "issuer"), null) ?: return null
        val orgId = prefs.getString(key(vaultUserUuid, "org_id"), null) ?: return null
        val kyUserId = prefs.getString(key(vaultUserUuid, "ky_user_id"), null) ?: return null
        val keyVersion = prefs.getInt(key(vaultUserUuid, "key_version"), 0)
        if (keyVersion < 1) return null
        return KeyringAccountMetadata(
            vaultUserUuid = vaultUserUuid,
            issuer = issuer,
            orgId = orgId,
            kyUserId = kyUserId,
            keyVersion = keyVersion,
            hasMasterPassword = prefs.getBoolean(key(vaultUserUuid, "has_mp"), false),
        )
    }

    fun getRecordScope(vaultUserUuid: String): VaultUserKeyRecordFormat.Scope? =
        getMetadata(vaultUserUuid)?.toRecordScope(packageName)

    /**
     * Atomically persists [metadata] and, ONLY after persistence succeeds, retires any legacy
     * unlock material for [metadata.vaultUserUuid]. If persisting fails, rolls back to the prior
     * metadata state without retiring legacy unlock material.
     */
    fun saveMetadata(metadata: KeyringAccountMetadata) {
        synchronized(stateLock) {
            val userId = metadata.vaultUserUuid
            val previousHadWrap = prefs.getBoolean(key(userId, "has_wrap"), false)
            val previousMetadata = getMetadataLocked(userId)
            val persisted = try {
                prefs.edit()
                    .putBoolean(key(userId, "has_wrap"), true)
                    .putString(key(userId, "issuer"), metadata.issuer)
                    .putString(key(userId, "org_id"), metadata.orgId)
                    .putString(key(userId, "ky_user_id"), metadata.kyUserId)
                    .putInt(key(userId, "key_version"), metadata.keyVersion)
                    .putBoolean(key(userId, "has_mp"), metadata.hasMasterPassword)
                    .commit()
            } catch (e: Exception) {
                restoreMetadataLocked(userId, previousHadWrap, previousMetadata)
                throw e
            }
            if (!persisted) {
                restoreMetadataLocked(userId, previousHadWrap, previousMetadata)
                throw IllegalStateException("Failed to persist keyring account metadata.")
            }
            legacyUnlockRetirer?.retire(userId)
            _changesFlow.update { it + 1L }
        }
    }

    /**
     * Retires all legacy unlock material for [vaultUserUuid] under the shared keyring account lock.
     */
    fun retireLegacyUnlockMaterial(vaultUserUuid: String) {
        synchronized(stateLock) {
            legacyUnlockRetirer?.retire(vaultUserUuid)
        }
    }

    /**
     * Runs [block] under the shared keyring account lock ONLY when [vaultUserUuid] is NOT a
     * keyring account. If [vaultUserUuid] is already keyring-wrapped, retires any stale legacy
     * unlock material instead and returns `false`.
     */
    fun runIfNotKeyringAccount(vaultUserUuid: String, block: () -> Unit): Boolean =
        synchronized(stateLock) {
            if (prefs.getBoolean(key(vaultUserUuid, "has_wrap"), false)) {
                legacyUnlockRetirer?.retire(vaultUserUuid)
                false
            } else {
                block()
                true
            }
        }

    fun clearAccount(vaultUserUuid: String) {
        synchronized(stateLock) {
            prefs.edit()
                .remove(key(vaultUserUuid, "has_wrap"))
                .remove(key(vaultUserUuid, "issuer"))
                .remove(key(vaultUserUuid, "org_id"))
                .remove(key(vaultUserUuid, "ky_user_id"))
                .remove(key(vaultUserUuid, "key_version"))
                .remove(key(vaultUserUuid, "has_mp"))
                .commit()
            _changesFlow.update { it + 1L }
        }
    }

    fun clearAll() {
        synchronized(stateLock) {
            prefs.edit().clear().commit()
            _changesFlow.update { it + 1L }
        }
    }

    private fun restoreMetadataLocked(
        userId: String,
        previousHadWrap: Boolean,
        previousMetadata: KeyringAccountMetadata?,
    ) {
        runCatching {
            val editor = prefs.edit()
            if (previousHadWrap && previousMetadata != null) {
                editor
                    .putBoolean(key(userId, "has_wrap"), true)
                    .putString(key(userId, "issuer"), previousMetadata.issuer)
                    .putString(key(userId, "org_id"), previousMetadata.orgId)
                    .putString(key(userId, "ky_user_id"), previousMetadata.kyUserId)
                    .putInt(key(userId, "key_version"), previousMetadata.keyVersion)
                    .putBoolean(key(userId, "has_mp"), previousMetadata.hasMasterPassword)
            } else if (previousHadWrap) {
                editor.putBoolean(key(userId, "has_wrap"), true)
            } else {
                editor
                    .remove(key(userId, "has_wrap"))
                    .remove(key(userId, "issuer"))
                    .remove(key(userId, "org_id"))
                    .remove(key(userId, "ky_user_id"))
                    .remove(key(userId, "key_version"))
                    .remove(key(userId, "has_mp"))
            }
            editor.commit()
        }
    }

    private fun key(userId: String, field: String): String = "vault_kr_${userId}_$field"

    companion object {
        private const val PREFS_NAME = "ky_vault_keyring_meta"
    }
}
