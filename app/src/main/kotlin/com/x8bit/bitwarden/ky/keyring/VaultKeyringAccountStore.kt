package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.content.SharedPreferences
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.clearPinMaterial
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
    private val authDiskSource: AuthDiskSource? = null,
) {
    constructor(
        context: Context,
        authDiskSource: AuthDiskSource? = null,
    ) : this(
        prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        packageName = context.packageName,
        authDiskSource = authDiskSource,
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

    private val _changesFlow = MutableStateFlow(0L)

    /** Monotonic revision emitted whenever keyring account metadata is saved or cleared. */
    val changesFlow: StateFlow<Long> = _changesFlow.asStateFlow()

    fun hasKeyringWrap(vaultUserUuid: String): Boolean =
        prefs.getBoolean(key(vaultUserUuid, "has_wrap"), false)

    fun getMetadata(vaultUserUuid: String): KeyringAccountMetadata? {
        if (!hasKeyringWrap(vaultUserUuid)) return null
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

    fun saveMetadata(metadata: KeyringAccountMetadata) {
        prefs.edit()
            .putBoolean(key(metadata.vaultUserUuid, "has_wrap"), true)
            .putString(key(metadata.vaultUserUuid, "issuer"), metadata.issuer)
            .putString(key(metadata.vaultUserUuid, "org_id"), metadata.orgId)
            .putString(key(metadata.vaultUserUuid, "ky_user_id"), metadata.kyUserId)
            .putInt(key(metadata.vaultUserUuid, "key_version"), metadata.keyVersion)
            .putBoolean(key(metadata.vaultUserUuid, "has_mp"), metadata.hasMasterPassword)
            .apply()
        authDiskSource?.clearPinMaterial(userId = metadata.vaultUserUuid)
        _changesFlow.update { it + 1L }
    }

    fun clearAccount(vaultUserUuid: String) {
        prefs.edit()
            .remove(key(vaultUserUuid, "has_wrap"))
            .remove(key(vaultUserUuid, "issuer"))
            .remove(key(vaultUserUuid, "org_id"))
            .remove(key(vaultUserUuid, "ky_user_id"))
            .remove(key(vaultUserUuid, "key_version"))
            .remove(key(vaultUserUuid, "has_mp"))
            .apply()
        _changesFlow.update { it + 1L }
    }

    fun clearAll() {
        prefs.edit().clear().apply()
        _changesFlow.update { it + 1L }
    }

    private fun key(userId: String, field: String): String = "vault_kr_${userId}_$field"

    companion object {
        private const val PREFS_NAME = "ky_vault_keyring_meta"
    }
}
