package com.x8bit.bitwarden.ky.keyring

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.util.Base64
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Per-use Android Keystore cache for the 64-byte Bitwarden user key
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.4, §7.5, §7.9 Tests A2 & A3).
 *
 * - Keystore aliases: A/B dual slots (`org.kysecurity.vault.user_key.v1` and
 *   `org.kysecurity.vault.user_key.v1.alt`) so re-saving stages a new key without destroying an
 *   existing working biometric unlock if the user cancels, authentication fails, or the process
 *   dies before [commitSave] completes.
 * - AES-256-GCM, StrongBox with TEE fallback, `setRandomizedEncryptionRequired(true)`,
 *   `setUnlockedDeviceRequired(true)`, `setUserAuthenticationRequired(true)`,
 *   `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)`.
 * - Does NOT set `setInvalidatedByBiometricEnrollment(true)` (§7.4: device credential already
 *   opens this key).
 * - Record bundle: active alias, owning `(vaultUserUuid, issuer)`, and the 93-byte
 *   [VaultUserKeyRecordFormat] payload are committed together in a single atomic file write
 *   (fsync + rename) under `noBackupFilesDir` before deleting the superseded Keystore alias, so
 *   process death during [commitSave] can never leave an unowned record without a pointer.
 * - No secure lock screen (`!isDeviceSecure()`): nothing cached; returns [PrepareResult.NoDeviceLock].
 * - On `KeyPermanentlyInvalidatedException`, missing alias, or scope/AAD mismatch: deletes both
 *   the file and aliases and returns [PrepareResult.Invalidated] without regenerating the user key.
 */
@Suppress("TooManyFunctions")
class VaultUserKeyStore(
    private val recordDir: File,
    private val isDeviceSecure: () -> Boolean,
    private val keyStoreBackend: KeyStoreBackend = AndroidKeyStoreBackend(),
) {

    constructor(context: Context) : this(
        recordDir = context.noBackupFilesDir,
        isDeviceSecure = {
            context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true
        },
    )

    interface KeyStoreBackend {
        fun getKey(alias: String): SecretKey?
        fun generateKey(alias: String): SecretKey
        fun deleteKey(alias: String)
        fun createEncryptCipher(key: SecretKey): Cipher
        fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher
        /** Returns `true` if a key exists for [alias] in the backing keystore. */
        fun hasKey(alias: String): Boolean =
            runCatching { getKey(alias) != null }.getOrDefault(true)
    }

    /**
     * Ownership classification of the on-disk cached user-key record relative to a queried account.
     */
    enum class CacheOwnershipState {
        /** No cached record file and no pointer file exist on disk. */
        NONE,

        /** Valid pointer and/or record owned by the queried account. */
        OWNED_BY_USER,

        /** Valid pointer owned by a different account. */
        OWNED_BY_OTHER,

        /** Missing pointer with record blob, malformed pointer, or legacy unowned pointer. */
        CORRUPT_OR_UNOWNED,
    }

    sealed class PrepareResult {
        /** Ready to pass [cipher] inside `BiometricPrompt.CryptoObject(cipher)`. */
        data class Ready(val cipher: Cipher) : PrepareResult()

        /** Cached record belongs to a different account; leave it intact and prompt Krotri sign-in. */
        data object DifferentAccount : PrepareResult()

        /** Device has no secure lock screen; caller must run fresh keyring sign-in (`prompt=login`). */
        data object NoDeviceLock : PrepareResult()

        /** Record or key was missing, invalidated, or mismatched; cache wiped; prompt *Unlock with Krotri Account*. */
        data object Invalidated : PrepareResult()

        /** The Keystore cannot use the key right now; cache kept, so a later attempt may work. */
        data object Unavailable : PrepareResult()
    }

    sealed class DecryptResult {
        /** Verified 64-byte user key; caller MUST wipe [verifiedKey] after passing to unlock. */
        data class Success(val verifiedKey: KeyringVerifiedUserKey) : DecryptResult() {
            val userKey: ByteArray get() = verifiedKey.copyRawKeyBytes()
        }

        /** Keystore invalidated, tampered, or scope mismatch; cache wiped; never re-initialize user key. */
        data object Invalidated : DecryptResult()

        /** The Keystore could not finish the decryption right now; cache kept. */
        data object Unavailable : DecryptResult()
    }

    private val lock = Any()
    private var pendingSaveAlias: String? = null

    // Names the newest prepared save until it has ended, also while it is being written.
    private var latestSaveCipher: Cipher? = null
    private val _changesFlow = MutableStateFlow(0L)

    /** Monotonic revision emitted whenever the cached key record is saved or wiped. */
    val changesFlow: StateFlow<Long> = _changesFlow.asStateFlow()

    private val primaryRecordFile: File
        get() = File(recordDir, VaultUserKeyRecordFormat.RECORD_FILENAME)

    private val altRecordFile: File
        get() = File(recordDir, ALT_RECORD_FILENAME)

    private val aliasPointerFile: File
        get() = File(recordDir, ALIAS_POINTER_FILENAME)

    private data class PointerState(
        val alias: String,
        val vaultUserUuid: String?,
        val issuer: String?,
        val inlineRecordBytes: ByteArray? = null,
        val malformed: Boolean = false,
    )

    private val pointerJson = Json { ignoreUnknownKeys = true }

    @Suppress("CyclomaticComplexMethod", "ReturnCount")
    private fun readPointerLocked(): PointerState {
        if (!aliasPointerFile.isFile) {
            return PointerState(alias = PRIMARY_KEYSTORE_ALIAS, vaultUserUuid = null, issuer = null)
        }
        val raw = runCatching { aliasPointerFile.readText(Charsets.UTF_8).trim() }.getOrNull()
        if (raw.isNullOrEmpty()) {
            return PointerState(
                alias = PRIMARY_KEYSTORE_ALIAS,
                vaultUserUuid = null,
                issuer = null,
                malformed = true,
            )
        }
        if (raw == PRIMARY_KEYSTORE_ALIAS || raw == ALT_KEYSTORE_ALIAS) {
            return PointerState(alias = raw, vaultUserUuid = null, issuer = null)
        }
        val parsed = runCatching { pointerJson.parseToJsonElement(raw) }.getOrNull() as? JsonObject
            ?: return PointerState(
                alias = PRIMARY_KEYSTORE_ALIAS,
                vaultUserUuid = null,
                issuer = null,
                malformed = true,
            )
        val aliasRaw = (parsed["alias"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
        val uuid = (parsed["vaultUserUuid"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.contentOrNull
            ?.takeIf { it.isNotEmpty() }
        val issuer = (parsed["issuer"] as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.contentOrNull
            ?.takeIf { it.isNotEmpty() }
        if ((aliasRaw != PRIMARY_KEYSTORE_ALIAS && aliasRaw != ALT_KEYSTORE_ALIAS) ||
            uuid == null ||
            issuer == null
        ) {
            return PointerState(
                alias = PRIMARY_KEYSTORE_ALIAS,
                vaultUserUuid = null,
                issuer = null,
                malformed = true,
            )
        }
        val recordElement = parsed["record"]
        val inlineRecordBytes = if (recordElement == null) {
            null
        } else {
            val b64 = (recordElement as? JsonPrimitive)
                ?.takeIf { it.isString }
                ?.contentOrNull
                ?: return PointerState(
                    alias = PRIMARY_KEYSTORE_ALIAS,
                    vaultUserUuid = null,
                    issuer = null,
                    malformed = true,
                )
            val decoded = runCatching { Base64.getDecoder().decode(b64) }.getOrNull()
            if (decoded == null || decoded.size != VaultUserKeyRecordFormat.RECORD_BYTES) {
                return PointerState(
                    alias = PRIMARY_KEYSTORE_ALIAS,
                    vaultUserUuid = null,
                    issuer = null,
                    malformed = true,
                )
            }
            decoded
        }
        return PointerState(
            alias = aliasRaw,
            vaultUserUuid = uuid,
            issuer = issuer,
            inlineRecordBytes = inlineRecordBytes,
        )
    }

    private fun encodeBundle(
        alias: String,
        scope: VaultUserKeyRecordFormat.Scope,
        recordBytes: ByteArray,
    ): ByteArray = JsonObject(
        mapOf(
            "alias" to JsonPrimitive(alias),
            "vaultUserUuid" to JsonPrimitive(scope.vaultUserUuid),
            "issuer" to JsonPrimitive(scope.issuer),
            "record" to JsonPrimitive(Base64.getEncoder().encodeToString(recordBytes)),
        ),
    ).toString().toByteArray(Charsets.UTF_8)

    private fun readRecordBytesLocked(pointer: PointerState): ByteArray? {
        pointer.inlineRecordBytes?.let { return it }
        val legacyFile = recordFileFor(pointer.alias)
        if (!legacyFile.isFile) return null
        return runCatching { legacyFile.readBytes() }.getOrNull()
    }

    private fun activeAliasLocked(): String = readPointerLocked().alias

    private fun otherAlias(alias: String): String =
        if (alias == PRIMARY_KEYSTORE_ALIAS) ALT_KEYSTORE_ALIAS else PRIMARY_KEYSTORE_ALIAS

    private fun recordFileFor(alias: String): File =
        if (alias == ALT_KEYSTORE_ALIAS) altRecordFile else primaryRecordFile

    private fun hasActiveRecordLocked(pointer: PointerState = readPointerLocked()): Boolean =
        !pointer.malformed &&
            (pointer.inlineRecordBytes != null || recordFileFor(pointer.alias).isFile)

    fun hasCachedRecord(): Boolean = synchronized(lock) {
        hasActiveRecordLocked()
    }

    /**
     * Returns `true` ONLY when [vaultUserUuid] (and [issuer], when provided) owns a valid cached
     * record on disk AND its backing Keystore alias is present.
     */
    fun hasCachedKeyFor(
        vaultUserUuid: String,
        issuer: String? = null,
    ): Boolean = synchronized(lock) {
        val pointer = readPointerLocked()
        if (pointer.malformed) return@synchronized false
        if (!VaultKeyringUuid.equalsCanonical(pointer.vaultUserUuid, vaultUserUuid)) {
            return@synchronized false
        }
        if (issuer != null && pointer.issuer != issuer) return@synchronized false
        hasActiveRecordLocked(pointer) && keyStoreBackend.hasKey(pointer.alias)
    }

    /**
     * Classifies on-disk cache ownership for [vaultUserUuid], distinguishing valid ownership by
     * [vaultUserUuid], valid ownership by another account, absence, and corrupt/unowned state.
     */
    @Suppress("ReturnCount")
    fun inspectOwnershipForAccount(vaultUserUuid: String): CacheOwnershipState =
        synchronized(lock) {
        val hasPointer = aliasPointerFile.isFile
        val hasAnyRecord = primaryRecordFile.isFile || altRecordFile.isFile
        if (!hasPointer && !hasAnyRecord) {
            return@synchronized CacheOwnershipState.NONE
        }
        if (!hasPointer) {
            return@synchronized CacheOwnershipState.CORRUPT_OR_UNOWNED
        }
        val pointer = readPointerLocked()
        if (pointer.malformed || pointer.vaultUserUuid == null || pointer.issuer == null) {
            return@synchronized CacheOwnershipState.CORRUPT_OR_UNOWNED
        }
        if (VaultKeyringUuid.equalsCanonical(pointer.vaultUserUuid, vaultUserUuid)) {
            CacheOwnershipState.OWNED_BY_USER
        } else {
            CacheOwnershipState.OWNED_BY_OTHER
        }
    }

    /**
     * Returns `true` when any cached keyring record or pointer on disk is owned by [vaultUserUuid].
     */
    fun hasCachedRecordForAccount(vaultUserUuid: String): Boolean =
        inspectOwnershipForAccount(vaultUserUuid) == CacheOwnershipState.OWNED_BY_USER

    /**
     * Deletes local cached record files and Keystore aliases ONLY when the cache is corrupt or
     * unowned (missing pointer with record blob, malformed pointer, or legacy unowned pointer).
     *
     * Never modifies a valid cache owned by another account. Returns `true` if corrupt/unowned
     * material was wiped.
     */
    fun wipeCorruptOrUnowned(): Boolean = synchronized(lock) {
        val hasPointer = aliasPointerFile.isFile
        val hasAnyRecord = primaryRecordFile.isFile || altRecordFile.isFile
        if (!hasPointer && !hasAnyRecord) {
            return@synchronized false
        }
        if (hasPointer) {
            val pointer = readPointerLocked()
            val hasValidOwner = !pointer.malformed &&
                pointer.vaultUserUuid != null &&
                pointer.issuer != null
            if (hasValidOwner) {
                return@synchronized false
            }
        }
        wipeLocked()
        true
    }

    /**
     * Deletes all cached keyring record files, pointer files, and Keystore aliases.
     */
    fun wipeAll() {
        synchronized(lock) {
            wipeLocked()
        }
    }

    /**
     * Prepares a fresh Keystore encryption [Cipher] for `BiometricPrompt.CryptoObject` before
     * saving a newly unwrapped 64-byte user key.
     *
     * When a cached record already exists, generates the new key under the inactive staging alias
     * so cancellation, auth failure, or process death before [commitSave] preserves the existing
     * working biometric unlock.
     */
    fun prepareSave(): PrepareResult = synchronized(lock) {
        if (!isDeviceSecure()) {
            wipeLocked()
            return@synchronized PrepareResult.NoDeviceLock
        }
        val pointer = readPointerLocked()
        val currentActive = pointer.alias
        val hasExisting = hasActiveRecordLocked(pointer)
        val targetAlias = if (hasExisting) otherAlias(currentActive) else PRIMARY_KEYSTORE_ALIAS
        try {
            // Clear any leftover staging key/file from a prior cancelled or crashed save attempt.
            runCatching { keyStoreBackend.deleteKey(targetAlias) }
            runCatching { recordFileFor(targetAlias).delete() }
            if (!hasExisting) {
                runCatching { keyStoreBackend.deleteKey(ALT_KEYSTORE_ALIAS) }
                runCatching { altRecordFile.delete() }
            }
            val key = keyStoreBackend.generateKey(targetAlias)
            val cipher = keyStoreBackend.createEncryptCipher(key)
            pendingSaveAlias = targetAlias
            latestSaveCipher = cipher
            PrepareResult.Ready(cipher)
        } catch (_: KeyPermanentlyInvalidatedException) {
            cleanupStagingLocked(targetAlias, preserveActive = hasExisting)
            PrepareResult.Invalidated
        } catch (_: GeneralSecurityException) {
            cleanupStagingLocked(targetAlias, preserveActive = hasExisting)
            PrepareResult.Invalidated
        } catch (_: ProviderException) {
            cleanupStagingLocked(targetAlias, preserveActive = hasExisting)
            PrepareResult.Unavailable
        }
    }

    /**
     * Cancels an in-progress [prepareSave] (for example when the user dismisses `BiometricPrompt`),
     * deleting only the staging Keystore alias and leaving any existing cached unlock untouched.
     * Only the save prepared with [preparedCipher] ends; a newer one stays.
     */
    fun cancelSave(preparedCipher: Cipher) = synchronized(lock) {
        val staged = pendingSaveAlias ?: return@synchronized
        if (preparedCipher !== latestSaveCipher) return@synchronized
        pendingSaveAlias = null
        latestSaveCipher = null
        val pointer = readPointerLocked()
        if (staged != pointer.alias || !hasActiveRecordLocked(pointer)) {
            runCatching { keyStoreBackend.deleteKey(staged) }
            runCatching { recordFileFor(staged).delete() }
        }
    }

    internal data class StagedSave(
        val targetAlias: String,
        val hasExisting: Boolean,
        val previousPointerBytes: ByteArray?,
        val stagedBytes: ByteArray,
        val tmpFile: File,
        val preparedCipher: Cipher,
    )

    /**
     * Phase 1 of biometric cache commit, designed to run OUTSIDE `VaultKeyringLifecycleGate`:
     * encrypts [userKey] with the authenticated Keystore [authenticatedCipher], wipes it, encodes the
     * bundle, and writes+fsyncs a unique staging file without holding the lifecycle gate or
     * [lock]. Returns `null` if the save was cancelled or a newer one was prepared since.
     */
    internal fun stageSaveOutsideGate(
        authenticatedCipher: Cipher,
        userKey: ByteArray,
        scope: VaultUserKeyRecordFormat.Scope,
    ): StagedSave? {
        require(userKey.size == VaultUserKeyRecordFormat.USER_KEY_BYTES) {
            "User key must be ${VaultUserKeyRecordFormat.USER_KEY_BYTES} bytes"
        }
        if (!isDeviceSecure()) {
            synchronized(lock) { wipeLocked() }
            return null
        }
        val (targetAlias, hasExisting, previousPointerBytes) = synchronized(lock) {
            val target = pendingSaveAlias ?: return null
            if (authenticatedCipher !== latestSaveCipher) return null
            val pointer = readPointerLocked()
            val existing = hasActiveRecordLocked(pointer)
            pendingSaveAlias = null
            val prevBytes = if (aliasPointerFile.isFile) {
                runCatching { aliasPointerFile.readBytes() }.getOrNull()
            } else {
                null
            }
            Triple(target, existing, prevBytes)
        }
        val tmp = File(recordDir, "${aliasPointerFile.name}.${UUID.randomUUID()}.tmp")
        return try {
            val aad = scope.canonicalAad()
            authenticatedCipher.updateAAD(aad)
            val ctAndTag = try {
                authenticatedCipher.doFinal(userKey)
            } finally {
                // Before the file is written, which may take a while.
                userKey.fill(0)
            }
            val iv = authenticatedCipher.iv
            val record = VaultUserKeyRecordFormat.encode(iv, ctAndTag)
            val stagedBytes = encodeBundle(targetAlias, scope, record)
            if (atomicWriteOverrideForTest == null) {
                recordDir.mkdirs()
                FileOutputStream(tmp).use { out ->
                    out.write(stagedBytes)
                    out.fd.sync()
                }
            }
            StagedSave(
                targetAlias = targetAlias,
                hasExisting = hasExisting,
                previousPointerBytes = previousPointerBytes,
                stagedBytes = stagedBytes,
                tmpFile = tmp,
                preparedCipher = authenticatedCipher,
            )
        } catch (_: GeneralSecurityException) {
            runCatching { tmp.delete() }
            synchronized(lock) {
                if (authenticatedCipher === latestSaveCipher) {
                    cleanupStagingLocked(targetAlias, preserveActive = hasExisting)
                }
            }
            null
        } catch (_: IOException) {
            runCatching { tmp.delete() }
            synchronized(lock) {
                if (authenticatedCipher === latestSaveCipher) {
                    cleanupStagingLocked(targetAlias, preserveActive = hasExisting)
                }
            }
            null
        }
    }

    /**
     * Phase 2 of biometric cache commit, designed to run INSIDE `VaultKeyringLifecycleGate`:
     * performs only the atomic pointer rename (`Files.move`) serialized under [lock].
     */
    internal fun publishStagedSaveInsideGate(staged: StagedSave): Boolean = synchronized(lock) {
        if (!isDeviceSecure()) {
            runCatching { staged.tmpFile.delete() }
            wipeLocked()
            return@synchronized false
        }
        // A wipe or a newer save has replaced the key these bytes were encrypted with.
        if (staged.preparedCipher !== latestSaveCipher) {
            runCatching { staged.tmpFile.delete() }
            return@synchronized false
        }
        return@synchronized try {
            val override = atomicWriteOverrideForTest
            if (override != null) {
                override(aliasPointerFile, staged.stagedBytes)
                runCatching { staged.tmpFile.delete() }
            } else {
                Files.move(
                    staged.tmpFile.toPath(),
                    aliasPointerFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            }
            true
        } catch (_: GeneralSecurityException) {
            runCatching { staged.tmpFile.delete() }
            cleanupStagingLocked(staged.targetAlias, preserveActive = staged.hasExisting)
            false
        } catch (_: IOException) {
            runCatching { staged.tmpFile.delete() }
            cleanupStagingLocked(staged.targetAlias, preserveActive = staged.hasExisting)
            false
        }
    }

    /**
     * Phase 3 of biometric cache commit, designed to run OUTSIDE `VaultKeyringLifecycleGate`:
     * fsyncs the directory (rolling back only if the pointer file still holds our staged bytes, so
     * a concurrent wipe can never be undone) and deletes the superseded Keystore alias and any
     * legacy record files.
     */
    internal fun finishPublishedSaveOutsideGate(staged: StagedSave): Boolean {
        try {
            if (atomicWriteOverrideForTest == null) {
                syncDirectory(recordDir)
            }
        } catch (_: IOException) {
            synchronized(lock) {
                if (staged.preparedCipher !== latestSaveCipher) return false
                val currentBytes = if (aliasPointerFile.isFile) {
                    runCatching { aliasPointerFile.readBytes() }.getOrNull()
                } else {
                    null
                }
                if (currentBytes != null && currentBytes.contentEquals(staged.stagedBytes)) {
                    restoreAfterFailedDirSync(
                        target = aliasPointerFile,
                        previousBytes = staged.previousPointerBytes,
                    )
                }
                cleanupStagingLocked(staged.targetAlias, preserveActive = staged.hasExisting)
            }
            return false
        }
        synchronized(lock) {
            // A newer save has its key under the other alias by now.
            if (staged.preparedCipher === latestSaveCipher) {
                latestSaveCipher = null
                runCatching { keyStoreBackend.deleteKey(otherAlias(staged.targetAlias)) }
            }
            runCatching { primaryRecordFile.delete() }
            runCatching { altRecordFile.delete() }
            _changesFlow.update { it + 1L }
        }
        return true
    }

    /**
     * Cleans up an unpublished [StagedSave] outside the lifecycle gate when eligibility changed
     * while the biometric encryption or staging write ran.
     */
    internal fun abortStagedSaveOutsideGate(staged: StagedSave) {
        runCatching { staged.tmpFile.delete() }
        synchronized(lock) {
            if (staged.preparedCipher !== latestSaveCipher) return
            latestSaveCipher = null
            val pointer = readPointerLocked()
            if (staged.targetAlias != pointer.alias || !hasActiveRecordLocked(pointer)) {
                runCatching { keyStoreBackend.deleteKey(staged.targetAlias) }
                runCatching { recordFileFor(staged.targetAlias).delete() }
            }
        }
    }

    /**
     * Completes saving [userKey] using the authenticated [CryptoObject] [cipher] from
     * `BiometricPrompt.AuthenticationResult.cryptoObject.cipher`.
     *
     * Commits the active alias, owning `(vaultUserUuid, issuer)`, and 93-byte encrypted record
     * together in a single atomic file write (fsync + rename) before deleting the superseded
     * Keystore alias and any legacy separate record files.
     */
    fun commitSave(
        authenticatedCipher: Cipher,
        userKey: ByteArray,
        scope: VaultUserKeyRecordFormat.Scope,
    ): Boolean {
        val staged = stageSaveOutsideGate(
            authenticatedCipher = authenticatedCipher,
            userKey = userKey.copyOf(),
            scope = scope,
        ) ?: return false
        if (!publishStagedSaveInsideGate(staged)) {
            return false
        }
        return finishPublishedSaveOutsideGate(staged)
    }

    /**
     * Prepares a decryption [Cipher] for `BiometricPrompt.CryptoObject` to unlock an existing
     * cached user key.
     *
     * When [expectedVaultUserUuid] is supplied and the cached pointer belongs to a different
     * account (or different [expectedIssuer]), returns [PrepareResult.DifferentAccount] WITHOUT
     * wiping the other account's cached record or Keystore alias.
     */
    fun prepareUnlock(
        expectedVaultUserUuid: String? = null,
        expectedIssuer: String? = null,
    ): PrepareResult = synchronized(lock) {
        if (!isDeviceSecure()) {
            wipeLocked()
            return@synchronized PrepareResult.NoDeviceLock
        }
        val pointer = readPointerLocked()
        if (pointer.malformed) {
            wipeLocked()
            return@synchronized PrepareResult.Invalidated
        }
        // Check owner BEFORE touching any staging alias or wiping a missing record so another
        // account's cached unlock can never be destroyed.
        if (expectedVaultUserUuid != null && pointer.vaultUserUuid != null) {
            val issuerMatches = expectedIssuer == null ||
                pointer.issuer == null ||
                pointer.issuer == expectedIssuer
            val ownerMatches =
                VaultKeyringUuid.equalsCanonical(pointer.vaultUserUuid, expectedVaultUserUuid) &&
                    issuerMatches
            if (!ownerMatches) {
                return@synchronized PrepareResult.DifferentAccount
            }
        }
        val activeAlias = pointer.alias
        // If no save is in progress, clean up any orphaned staging key/file from a prior process death.
        if (latestSaveCipher == null) {
            val staleAlias = otherAlias(activeAlias)
            runCatching { keyStoreBackend.deleteKey(staleAlias) }
            runCatching { recordFileFor(staleAlias).delete() }
        }
        val rawBytes = readRecordBytesLocked(pointer)
            ?: run {
                wipeLocked()
                return@synchronized PrepareResult.Invalidated
            }
        val parsed = runCatching { VaultUserKeyRecordFormat.decode(rawBytes) }.getOrNull()
            ?: run {
                wipeLocked()
                return@synchronized PrepareResult.Invalidated
            }
        try {
            val key = keyStoreBackend.getKey(activeAlias)
                ?: run {
                    // Spec §7.9 Test A3(b): missing alias -> delete record file and prompt
                    // Unlock with Krotri Account.
                    wipeLocked()
                    return@synchronized PrepareResult.Invalidated
                }
            PrepareResult.Ready(keyStoreBackend.createDecryptCipher(key, parsed.iv))
        } catch (_: KeyPermanentlyInvalidatedException) {
            // Spec §7.9 Test A3(a)/(c): invalidated key -> delete record and alias.
            wipeLocked()
            PrepareResult.Invalidated
        } catch (_: GeneralSecurityException) {
            // Every other Keystore error may pass. If it does not, signing in replaces the key.
            PrepareResult.Unavailable
        } catch (_: ProviderException) {
            PrepareResult.Unavailable
        }
    }

    /**
     * Decrypts the cached 64-byte user key using the authenticated [CryptoObject] [cipher].
     * An AAD/scope mismatch, a tag failure or a permanently invalidated key wipes the record and
     * aliases. Any other Keystore error keeps them.
     */
    fun finishUnlock(
        authenticatedCipher: Cipher,
        scope: VaultUserKeyRecordFormat.Scope,
    ): DecryptResult = synchronized(lock) {
        val pointer = readPointerLocked()
        if (pointer.malformed) {
            wipeLocked()
            return@synchronized DecryptResult.Invalidated
        }
        if ((pointer.vaultUserUuid != null &&
                !VaultKeyringUuid.equalsCanonical(pointer.vaultUserUuid, scope.vaultUserUuid)) ||
            (pointer.issuer != null && pointer.issuer != scope.issuer)
        ) {
            // Pointer belongs to another account: refuse decryption without wiping the other
            // account's cached record or Keystore alias.
            return@synchronized DecryptResult.Invalidated
        }
        val rawBytes = readRecordBytesLocked(pointer)
            ?: run {
                wipeLocked()
                return@synchronized DecryptResult.Invalidated
            }
        val parsed = runCatching { VaultUserKeyRecordFormat.decode(rawBytes) }.getOrNull()
            ?: run {
                wipeLocked()
                return@synchronized DecryptResult.Invalidated
            }
        try {
            authenticatedCipher.updateAAD(scope.canonicalAad())
            val plain = authenticatedCipher.doFinal(parsed.ciphertextAndTag)
            if (plain.size != VaultUserKeyRecordFormat.USER_KEY_BYTES) {
                plain.fill(0)
                wipeLocked()
                DecryptResult.Invalidated
            } else {
                DecryptResult.Success(
                    verifiedKey = KeyringVerifiedUserKey.Verified(
                        vaultUserUuid = scope.vaultUserUuid,
                        issuer = scope.issuer,
                        rawKey = plain,
                    ),
                )
            }
        } catch (_: AEADBadTagException) {
            wipeLocked()
            DecryptResult.Invalidated
        } catch (_: KeyPermanentlyInvalidatedException) {
            // This key never works again, so signing in has to save a new one.
            wipeLocked()
            DecryptResult.Invalidated
        } catch (_: GeneralSecurityException) {
            DecryptResult.Unavailable
        } catch (_: ProviderException) {
            DecryptResult.Unavailable
        }
    }

    /**
     * Deletes the cached record and Keystore aliases ONLY when the cached record is owned by
     * [vaultUserUuid] (and [issuer], when both are known) or is a legacy unowned record.
     *
     * Leaves another account's cached record and Keystore alias untouched.
     * Returns `true` if a cached record was wiped.
     */
    fun wipeForAccount(vaultUserUuid: String, issuer: String? = null): Boolean = synchronized(lock) {
        val pointer = readPointerLocked()
        val hasAnyFile = recordFileFor(pointer.alias).isFile ||
            primaryRecordFile.isFile ||
            altRecordFile.isFile ||
            aliasPointerFile.isFile
        val hasAnyKey = keyStoreBackend.hasKey(PRIMARY_KEYSTORE_ALIAS) ||
            keyStoreBackend.hasKey(ALT_KEYSTORE_ALIAS)
        if (!hasAnyFile && !hasAnyKey) {
            return@synchronized false
        }
        val ownerMatches = when {
            pointer.malformed -> true
            pointer.vaultUserUuid == null -> true
            !VaultKeyringUuid.equalsCanonical(pointer.vaultUserUuid, vaultUserUuid) -> false
            issuer != null && pointer.issuer != null && pointer.issuer != issuer -> false
            else -> true
        }
        if (!ownerMatches) {
            return@synchronized false
        }
        wipeLocked()
        true
    }

    /**
     * Runs [wipeForAccount] and returns `true` only when neither a record nor a Keystore key of
     * [vaultUserUuid] is left. Another account's cache is untouched and counts as clean.
     */
    fun wipeAndVerifyForAccount(vaultUserUuid: String): Boolean = synchronized(lock) {
        wipeForAccount(vaultUserUuid = vaultUserUuid)
        when (inspectOwnershipForAccount(vaultUserUuid)) {
            CacheOwnershipState.OWNED_BY_OTHER -> true
            CacheOwnershipState.NONE -> !keyStoreBackend.hasKey(PRIMARY_KEYSTORE_ALIAS) &&
                !keyStoreBackend.hasKey(ALT_KEYSTORE_ALIAS)

            CacheOwnershipState.OWNED_BY_USER,
            CacheOwnershipState.CORRUPT_OR_UNOWNED,
                -> false
        }
    }

    /** Deletes all cached record files, alias pointer, and Android Keystore aliases. */
    fun wipe() = synchronized(lock) {
        wipeLocked()
    }

    private fun cleanupStagingLocked(targetAlias: String, preserveActive: Boolean) {
        pendingSaveAlias = null
        latestSaveCipher = null
        if (preserveActive && targetAlias != activeAliasLocked()) {
            runCatching { keyStoreBackend.deleteKey(targetAlias) }
            runCatching { recordFileFor(targetAlias).delete() }
            runCatching { File(recordDir, "${recordFileFor(targetAlias).name}.tmp").delete() }
        } else {
            wipeLocked()
        }
    }

    private fun wipeLocked() {
        pendingSaveAlias = null
        latestSaveCipher = null
        runCatching { primaryRecordFile.delete() }
        runCatching { File(recordDir, "${primaryRecordFile.name}.tmp").delete() }
        runCatching { altRecordFile.delete() }
        runCatching { File(recordDir, "${altRecordFile.name}.tmp").delete() }
        runCatching { aliasPointerFile.delete() }
        runCatching { File(recordDir, "${aliasPointerFile.name}.tmp").delete() }
        runCatching { keyStoreBackend.deleteKey(PRIMARY_KEYSTORE_ALIAS) }
        runCatching { keyStoreBackend.deleteKey(ALT_KEYSTORE_ALIAS) }
        _changesFlow.update { it + 1L }
    }

    internal var atomicWriteOverrideForTest: ((File, ByteArray) -> Unit)? = null
    internal var syncDirectoryOverrideForTest: ((File) -> Unit)? = null

    private fun atomicWrite(target: File, bytes: ByteArray) {
        atomicWriteOverrideForTest?.let { override ->
            override(target, bytes)
            return
        }
        recordDir.mkdirs()
        val previousBytes = if (target.isFile) {
            runCatching { target.readBytes() }.getOrNull()
        } else {
            null
        }
        val tmp = File(recordDir, "${target.name}.tmp")
        var moved = false
        try {
            FileOutputStream(tmp).use { out ->
                out.write(bytes)
                out.fd.sync()
            }
            Files.move(
                tmp.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
            moved = true
            syncDirectory(recordDir)
        } catch (e: IOException) {
            runCatching { tmp.delete() }
            if (moved) {
                restoreAfterFailedDirSync(target = target, previousBytes = previousBytes)
            }
            throw e
        }
    }

    private fun restoreAfterFailedDirSync(target: File, previousBytes: ByteArray?) {
        if (previousBytes == null) {
            runCatching { target.delete() }
            return
        }
        val rollbackTmp = File(recordDir, "${target.name}.rollback.tmp")
        runCatching {
            FileOutputStream(rollbackTmp).use { out ->
                out.write(previousBytes)
                out.fd.sync()
            }
            Files.move(
                rollbackTmp.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        }.onFailure {
            runCatching { rollbackTmp.delete() }
        }
    }

    private fun syncDirectory(dir: File) {
        syncDirectoryOverrideForTest?.let { override ->
            override(dir)
            return
        }
        FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { channel ->
            channel.force(true)
        }
    }

    companion object {
        const val PRIMARY_KEYSTORE_ALIAS: String = VaultUserKeyRecordFormat.KEYSTORE_ALIAS
        const val ALT_KEYSTORE_ALIAS: String = "${VaultUserKeyRecordFormat.KEYSTORE_ALIAS}.alt"
        const val ALT_RECORD_FILENAME: String = "${VaultUserKeyRecordFormat.RECORD_FILENAME}.alt"
        const val ALIAS_POINTER_FILENAME: String = "vault-user-key.alias"
    }

    class AndroidKeyStoreBackend : KeyStoreBackend {
        private fun loadStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        override fun getKey(alias: String): SecretKey? =
            loadStore().getKey(alias, null) as? SecretKey

        override fun hasKey(alias: String): Boolean =
            runCatching { loadStore().containsAlias(alias) }.getOrDefault(true)

        override fun generateKey(alias: String): SecretKey {
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            return try {
                generator.init(buildSpec(alias, strongBox = true))
                generator.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                generator.init(buildSpec(alias, strongBox = false))
                generator.generateKey()
            }
        }

        override fun deleteKey(alias: String) {
            val store = loadStore()
            if (store.containsAlias(alias)) {
                store.deleteEntry(alias)
            }
        }

        override fun createEncryptCipher(key: SecretKey): Cipher =
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }

        override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher =
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(VaultUserKeyRecordFormat.TAG_BYTES * 8, iv))
            }

        companion object {
            const val ANDROID_KEYSTORE: String = "AndroidKeyStore"
            const val TRANSFORMATION: String = "AES/GCM/NoPadding"

            /**
             * Builds the exact Spec §7.4 `KeyGenParameterSpec`:
             * - AES-256-GCM, `setRandomizedEncryptionRequired(true)`, `setUnlockedDeviceRequired(true)`
             * - `setUserAuthenticationRequired(true)` with timeout 0 and
             *   `AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL`
             * - `setInvalidatedByBiometricEnrollment` is NOT set (§7.4).
             */
            fun buildSpec(alias: String, strongBox: Boolean): KeyGenParameterSpec =
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true)
                    .setUnlockedDeviceRequired(true)
                    .setUserAuthenticationRequired(true)
                    .setUserAuthenticationParameters(
                        0,
                        KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                    )
                    .setIsStrongBoxBacked(strongBox)
                    .build()
        }
    }
}
