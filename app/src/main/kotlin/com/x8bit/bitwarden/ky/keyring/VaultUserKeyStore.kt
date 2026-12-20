package com.x8bit.bitwarden.ky.keyring

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.io.FileOutputStream
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Per-use Android Keystore cache for the 64-byte Bitwarden user key
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.4, §7.5, §7.9 Tests A2 & A3).
 *
 * - Keystore alias: `org.kysecurity.vault.user_key.v1`
 * - AES-256-GCM, StrongBox with TEE fallback, `setRandomizedEncryptionRequired(true)`,
 *   `setUnlockedDeviceRequired(true)`, `setUserAuthenticationRequired(true)`,
 *   `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL)`.
 * - Does NOT set `setInvalidatedByBiometricEnrollment(true)` (§7.4: device credential already
 *   opens this key).
 * - Record file: `noBackupFilesDir/vault-user-key.bin`, written atomically.
 * - No secure lock screen (`!isDeviceSecure()`): nothing cached; returns [PrepareResult.NoDeviceLock].
 * - On `KeyPermanentlyInvalidatedException`, missing alias, or scope/AAD mismatch: deletes both
 *   the file and alias and returns [PrepareResult.Invalidated] without regenerating the user key.
 */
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
    }

    sealed class PrepareResult {
        /** Ready to pass [cipher] inside `BiometricPrompt.CryptoObject(cipher)`. */
        data class Ready(val cipher: Cipher) : PrepareResult()

        /** Device has no secure lock screen; caller must run fresh keyring sign-in (`prompt=login`). */
        data object NoDeviceLock : PrepareResult()

        /** Record or key was missing, invalidated, or mismatched; cache wiped; prompt *Unlock with Krotri Account*. */
        data object Invalidated : PrepareResult()
    }

    sealed class DecryptResult {
        /** Decrypted 64-byte user key; caller MUST zero [userKey] after passing to `DecryptedKey`. */
        data class Success(val userKey: ByteArray) : DecryptResult()

        /** Keystore invalidated, tampered, or scope mismatch; cache wiped; never re-initialize user key. */
        data object Invalidated : DecryptResult()
    }

    private val recordFile: File
        get() = File(recordDir, VaultUserKeyRecordFormat.RECORD_FILENAME)

    fun hasCachedRecord(): Boolean = recordFile.isFile

    /**
     * Prepares a fresh Keystore encryption [Cipher] for `BiometricPrompt.CryptoObject` before
     * saving a newly unwrapped 64-byte user key.
     */
    fun prepareSave(): PrepareResult {
        if (!isDeviceSecure()) {
            wipe()
            return PrepareResult.NoDeviceLock
        }
        return try {
            keyStoreBackend.deleteKey(VaultUserKeyRecordFormat.KEYSTORE_ALIAS)
            val key = keyStoreBackend.generateKey(VaultUserKeyRecordFormat.KEYSTORE_ALIAS)
            PrepareResult.Ready(keyStoreBackend.createEncryptCipher(key))
        } catch (_: KeyPermanentlyInvalidatedException) {
            wipe()
            PrepareResult.Invalidated
        } catch (_: GeneralSecurityException) {
            wipe()
            PrepareResult.Invalidated
        }
    }

    /**
     * Completes saving [userKey] using the authenticated [CryptoObject] [cipher] from
     * `BiometricPrompt.AuthenticationResult.cryptoObject.cipher`.
     */
    fun commitSave(
        authenticatedCipher: Cipher,
        userKey: ByteArray,
        scope: VaultUserKeyRecordFormat.Scope,
    ): Boolean {
        require(userKey.size == VaultUserKeyRecordFormat.USER_KEY_BYTES) {
            "User key must be ${VaultUserKeyRecordFormat.USER_KEY_BYTES} bytes"
        }
        if (!isDeviceSecure()) {
            wipe()
            return false
        }
        return try {
            val aad = scope.canonicalAad()
            authenticatedCipher.updateAAD(aad)
            val ctAndTag = authenticatedCipher.doFinal(userKey)
            val iv = authenticatedCipher.iv
            val record = VaultUserKeyRecordFormat.encode(iv, ctAndTag)
            atomicWrite(recordFile, record)
            true
        } catch (_: GeneralSecurityException) {
            wipe()
            false
        }
    }

    /**
     * Prepares a decryption [Cipher] for `BiometricPrompt.CryptoObject` to unlock an existing
     * cached user key.
     */
    fun prepareUnlock(): PrepareResult {
        if (!isDeviceSecure()) {
            wipe()
            return PrepareResult.NoDeviceLock
        }
        val file = recordFile
        if (!file.isFile) {
            return PrepareResult.Invalidated
        }
        val parsed = runCatching { VaultUserKeyRecordFormat.decode(file.readBytes()) }.getOrNull()
            ?: run {
                wipe()
                return PrepareResult.Invalidated
            }
        val key = runCatching { keyStoreBackend.getKey(VaultUserKeyRecordFormat.KEYSTORE_ALIAS) }.getOrNull()
            ?: run {
                // Spec §7.9 Test A3(b): missing alias -> delete record file and prompt Unlock with Krotri Account.
                wipe()
                return PrepareResult.Invalidated
            }
        return try {
            PrepareResult.Ready(keyStoreBackend.createDecryptCipher(key, parsed.iv))
        } catch (_: KeyPermanentlyInvalidatedException) {
            // Spec §7.9 Test A3(a)/(c): invalidated key -> delete record and alias.
            wipe()
            PrepareResult.Invalidated
        } catch (_: GeneralSecurityException) {
            wipe()
            PrepareResult.Invalidated
        }
    }

    /**
     * Decrypts the cached 64-byte user key using the authenticated [CryptoObject] [cipher].
     * Any AAD/scope mismatch or tag failure wipes the record and alias.
     */
    fun finishUnlock(
        authenticatedCipher: Cipher,
        scope: VaultUserKeyRecordFormat.Scope,
    ): DecryptResult {
        val file = recordFile
        if (!file.isFile) {
            wipe()
            return DecryptResult.Invalidated
        }
        val parsed = runCatching { VaultUserKeyRecordFormat.decode(file.readBytes()) }.getOrNull()
            ?: run {
                wipe()
                return DecryptResult.Invalidated
            }
        return try {
            authenticatedCipher.updateAAD(scope.canonicalAad())
            val plain = authenticatedCipher.doFinal(parsed.ciphertextAndTag)
            if (plain.size != VaultUserKeyRecordFormat.USER_KEY_BYTES) {
                plain.fill(0)
                wipe()
                DecryptResult.Invalidated
            } else {
                DecryptResult.Success(plain)
            }
        } catch (_: GeneralSecurityException) {
            wipe()
            DecryptResult.Invalidated
        }
    }

    /** Deletes both the cached record file and the Android Keystore alias. */
    fun wipe() {
        runCatching { recordFile.delete() }
        runCatching { File(recordDir, "${VaultUserKeyRecordFormat.RECORD_FILENAME}.tmp").delete() }
        runCatching { keyStoreBackend.deleteKey(VaultUserKeyRecordFormat.KEYSTORE_ALIAS) }
    }

    private fun atomicWrite(target: File, bytes: ByteArray) {
        recordDir.mkdirs()
        val tmp = File(recordDir, "${target.name}.tmp")
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            target.delete()
            if (!tmp.renameTo(target)) {
                tmp.delete()
                throw GeneralSecurityException("Atomic rename failed for ${target.name}")
            }
        }
    }

    class AndroidKeyStoreBackend : KeyStoreBackend {
        private fun loadStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        override fun getKey(alias: String): SecretKey? =
            loadStore().getKey(alias, null) as? SecretKey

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
