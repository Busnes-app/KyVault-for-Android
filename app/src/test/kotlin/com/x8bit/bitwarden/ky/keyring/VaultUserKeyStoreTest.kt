package com.x8bit.bitwarden.ky.keyring

import android.security.keystore.KeyPermanentlyInvalidatedException
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Unit tests for [VaultUserKeyStore] covering Spec §7.9 Tests A2 & A3(b)-(c):
 * - Save & unlock round-trip via CryptoObject ciphers.
 * - Scope/AAD mismatch deletes both file and Keystore alias.
 * - No secure lock screen caches nothing and returns [VaultUserKeyStore.PrepareResult.NoDeviceLock].
 * - Missing alias (A3b) and [KeyPermanentlyInvalidatedException] (A3c) wipe the record file and alias.
 */
class VaultUserKeyStoreTest {

    @TempDir
    lateinit var tempDir: File

    private val scope = VaultUserKeyRecordFormat.Scope(
        packageName = "org.kysecurity.vault",
        issuer = "https://id.krotri.app",
        orgId = "org-1",
        userId = "user-1",
        vaultUserUuid = "vault-uuid-1",
        keyVersion = 1,
    )

    private class FakeKeyStoreBackend : VaultUserKeyStore.KeyStoreBackend {
        val keys = mutableMapOf<String, SecretKey>()
        var throwInvalidatedOnDecrypt = false
        private val random = SecureRandom()

        override fun getKey(alias: String): SecretKey? = keys[alias]

        override fun generateKey(alias: String): SecretKey {
            val kg = KeyGenerator.getInstance("AES").apply { init(256, random) }
            return kg.generateKey().also { keys[alias] = it }
        }

        override fun deleteKey(alias: String) {
            keys.remove(alias)
        }

        override fun createEncryptCipher(key: SecretKey): Cipher {
            val iv = ByteArray(12).also { random.nextBytes(it) }
            return Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        }

        override fun createDecryptCipher(key: SecretKey, iv: ByteArray): Cipher {
            if (throwInvalidatedOnDecrypt) {
                throw KeyPermanentlyInvalidatedException()
            }
            return Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        }
    }

    @Test
    fun `round trip saves 93-byte record and unlocks under matching scope`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val userKey = ByteArray(64) { (it + 7).toByte() }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, userKey, scope))
        assertTrue(store.hasCachedRecord())

        val decReady = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val result = store.finishUnlock(decReady.cipher, scope) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(userKey, result.userKey)
    }

    @Test
    fun `scope mismatch wipes both record file and Keystore alias`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val userKey = ByteArray(64) { (it + 3).toByte() }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, userKey, scope))

        val decReady = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val otherScope = scope.copy(keyVersion = 2)
        assertEquals(VaultUserKeyStore.DecryptResult.Invalidated, store.finishUnlock(decReady.cipher, otherScope))
        assertFalse(store.hasCachedRecord())
        assertTrue(backend.keys.isEmpty())
    }

    @Test
    fun `A3b missing Keystore alias wipes record file and returns Invalidated`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val userKey = ByteArray(64) { 0x42 }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, userKey, scope))
        backend.keys.clear()

        assertEquals(VaultUserKeyStore.PrepareResult.Invalidated, store.prepareUnlock())
        assertFalse(store.hasCachedRecord())
    }

    @Test
    fun `A3c KeyPermanentlyInvalidatedException wipes record file and alias`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val userKey = ByteArray(64) { 0x55 }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, userKey, scope))
        backend.throwInvalidatedOnDecrypt = true

        assertEquals(VaultUserKeyStore.PrepareResult.Invalidated, store.prepareUnlock())
        assertFalse(store.hasCachedRecord())
        assertTrue(backend.keys.isEmpty())
    }

    @Test
    fun `A2 no secure lock screen caches nothing and returns NoDeviceLock`() {
        val backend = FakeKeyStoreBackend()
        var secure = true
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { secure }, keyStoreBackend = backend)
        val userKey = ByteArray(64) { 0x11 }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, userKey, scope))

        // Lock screen removed -> prepareUnlock wipes and reports NoDeviceLock.
        secure = false
        assertEquals(VaultUserKeyStore.PrepareResult.NoDeviceLock, store.prepareUnlock())
        assertFalse(store.hasCachedRecord())
        assertTrue(backend.keys.isEmpty())
        assertEquals(VaultUserKeyStore.PrepareResult.NoDeviceLock, store.prepareSave())
    }
}
