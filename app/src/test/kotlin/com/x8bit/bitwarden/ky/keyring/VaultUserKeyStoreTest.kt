package com.x8bit.bitwarden.ky.keyring

import android.security.keystore.KeyPermanentlyInvalidatedException
import io.mockk.every
import io.mockk.mockk
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.IllegalBlockSizeException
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
        var getKeyError: Exception? = null
        var decryptError: Exception? = null
        var isDeleteIgnored = false
        private val random = SecureRandom()

        override fun getKey(alias: String): SecretKey? {
            getKeyError?.let { throw it }
            return keys[alias]
        }

        override fun hasKey(alias: String): Boolean = alias in keys

        override fun generateKey(alias: String): SecretKey {
            val kg = KeyGenerator.getInstance("AES").apply { init(256, random) }
            return kg.generateKey().also { keys[alias] = it }
        }

        override fun deleteKey(alias: String) {
            if (!isDeleteIgnored) keys.remove(alias)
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
            decryptError?.let { throw it }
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
    fun `key that is invalidated while it decrypts is wiped`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, ByteArray(64) { 0x55 }, scope))
        val invalidatedCipher = mockk<Cipher>(relaxed = true) {
            every { doFinal(any<ByteArray>()) } throws KeyPermanentlyInvalidatedException()
        }

        assertEquals(
            VaultUserKeyStore.DecryptResult.Invalidated,
            store.finishUnlock(invalidatedCipher, scope),
        )
        assertFalse(store.hasCachedRecord())
        assertTrue(backend.keys.isEmpty())
    }

    @Test
    fun `key that the Keystore cannot read for a moment is kept and unlocks later`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val userKey = ByteArray(64) { 0x55 }
        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, userKey, scope))

        for (error in listOf(ProviderException("busy"), KeyStoreException("busy"))) {
            backend.getKeyError = error
            assertEquals(VaultUserKeyStore.PrepareResult.Unavailable, store.prepareUnlock())
            backend.getKeyError = null
            backend.decryptError = error
            assertEquals(VaultUserKeyStore.PrepareResult.Unavailable, store.prepareUnlock())
            backend.decryptError = null

            for (cipherError in listOf(error, IllegalBlockSizeException("busy"))) {
                val brokenCipher = mockk<Cipher>(relaxed = true) {
                    every { doFinal(any<ByteArray>()) } throws cipherError
                }
                assertEquals(
                    VaultUserKeyStore.DecryptResult.Unavailable,
                    store.finishUnlock(brokenCipher, scope),
                )
            }
        }

        val decReady = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val result = store.finishUnlock(decReady.cipher, scope)
            as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(userKey, result.userKey)
    }

    @Test
    fun `wipeAndVerifyForAccount reports a key that is still there and keeps other accounts`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, ByteArray(64) { 0x55 }, scope))

        assertTrue(store.wipeAndVerifyForAccount("vault-uuid-2"))
        assertTrue(store.hasCachedRecord())

        backend.isDeleteIgnored = true
        assertFalse(store.wipeAndVerifyForAccount(scope.vaultUserUuid))

        backend.isDeleteIgnored = false
        assertTrue(store.wipeAndVerifyForAccount(scope.vaultUserUuid))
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

    @Test
    fun `cancelling re-save preserves existing biometric unlock and cleans up staging alias`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val firstKey = ByteArray(64) { (it + 1).toByte() }

        val firstEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(firstEnc.cipher, firstKey, scope))
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)

        // Start a re-save: must stage under the alternate alias without touching the active alias.
        val stagedEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertEquals(
            setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS, VaultUserKeyStore.ALT_KEYSTORE_ALIAS),
            backend.keys.keys,
        )
        assertNotNull(stagedEnc.cipher)

        // A late cancel of the earlier save leaves the newer one alone.
        store.cancelSave(firstEnc.cipher)
        assertTrue(VaultUserKeyStore.ALT_KEYSTORE_ALIAS in backend.keys.keys)

        // User cancels BiometricPrompt before commitSave().
        store.cancelSave(stagedEnc.cipher)
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)

        // Existing biometric unlock must still work cleanly.
        val decReady = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val result = store.finishUnlock(decReady.cipher, scope) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(firstKey, result.userKey)
    }

    @Test
    fun `an earlier save never replaces or removes a newer one`() {
        val oldKey = ByteArray(64) { 0x11 }
        val newKey = ByteArray(64) { 0x22 }
        fun VaultUserKeyStore.prepare() =
            (prepareSave() as VaultUserKeyStore.PrepareResult.Ready).cipher
        fun VaultUserKeyStore.saveAndCheck(cipher: Cipher) {
            assertTrue(commitSave(cipher, newKey, scope))
            val ready = prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
            val result = finishUnlock(ready.cipher, scope) as VaultUserKeyStore.DecryptResult.Success
            assertArrayEquals(newKey, result.userKey)
            wipe()
        }
        val store = VaultUserKeyStore(
            recordDir = tempDir,
            isDeviceSecure = { true },
            keyStoreBackend = FakeKeyStoreBackend(),
        )

        // The earlier prompt succeeds late.
        val late = store.prepare()
        val afterLate = store.prepare()
        assertFalse(store.commitSave(late, oldKey, scope))
        store.saveAndCheck(afterLate)

        // The earlier save was being written.
        val written = requireNotNull(store.stageSaveOutsideGate(store.prepare(), oldKey, scope))
        val afterWritten = store.prepare()
        assertFalse(store.publishStagedSaveInsideGate(written))
        store.abortStagedSaveOutsideGate(written)
        assertFalse(written.tmpFile.exists())
        store.saveAndCheck(afterWritten)

        // The earlier save was stored, but not finished.
        val stored = requireNotNull(store.stageSaveOutsideGate(store.prepare(), oldKey, scope))
        assertTrue(store.publishStagedSaveInsideGate(stored))
        val afterStored = store.prepare()
        assertTrue(store.finishPublishedSaveOutsideGate(stored))
        store.saveAndCheck(afterStored)

        // Everything was deleted while it was being written.
        val deleted = requireNotNull(store.stageSaveOutsideGate(store.prepare(), oldKey, scope))
        store.wipe()
        assertFalse(store.publishStagedSaveInsideGate(deleted))
        assertFalse(store.hasCachedRecord())
    }

    @Test
    fun `a save has wiped its key even if the file can't be written`() {
        // A file where the directory should be: writing fails after the encryption.
        val blocked = File(tempDir, "blocked").apply { writeText("") }
        val store = VaultUserKeyStore(
            recordDir = blocked,
            isDeviceSecure = { true },
            keyStoreBackend = FakeKeyStoreBackend(),
        )
        val key = ByteArray(64) { 0x11 }
        val cipher = (store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready).cipher
        assertNull(store.stageSaveOutsideGate(cipher, key, scope))
        assertArrayEquals(ByteArray(64), key)
    }

    @Test
    fun `preparing an unlock keeps the key of a save that is being written`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val newKey = ByteArray(64) { 0x22 }
        fun prepare() = (store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready).cipher
        fun unlock() = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(prepare(), ByteArray(64) { 0x11 }, scope))

        val staged = requireNotNull(store.stageSaveOutsideGate(prepare(), newKey.copyOf(), scope))
        unlock()
        assertTrue(store.publishStagedSaveInsideGate(staged))
        // From here on the superseded key can't be deleted at the first try.
        backend.isDeleteIgnored = true
        assertTrue(store.finishPublishedSaveOutsideGate(staged))
        val result = store.finishUnlock(unlock().cipher, scope)
        assertArrayEquals(newKey, (result as VaultUserKeyStore.DecryptResult.Success).userKey)

        // Once a save has ended, the next unlock deletes what it left behind.
        fun assertLeftoverIsDeleted(end: () -> Unit) {
            backend.isDeleteIgnored = true
            end()
            assertEquals(2, backend.keys.size)
            backend.isDeleteIgnored = false
            unlock()
            assertEquals(1, backend.keys.size)
        }
        assertLeftoverIsDeleted {}
        assertLeftoverIsDeleted { store.cancelSave(prepare()) }
        assertLeftoverIsDeleted {
            store.abortStagedSaveOutsideGate(
                requireNotNull(store.stageSaveOutsideGate(prepare(), newKey.copyOf(), scope)),
            )
        }
    }

    @Test
    fun `successful re-save swaps to new key and deletes old alias`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val firstKey = ByteArray(64) { (it + 10).toByte() }
        val secondKey = ByteArray(64) { (it + 90).toByte() }
        val secondScope = scope.copy(keyVersion = 2)

        val firstEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(firstEnc.cipher, firstKey, scope))

        val secondEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(secondEnc.cipher, secondKey, secondScope))
        assertEquals(setOf(VaultUserKeyStore.ALT_KEYSTORE_ALIAS), backend.keys.keys)

        val decReady = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val result = store.finishUnlock(decReady.cipher, secondScope) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(secondKey, result.userKey)

        // A third re-save flips cleanly back to the primary alias.
        val thirdKey = ByteArray(64) { (it + 50).toByte() }
        val thirdScope = scope.copy(keyVersion = 3)
        val thirdEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(thirdEnc.cipher, thirdKey, thirdScope))
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)

        val decReady3 = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val result3 = store.finishUnlock(decReady3.cipher, thirdScope) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(thirdKey, result3.userKey)
    }

    @Test
    fun `process death between prepareSave and commitSave preserves old unlock and cleans up orphan alias`() {
        val backend = FakeKeyStoreBackend()
        val storeBeforeCrash = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val firstKey = ByteArray(64) { (it + 21).toByte() }

        val firstEnc = storeBeforeCrash.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(storeBeforeCrash.commitSave(firstEnc.cipher, firstKey, scope))

        // Begin re-save, then simulate abrupt process death (no cancelSave, no commitSave).
        assertTrue(storeBeforeCrash.prepareSave() is VaultUserKeyStore.PrepareResult.Ready)
        assertEquals(
            setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS, VaultUserKeyStore.ALT_KEYSTORE_ALIAS),
            backend.keys.keys,
        )

        // Fresh process recreates VaultUserKeyStore pointing at the same recordDir & Keystore.
        val storeAfterRestart = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        assertTrue(storeAfterRestart.hasCachedRecord())

        val decReady = storeAfterRestart.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        // Orphaned staging alias is cleaned up on unlock while the active alias stays intact.
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)
        val result = storeAfterRestart.finishUnlock(decReady.cipher, scope) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(firstKey, result.userKey)
    }

    @Test
    fun `wipeForAccount preserves another account or issuer cached unlock and removes matching owner`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val scopeB = scope.copy(userId = "user-B", vaultUserUuid = "vault-uuid-B")
        val keyB = ByteArray(64) { (it + 77).toByte() }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, keyB, scopeB))

        // Different vaultUserUuid on same issuer must not wipe B's record or alias.
        assertFalse(store.wipeForAccount(vaultUserUuid = "vault-uuid-A", issuer = scopeB.issuer))
        // Same vaultUserUuid on different issuer must not wipe B's record or alias.
        assertFalse(store.wipeForAccount(vaultUserUuid = scopeB.vaultUserUuid, issuer = "https://id.staging.krotri.app"))
        assertTrue(store.hasCachedRecord())

        // Account B's unlock still works cleanly.
        val decReady = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        val result = store.finishUnlock(decReady.cipher, scopeB) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(keyB, result.userKey)

        // Matching owner wipe removes both record and Keystore alias.
        assertTrue(store.wipeForAccount(vaultUserUuid = scopeB.vaultUserUuid, issuer = scopeB.issuer))
        assertFalse(store.hasCachedRecord())
        assertTrue(backend.keys.isEmpty())
    }

    @Test
    fun `wipeForAccount with null issuer matches by UUID only without touching other accounts`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val scopeA = scope.copy(userId = "user-A", vaultUserUuid = "vault-uuid-A")
        val keyA = ByteArray(64) { (it + 13).toByte() }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, keyA, scopeA))

        // Different UUID with null issuer must leave A untouched.
        assertFalse(store.wipeForAccount(vaultUserUuid = "vault-uuid-B", issuer = null))
        assertTrue(store.hasCachedRecord())

        // Matching UUID with null issuer wipes A.
        assertTrue(store.wipeForAccount(vaultUserUuid = scopeA.vaultUserUuid, issuer = null))
        assertFalse(store.hasCachedRecord())
        assertTrue(backend.keys.isEmpty())
    }

    @Test
    fun `different account prepareUnlock and finishUnlock refuse unlock without wiping cached owner`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val scopeB = scope.copy(userId = "user-B", vaultUserUuid = "vault-uuid-B")
        val scopeA = scope.copy(userId = "user-A", vaultUserUuid = "vault-uuid-A")
        val keyB = ByteArray(64) { (it + 29).toByte() }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, keyB, scopeB))

        // Switching to Account A: prepareUnlock returns DifferentAccount without prompting or wiping B.
        assertEquals(
            VaultUserKeyStore.PrepareResult.DifferentAccount,
            store.prepareUnlock(
                expectedVaultUserUuid = scopeA.vaultUserUuid,
                expectedIssuer = scopeA.issuer,
            ),
        )
        assertTrue(store.hasCachedRecord())

        // Even if finishUnlock is called with Account A's scope, decryption is refused WITHOUT wiping B.
        val rawReady = store.prepareUnlock() as VaultUserKeyStore.PrepareResult.Ready
        assertEquals(
            VaultUserKeyStore.DecryptResult.Invalidated,
            store.finishUnlock(rawReady.cipher, scopeA),
        )
        assertTrue(store.hasCachedRecord())

        // Account B still unlocks cleanly.
        val decB = store.prepareUnlock(
            expectedVaultUserUuid = scopeB.vaultUserUuid,
            expectedIssuer = scopeB.issuer,
        ) as VaultUserKeyStore.PrepareResult.Ready
        val resultB = store.finishUnlock(decB.cipher, scopeB) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(keyB, resultB.userKey)
    }

    @Test
    fun `malformed pointer file fails closed and wipes record and alias`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val keyA = ByteArray(64) { (it + 31).toByte() }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, keyA, scope))

        // Corrupt pointer file JSON -> prepareUnlock wipes both record and Keystore alias.
        val pointerFile = File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME)
        pointerFile.writeText("""{"alias":"bad","vaultUserUuid":123}""", Charsets.UTF_8)

        assertEquals(VaultUserKeyStore.PrepareResult.Invalidated, store.prepareUnlock())
        assertFalse(store.hasCachedRecord())
        assertTrue(backend.keys.isEmpty())
    }

    @Test
    fun `missing record file cleans orphaned aliases on prepareUnlock and wipeForAccount`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val keyA = ByteArray(64) { (it + 41).toByte() }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, keyA, scope))
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)

        // Case 1: Delete the bundle file while leaving the Keystore alias behind.
        assertTrue(File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME).delete())
        assertFalse(store.hasCachedRecord())

        // prepareUnlock for the owning account cleans up the orphaned alias.
        assertEquals(
            VaultUserKeyStore.PrepareResult.Invalidated,
            store.prepareUnlock(
                expectedVaultUserUuid = scope.vaultUserUuid,
                expectedIssuer = scope.issuer,
            ),
        )
        assertTrue(backend.keys.isEmpty())
        assertFalse(File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME).exists())

        // Case 2: Legacy pointer without inline record and missing separate record file.
        val encReady2 = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady2.cipher, keyA, scope))
        File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME).writeText(
            """{"alias":"${VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS}",""" +
                """"vaultUserUuid":"${scope.vaultUserUuid}","issuer":"${scope.issuer}"}""",
            Charsets.UTF_8,
        )
        assertFalse(store.hasCachedRecord())

        assertTrue(store.wipeForAccount(scope.vaultUserUuid, scope.issuer))
        assertTrue(backend.keys.isEmpty())
        assertFalse(File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME).exists())
    }

    @Test
    fun `prepareUnlock checks owner before cleaning staging alias or missing record`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val scopeB = scope.copy(userId = "user-B", vaultUserUuid = "vault-uuid-B")
        val scopeA = scope.copy(userId = "user-A", vaultUserUuid = "vault-uuid-A")
        val keyB = ByteArray(64) { (it + 61).toByte() }

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, keyB, scopeB))
        // Stage an alternate key (simulating an interrupted re-save for B).
        assertTrue(store.prepareSave() is VaultUserKeyStore.PrepareResult.Ready)
        assertEquals(
            setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS, VaultUserKeyStore.ALT_KEYSTORE_ALIAS),
            backend.keys.keys,
        )

        // Account A calling prepareUnlock must stop at owner check without touching B's aliases.
        assertEquals(
            VaultUserKeyStore.PrepareResult.DifferentAccount,
            store.prepareUnlock(
                expectedVaultUserUuid = scopeA.vaultUserUuid,
                expectedIssuer = scopeA.issuer,
            ),
        )
        assertEquals(
            setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS, VaultUserKeyStore.ALT_KEYSTORE_ALIAS),
            backend.keys.keys,
        )

        // Even with a legacy pointer naming B and no separate record file, A must not wipe B.
        File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME).writeText(
            """{"alias":"${VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS}",""" +
                """"vaultUserUuid":"${scopeB.vaultUserUuid}","issuer":"${scopeB.issuer}"}""",
            Charsets.UTF_8,
        )
        assertEquals(
            VaultUserKeyStore.PrepareResult.DifferentAccount,
            store.prepareUnlock(
                expectedVaultUserUuid = scopeA.vaultUserUuid,
                expectedIssuer = scopeA.issuer,
            ),
        )
        assertEquals(
            setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS, VaultUserKeyStore.ALT_KEYSTORE_ALIAS),
            backend.keys.keys,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `commitSave writes single atomic bundle and crash before rename never leaves CORRUPT_OR_UNOWNED`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val key1 = ByteArray(64) { (it + 11).toByte() }
        val key2 = ByteArray(64) { (it + 22).toByte() }

        // 1. Crash before rename on initial commitSave -> NONE, never CORRUPT_OR_UNOWNED.
        val firstEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        store.atomicWriteOverrideForTest = { target, bytes ->
            File(tempDir, "${target.name}.tmp").writeBytes(bytes)
            throw java.security.GeneralSecurityException("simulated crash before rename")
        }
        assertFalse(store.commitSave(firstEnc.cipher, key1, scope))
        assertFalse(File(tempDir, VaultUserKeyRecordFormat.RECORD_FILENAME).exists())
        assertFalse(File(tempDir, VaultUserKeyStore.ALT_RECORD_FILENAME).exists())
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.NONE,
            store.inspectOwnershipForAccount("ordinary-user"),
        )

        // 2. Normal commitSave writes ONLY the single bundle file (no separate record files).
        store.atomicWriteOverrideForTest = null
        val secondEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(secondEnc.cipher, key1, scope))
        assertTrue(File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME).isFile)
        assertFalse(File(tempDir, VaultUserKeyRecordFormat.RECORD_FILENAME).exists())
        assertFalse(File(tempDir, VaultUserKeyStore.ALT_RECORD_FILENAME).exists())

        // 3. Crash before rename during re-save keeps prior valid cache, never CORRUPT_OR_UNOWNED.
        val reSaveEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        store.atomicWriteOverrideForTest = { target, bytes ->
            File(tempDir, "${target.name}.tmp").writeBytes(bytes)
            throw java.security.GeneralSecurityException("simulated crash before rename")
        }
        assertFalse(store.commitSave(reSaveEnc.cipher, key2, scope.copy(keyVersion = 2)))
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.OWNED_BY_USER,
            store.inspectOwnershipForAccount(scope.vaultUserUuid),
        )
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.OWNED_BY_OTHER,
            store.inspectOwnershipForAccount("ordinary-user"),
        )
        val decReady = store.prepareUnlock(
            expectedVaultUserUuid = scope.vaultUserUuid,
            expectedIssuer = scope.issuer,
        ) as VaultUserKeyStore.PrepareResult.Ready
        val unlocked = store.finishUnlock(decReady.cipher, scope)
            as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(key1, unlocked.userKey)
    }

    @Test
    fun `hasCachedKeyFor and verifiedKey bind owner, track changesFlow, and wipe key bytes`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val userKey = ByteArray(64) { (it + 19).toByte() }
        val initialGen = store.changesFlow.value

        assertFalse(store.hasCachedKeyFor(scope.vaultUserUuid, scope.issuer))
        assertFalse(store.hasCachedRecordForAccount(scope.vaultUserUuid))

        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, userKey, scope))
        assertTrue(store.changesFlow.value > initialGen)

        assertTrue(store.hasCachedKeyFor(scope.vaultUserUuid, scope.issuer))
        assertTrue(store.hasCachedRecordForAccount(scope.vaultUserUuid))
        assertFalse(store.hasCachedKeyFor("other-uuid", scope.issuer))
        assertFalse(store.hasCachedKeyFor(scope.vaultUserUuid, "https://other.issuer"))

        val decReady = store.prepareUnlock(
            expectedVaultUserUuid = scope.vaultUserUuid,
            expectedIssuer = scope.issuer,
        ) as VaultUserKeyStore.PrepareResult.Ready
        val success = store.finishUnlock(decReady.cipher, scope)
            as VaultUserKeyStore.DecryptResult.Success
        assertEquals(scope.vaultUserUuid, success.verifiedKey.vaultUserUuid)
        assertEquals(scope.issuer, success.verifiedKey.issuer)
        assertArrayEquals(userKey, success.verifiedKey.copyRawKeyBytes())
        success.verifiedKey.wipe()
        assertThrows(IllegalStateException::class.java) {
            success.verifiedKey.copyRawKeyBytes()
        }

        // Deleting Keystore alias makes hasCachedKeyFor return false even if record file remains.
        backend.keys.clear()
        assertFalse(store.hasCachedKeyFor(scope.vaultUserUuid, scope.issuer))
    }

    @Test
    fun `inspectOwnershipForAccount distinguishes none, owned, other, and corrupt states`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val userKey = ByteArray(64) { (it + 5).toByte() }
        val scopeA = scope.copy(userId = "user-A", vaultUserUuid = "vault-uuid-A")

        // 1. Empty directory -> NONE.
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.NONE,
            store.inspectOwnershipForAccount(scopeA.vaultUserUuid),
        )
        assertFalse(store.hasCachedRecordForAccount(scopeA.vaultUserUuid))

        // 2. Valid cache for A -> OWNED_BY_USER for A, OWNED_BY_OTHER for B (no interference).
        val encReady = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(encReady.cipher, userKey, scopeA))
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.OWNED_BY_USER,
            store.inspectOwnershipForAccount(scopeA.vaultUserUuid),
        )
        assertTrue(store.hasCachedRecordForAccount(scopeA.vaultUserUuid))
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.OWNED_BY_OTHER,
            store.inspectOwnershipForAccount("vault-uuid-B"),
        )
        assertFalse(store.hasCachedRecordForAccount("vault-uuid-B"))
        // wipeCorruptOrUnowned must never delete a valid cache owned by A.
        assertFalse(store.wipeCorruptOrUnowned())
        assertTrue(store.hasCachedKeyFor(scopeA.vaultUserUuid, scopeA.issuer))

        // 3. Missing pointer with legacy record blob on disk -> CORRUPT_OR_UNOWNED.
        val pointerFile = File(tempDir, VaultUserKeyStore.ALIAS_POINTER_FILENAME)
        assertTrue(pointerFile.delete())
        File(tempDir, VaultUserKeyRecordFormat.RECORD_FILENAME).writeBytes(ByteArray(93) { 0x22 })
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.CORRUPT_OR_UNOWNED,
            store.inspectOwnershipForAccount("vault-uuid-B"),
        )
        assertFalse(store.hasCachedRecordForAccount("vault-uuid-B"))
        assertTrue(store.wipeCorruptOrUnowned())
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.NONE,
            store.inspectOwnershipForAccount("vault-uuid-B"),
        )

        // 4. Malformed pointer JSON -> CORRUPT_OR_UNOWNED.
        pointerFile.writeText("""{"alias":"bad"}""", Charsets.UTF_8)
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.CORRUPT_OR_UNOWNED,
            store.inspectOwnershipForAccount(scopeA.vaultUserUuid),
        )
        assertTrue(store.wipeCorruptOrUnowned())
        assertFalse(pointerFile.exists())

        // 5. Legacy unowned pointer (plain alias string) -> CORRUPT_OR_UNOWNED.
        pointerFile.writeText(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS, Charsets.UTF_8)
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.CORRUPT_OR_UNOWNED,
            store.inspectOwnershipForAccount(scopeA.vaultUserUuid),
        )
        assertTrue(store.wipeCorruptOrUnowned())
        assertFalse(pointerFile.exists())
    }

    @Test
    fun `commitSave preserves existing cache and cleans staging alias on IOException failures`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val firstKey = ByteArray(64) { (it + 15).toByte() }
        val secondKey = ByteArray(64) { (it + 45).toByte() }

        val firstEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(firstEnc.cipher, firstKey, scope))
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)

        // 1. Atomic move failure -> returns false, old key & alias intact, staging deleted.
        val moveFailEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        store.atomicWriteOverrideForTest = { _, _ ->
            throw java.io.IOException("simulated atomic move failure")
        }
        assertFalse(store.commitSave(moveFailEnc.cipher, secondKey, scope.copy(keyVersion = 2)))
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)
        val dec1 = store.prepareUnlock(
            expectedVaultUserUuid = scope.vaultUserUuid,
            expectedIssuer = scope.issuer,
        ) as VaultUserKeyStore.PrepareResult.Ready
        val res1 = store.finishUnlock(dec1.cipher, scope) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(firstKey, res1.userKey)

        // 2. Full-disk write failure (IOException) -> returns false, no throw, old cache intact.
        val diskFullEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        store.atomicWriteOverrideForTest = { _, _ ->
            throw java.io.IOException("No space left on device")
        }
        assertFalse(store.commitSave(diskFullEnc.cipher, secondKey, scope.copy(keyVersion = 3)))
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)
        val dec2 = store.prepareUnlock(
            expectedVaultUserUuid = scope.vaultUserUuid,
            expectedIssuer = scope.issuer,
        ) as VaultUserKeyStore.PrepareResult.Ready
        val res2 = store.finishUnlock(dec2.cipher, scope) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(firstKey, res2.userKey)
    }

    @Test
    fun `commitSave returns false and preserves existing cache when parent directory fsync fails`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val firstKey = ByteArray(64) { (it + 19).toByte() }
        val secondKey = ByteArray(64) { (it + 51).toByte() }

        // 1. Initial save with failed parent-directory fsync -> returns false, not cached.
        val initialEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        store.syncDirectoryOverrideForTest = {
            throw java.io.IOException("simulated parent dir fsync failure")
        }
        assertFalse(store.commitSave(initialEnc.cipher, firstKey, scope))
        assertFalse(store.hasCachedRecord())
        assertFalse(store.hasCachedKeyFor(scope.vaultUserUuid, scope.issuer))
        assertTrue(backend.keys.isEmpty())

        // 2. Subsequent successful save succeeds and caches firstKey.
        store.syncDirectoryOverrideForTest = null
        val goodEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(goodEnc.cipher, firstKey, scope))
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)

        // 3. Replacement save with failed parent-directory fsync -> returns false and restores old
        // record and alias so biometric unlock keeps working with firstKey.
        val replaceEnc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        store.syncDirectoryOverrideForTest = {
            throw java.io.IOException("simulated parent dir fsync failure on replace")
        }
        assertFalse(store.commitSave(replaceEnc.cipher, secondKey, scope.copy(keyVersion = 2)))
        assertEquals(setOf(VaultUserKeyStore.PRIMARY_KEYSTORE_ALIAS), backend.keys.keys)
        val dec = store.prepareUnlock(
            expectedVaultUserUuid = scope.vaultUserUuid,
            expectedIssuer = scope.issuer,
        ) as VaultUserKeyStore.PrepareResult.Ready
        val res = store.finishUnlock(dec.cipher, scope) as VaultUserKeyStore.DecryptResult.Success
        assertArrayEquals(firstKey, res.userKey)
    }

    @Test
    fun `ownership checks match canonical UUID regardless of casing`() {
        val backend = FakeKeyStoreBackend()
        val store = VaultUserKeyStore(tempDir, isDeviceSecure = { true }, keyStoreBackend = backend)
        val rawKey = ByteArray(64) { (it + 7).toByte() }
        val lowerScope = scope.copy(vaultUserUuid = "550e8400-e29b-41d4-a716-446655440000")
        val upperUuid = "550E8400-E29B-41D4-A716-446655440000"

        val enc = store.prepareSave() as VaultUserKeyStore.PrepareResult.Ready
        assertTrue(store.commitSave(enc.cipher, rawKey, lowerScope))

        assertTrue(store.hasCachedKeyFor(upperUuid, lowerScope.issuer))
        assertEquals(
            VaultUserKeyStore.CacheOwnershipState.OWNED_BY_USER,
            store.inspectOwnershipForAccount(upperUuid),
        )
        assertTrue(
            store.prepareUnlock(
                expectedVaultUserUuid = upperUuid,
                expectedIssuer = lowerScope.issuer,
            ) is VaultUserKeyStore.PrepareResult.Ready,
        )
        assertTrue(store.wipeForAccount(upperUuid, lowerScope.issuer))
        assertFalse(store.hasCachedRecord())
    }
}
