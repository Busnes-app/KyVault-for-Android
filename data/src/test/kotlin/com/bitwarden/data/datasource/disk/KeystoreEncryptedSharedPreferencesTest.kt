package com.bitwarden.data.datasource.disk

import android.app.Application
import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import com.bitwarden.core.data.manager.encryption.EncryptionManager
import com.bitwarden.core.data.util.asFailure
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.data.datasource.disk.base.FakeSharedPreferences
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.security.InvalidKeyException
import java.security.ProviderException
import java.util.Base64
import javax.crypto.AEADBadTagException

class KeystoreEncryptedSharedPreferencesTest {

    private val fakeSharedPreferences = FakeSharedPreferences()
    private val mockApplication = mockk<Application> {
        every { packageName } returns PACKAGE_NAME
        every {
            getSharedPreferences(
                "${PACKAGE_NAME}_keystore_encrypted_preferences",
                Context.MODE_PRIVATE,
            )
        } returns fakeSharedPreferences
    }

    // The EncryptionManager is mocked with a deterministic, self-inverting byte transformation
    // that, like real ciphertext, produces bytes that are not valid UTF-8.
    private val mockEncryptionManager = mockk<EncryptionManager> {
        every { encrypt(alias = ALIAS, bytes = any()) } answers {
            (IV + secondArg<ByteArray>().toggleBits()).asSuccess()
        }
        every { decrypt(alias = ALIAS, bytes = any()) } answers {
            secondArg<ByteArray>()
                .let { it.copyOfRange(fromIndex = IV.size, toIndex = it.size) }
                .toggleBits()
                .asSuccess()
        }
    }

    private var isMainThread = false
    private val keystoreEncryptedSharedPreferences = KeystoreEncryptedSharedPreferences(
        app = mockApplication,
        encryptionManager = mockEncryptionManager,
        isMainThread = { isMainThread },
    )

    @Test
    fun `putString followed by getString should return the original value`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()

        assertEquals(
            VALUE,
            keystoreEncryptedSharedPreferences.getString(KEY, null),
        )
    }

    @Test
    fun `putString should store a base64 encoded encrypted value instead of the plaintext value`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()

        val storedValue = requireNotNull(fakeSharedPreferences.getString(KEY, null))
        assertNotEquals(VALUE, storedValue)
        assertArrayEquals(
            IV + VALUE.encodeToByteArray().toggleBits(),
            Base64.getDecoder().decode(storedValue),
        )
    }

    @Test
    fun `keyNames should name every key without decrypting anything`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()
        fakeSharedPreferences.edit().putString("damaged", "?").apply()

        assertEquals(setOf(KEY, "damaged"), keystoreEncryptedSharedPreferences.keyNames)
        verify(exactly = 0) { mockEncryptionManager.decrypt(alias = any(), bytes = any()) }
    }

    @Test
    fun `putString with a null value should remove the stored value`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()

        keystoreEncryptedSharedPreferences.edit().putString(KEY, null).apply()

        assertFalse(keystoreEncryptedSharedPreferences.contains(KEY))
        assertNull(keystoreEncryptedSharedPreferences.getString(KEY, null))
    }

    @Test
    fun `getString should return the default value when no value is stored`() {
        assertEquals(
            "mockDefault",
            keystoreEncryptedSharedPreferences.getString(KEY, "mockDefault"),
        )
        assertNull(keystoreEncryptedSharedPreferences.getString(KEY, null))
    }

    @Test
    fun `getString should return the default value when the value cannot be decrypted`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()
        every {
            mockEncryptionManager.decrypt(alias = ALIAS, bytes = any())
        } returns Throwable().asFailure()

        assertEquals(
            "mockDefault",
            keystoreEncryptedSharedPreferences.getString(KEY, "mockDefault"),
        )
    }

    @Test
    fun `getString should ask again when the keystore is unavailable for a moment`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()
        val encrypted = Base64.getDecoder().decode(fakeSharedPreferences.getString(KEY, null))
        every {
            mockEncryptionManager.decrypt(alias = ALIAS, bytes = any())
        } returnsMany listOf(
            ProviderException("busy").asFailure(),
            InvalidKeyException("busy", ProviderException()).asFailure(),
            VALUE.encodeToByteArray().asSuccess(),
        )

        assertEquals(VALUE, keystoreEncryptedSharedPreferences.getString(KEY, null))
        verify(exactly = 3) { mockEncryptionManager.decrypt(alias = ALIAS, bytes = encrypted) }
    }

    @Test
    fun `getString should not ask again when the key is gone or the value is damaged`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()
        listOf(
            IllegalStateException(),
            AEADBadTagException(),
            IndexOutOfBoundsException(),
            InvalidKeyException(),
            mockk<KeyPermanentlyInvalidatedException>(relaxed = true) {
                every { cause } returns ProviderException()
            },
        ).forEachIndexed { index, error ->
            every {
                mockEncryptionManager.decrypt(alias = ALIAS, bytes = any())
            } returns error.asFailure()

            assertNull(keystoreEncryptedSharedPreferences.getString(KEY, null))
            verify(exactly = index + 1) {
                mockEncryptionManager.decrypt(alias = ALIAS, bytes = any())
            }
        }
        assertTrue(keystoreEncryptedSharedPreferences.contains(KEY))
    }

    @Test
    fun `getString should ask only once for a truncated value`() {
        fakeSharedPreferences
            .edit()
            .putString(KEY, Base64.getEncoder().encodeToString(ByteArray(27)))
            .apply()
        assertAskedOnceWhileBusy()
    }

    @Test
    fun `getString should ask only once on the main thread`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()
        isMainThread = true
        assertAskedOnceWhileBusy()
    }

    @Test
    fun `getString should stop asking when its thread is interrupted`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()
        Thread.currentThread().interrupt()
        assertAskedOnceWhileBusy()
        assertTrue(Thread.interrupted())
    }

    private fun assertAskedOnceWhileBusy() {
        every {
            mockEncryptionManager.decrypt(alias = ALIAS, bytes = any())
        } returns ProviderException("busy").asFailure()
        assertNull(keystoreEncryptedSharedPreferences.getString(KEY, null))
        verify(exactly = 1) { mockEncryptionManager.decrypt(alias = ALIAS, bytes = any()) }
    }

    @Test
    fun `contains should reflect the underlying preferences`() {
        assertFalse(keystoreEncryptedSharedPreferences.contains(KEY))

        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()

        assertTrue(keystoreEncryptedSharedPreferences.contains(KEY))
    }

    @Test
    fun `getAll should return the decrypted values`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()

        val all = keystoreEncryptedSharedPreferences.all

        assertEquals(setOf(KEY), all.keys)
        assertEquals(VALUE, all[KEY] as String)
    }

    @Test
    fun `getAll should return a null value when the value cannot be decrypted`() {
        keystoreEncryptedSharedPreferences.edit().putString(KEY, VALUE).apply()
        every {
            mockEncryptionManager.decrypt(alias = ALIAS, bytes = any())
        } returns Throwable().asFailure()

        val all = keystoreEncryptedSharedPreferences.all

        assertEquals(setOf(KEY), all.keys)
        assertNull(all[KEY])
    }

    @Test
    fun `unsupported get operations should throw UnsupportedOperationException`() {
        assertThrows<UnsupportedOperationException> {
            keystoreEncryptedSharedPreferences.getBoolean(KEY, false)
        }
        assertThrows<UnsupportedOperationException> {
            keystoreEncryptedSharedPreferences.getInt(KEY, 0)
        }
        assertThrows<UnsupportedOperationException> {
            keystoreEncryptedSharedPreferences.getLong(KEY, 0L)
        }
        assertThrows<UnsupportedOperationException> {
            keystoreEncryptedSharedPreferences.getFloat(KEY, 0f)
        }
        assertThrows<UnsupportedOperationException> {
            keystoreEncryptedSharedPreferences.getStringSet(KEY, null)
        }
    }

    @Test
    fun `unsupported put operations should throw UnsupportedOperationException`() {
        val editor = keystoreEncryptedSharedPreferences.edit()
        assertThrows<UnsupportedOperationException> { editor.putBoolean(KEY, false) }
        assertThrows<UnsupportedOperationException> { editor.putInt(KEY, 0) }
        assertThrows<UnsupportedOperationException> { editor.putLong(KEY, 0L) }
        assertThrows<UnsupportedOperationException> { editor.putFloat(KEY, 0f) }
        assertThrows<UnsupportedOperationException> { editor.putStringSet(KEY, null) }
    }
}

/**
 * A self-inverting stand-in for encryption that, like real ciphertext, produces bytes that are
 * not valid UTF-8.
 */
private fun ByteArray.toggleBits(): ByteArray = this
    .map { (it.toInt() xor 0xAA).toByte() }
    .toByteArray()

private const val PACKAGE_NAME: String = "com.mock.app"
private const val ALIAS: String = "KeystoreEncryptedSharedPreferences"
private const val KEY: String = "mockKey"
private const val VALUE: String = "mockValue with unicode 🔐 and quotes “”"

// 0x80–0x8F are UTF-8 continuation bytes, which are invalid as leading bytes and would be
// destroyed by a UTF-8 decode/encode round trip.
private val IV: ByteArray = ByteArray(16) { (0x80 + it).toByte() }
