package com.bitwarden.data.datasource.disk

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.os.Looper
import android.security.keystore.KeyPermanentlyInvalidatedException
import com.bitwarden.annotation.OmitFromCoverage
import com.bitwarden.core.data.manager.encryption.EncryptionManager
import timber.log.Timber
import java.security.InvalidKeyException
import java.util.Base64
import javax.crypto.AEADBadTagException

private typealias OnChangeListener = SharedPreferences.OnSharedPreferenceChangeListener

private const val ALIAS: String = "KeystoreEncryptedSharedPreferences"
// The IV and the authentication tag.
private const val MIN_VALUE_SIZE_BYTES: Int = 12 + 16
private val RETRY_PAUSES_MS: List<Long> = listOf(50L, 150L)

/**
 * An implementation of [SharedPreferences] that encrypts the values using the AndroidKeystore.
 */
@OmitFromCoverage
@Suppress("TooManyFunctions")
internal class KeystoreEncryptedSharedPreferences(
    app: Application,
    private val encryptionManager: EncryptionManager,
    private val isMainThread: () -> Boolean = { Looper.getMainLooper().isCurrentThread },
) : SharedPreferences, KeyNamesSource {
    private val sharedPreferences: SharedPreferences = app.getSharedPreferences(
        "${app.packageName}_keystore_encrypted_preferences",
        Context.MODE_PRIVATE,
    )

    private val wrappedListeners: MutableMap<OnChangeListener, OnChangeListener> = mutableMapOf()

    override val keyNames: Set<String> get() = sharedPreferences.all.keys

    override fun contains(key: String): Boolean = sharedPreferences.contains(key)

    override fun edit(): SharedPreferences.Editor = Editor(
        encryptionManager = encryptionManager,
        editor = sharedPreferences.edit(),
    )

    override fun getAll(): Map<String, *> = sharedPreferences
        .all
        .mapValues { (key, value) ->
            // Value is always a string since we always encode data to a string.
            (value as? String)
                ?.let { Base64.getDecoder().decode(it) }
                ?.let { bytes ->
                    encryptionManager
                        .decrypt(alias = ALIAS, bytes = bytes)
                        .map { it.decodeToString() }
                        .onFailure { Timber.e(it, "Failed to decrypt value for key: $key") }
                        .getOrNull()
                }
        }

    override fun getString(
        key: String,
        defValue: String?,
    ): String? = decryptAndGetByteArray(key = key)?.decodeToString() ?: defValue

    override fun getBoolean(key: String, defValue: Boolean): Boolean {
        unsupportedFeature("getBoolean")
    }

    override fun getFloat(key: String, defValue: Float): Float {
        unsupportedFeature("getFloat")
    }

    override fun getInt(key: String, defValue: Int): Int {
        unsupportedFeature("getInt")
    }

    override fun getLong(key: String, defValue: Long): Long {
        unsupportedFeature("getLong")
    }

    override fun getStringSet(key: String, defValues: Set<String>?): Set<String>? {
        unsupportedFeature("getStringSet")
    }

    override fun registerOnSharedPreferenceChangeListener(listener: OnChangeListener) {
        val wrappedListener = wrappedListeners.getOrPut(key = listener) { listener.wrap() }
        sharedPreferences.registerOnSharedPreferenceChangeListener(wrappedListener)
    }

    override fun unregisterOnSharedPreferenceChangeListener(listener: OnChangeListener) {
        wrappedListeners.remove(listener)?.let { wrappedListener ->
            sharedPreferences.unregisterOnSharedPreferenceChangeListener(wrappedListener)
        }
    }

    private fun OnChangeListener.wrap(): OnChangeListener = OnChangeListener { _, key ->
        this.onSharedPreferenceChanged(this@KeystoreEncryptedSharedPreferences, key)
    }

    private fun decryptAndGetByteArray(
        key: String,
    ): ByteArray? = sharedPreferences
        .getString(key, null)
        ?.let { Base64.getDecoder().decode(it) }
        ?.let { bytes ->
            decryptWithRetries(bytes = bytes)
                .onFailure { Timber.e(it, "Failed to decrypt value for key: $key") }
                .getOrNull()
        }

    /**
     * The Android Keystore can be unavailable for a moment, for example right after a restart. The
     * main thread doesn't wait for it.
     */
    private fun decryptWithRetries(bytes: ByteArray): Result<ByteArray> {
        var result = encryptionManager.decrypt(alias = ALIAS, bytes = bytes)
        for (pauseMs in RETRY_PAUSES_MS) {
            val error = result.exceptionOrNull() ?: break
            if (isMainThread() || bytes.size < MIN_VALUE_SIZE_BYTES || error.isPermanent()) break
            try {
                Thread.sleep(pauseMs)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
            result = encryptionManager.decrypt(alias = ALIAS, bytes = bytes)
        }
        return result
    }

    /**
     * A missing or invalid key and a damaged value don't get better by asking again. The Keystore
     * also reports a passing failure of its own as an [InvalidKeyException], then with a cause.
     */
    private fun Throwable.isPermanent(): Boolean = when (this) {
        is IllegalStateException,
        is IndexOutOfBoundsException,
        is AEADBadTagException,
        is KeyPermanentlyInvalidatedException,
            -> true

        is InvalidKeyException -> cause == null
        else -> false
    }
}

@Suppress("TooManyFunctions")
private class Editor(
    private val encryptionManager: EncryptionManager,
    private val editor: SharedPreferences.Editor,
) : SharedPreferences.Editor {
    override fun apply(): Unit = editor.apply()

    override fun clear(): SharedPreferences.Editor {
        editor.clear()
        // Always return `this` to ensure any chaining uses the editor that handles encryption.
        return this
    }

    override fun commit(): Boolean = editor.commit()

    override fun putString(
        key: String,
        value: String?,
    ): SharedPreferences.Editor = value
        ?.let { encryptAndPutByteArray(key = key, value = it.encodeToByteArray()) }
        ?: remove(key = key)

    override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor {
        unsupportedFeature("putBoolean")
    }

    override fun putFloat(key: String, value: Float): SharedPreferences.Editor {
        unsupportedFeature("putFloat")
    }

    override fun putInt(key: String, value: Int): SharedPreferences.Editor {
        unsupportedFeature("putInt")
    }

    override fun putLong(key: String, value: Long): SharedPreferences.Editor {
        unsupportedFeature("putLong")
    }

    override fun putStringSet(key: String, values: Set<String>?): SharedPreferences.Editor {
        unsupportedFeature("putStringSet")
    }

    override fun remove(key: String): SharedPreferences.Editor {
        editor.remove(key)
        // Always return `this` to ensure any chaining uses the editor that handles encryption.
        return this
    }

    private fun encryptAndPutByteArray(
        key: String,
        value: ByteArray,
    ): SharedPreferences.Editor {
        editor.putString(
            key,
            encryptionManager
                .encrypt(alias = ALIAS, bytes = value)
                .map { Base64.getEncoder().encodeToString(it) }
                .onFailure { Timber.e(it, "Failed to encrypt value for key: $key") }
                .getOrThrow(),
        )
        // Always return `this` to ensure any chaining uses the editor that handles encryption.
        return this
    }
}

private fun unsupportedFeature(name: String): Nothing {
    throw UnsupportedOperationException(
        "$name is not supported by KeystoreEncryptedSharedPreferences",
    )
}
