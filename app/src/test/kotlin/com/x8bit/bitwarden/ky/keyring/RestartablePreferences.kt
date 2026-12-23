package com.x8bit.bitwarden.ky.keyring

import android.content.SharedPreferences
import com.bitwarden.data.datasource.disk.base.FakeSharedPreferences

/**
 * Preferences with a memory and a disk side. As on a phone, a commit that fails has still changed
 * the values in memory, and [restarted] sees only what reached the disk.
 */
class RestartablePreferences private constructor(
    private val disk: MutableMap<String, Any?>,
    private val memory: FakeSharedPreferences,
) : SharedPreferences by memory {
    constructor() : this(disk = mutableMapOf(), memory = FakeSharedPreferences())

    /** Whether nothing can be written to the disk. */
    var isDiskFull = false

    /** Whether `apply()` has only changed the memory so far. The next commit writes it as well. */
    var isApplyDelayed = false

    override fun edit(): SharedPreferences.Editor = Editor(memory.edit())

    fun restarted(): RestartablePreferences {
        val loaded = FakeSharedPreferences()
        loaded.edit().apply { disk.forEach { (key, value) -> putAny(key, value) } }.apply()
        return RestartablePreferences(disk = disk.toMutableMap(), memory = loaded)
    }

    private fun SharedPreferences.Editor.putAny(key: String, value: Any?) {
        when (value) {
            is String -> putString(key, value)
            is Boolean -> putBoolean(key, value)
            is Int -> putInt(key, value)
            is Long -> putLong(key, value)
            else -> error("Unexpected value for $key")
        }
    }

    private inner class Editor(
        private val editor: SharedPreferences.Editor,
    ) : SharedPreferences.Editor {
        override fun putString(key: String, value: String?) = apply { editor.putString(key, value) }
        override fun putStringSet(key: String, value: Set<String>?) =
            apply { editor.putStringSet(key, value) }

        override fun putInt(key: String, value: Int) = apply { editor.putInt(key, value) }
        override fun putLong(key: String, value: Long) = apply { editor.putLong(key, value) }
        override fun putFloat(key: String, value: Float) = apply { editor.putFloat(key, value) }
        override fun putBoolean(key: String, value: Boolean) =
            apply { editor.putBoolean(key, value) }

        override fun remove(key: String) = apply { editor.remove(key) }
        override fun clear() = apply { editor.clear() }
        override fun apply() {
            if (isApplyDelayed) editor.apply() else commit()
        }

        override fun commit(): Boolean {
            editor.commit()
            if (isDiskFull) return false
            disk.clear()
            memory.all.filterValues { it != null }.forEach { (key, value) -> disk[key] = value }
            return true
        }
    }
}
