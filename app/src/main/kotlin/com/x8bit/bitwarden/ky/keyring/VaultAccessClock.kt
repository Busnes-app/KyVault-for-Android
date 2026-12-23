package com.x8bit.bitwarden.ky.keyring

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import timber.log.Timber
import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.Base64

/**
 * Remembers when the server last accepted each keyring account and how long access may still go
 * on without it.
 *
 * Each account has one small file with that time. **No file means no access** until the next
 * success, so closing access is a deletion, which also works on a full disk and survives a
 * restart. Not thread safe: [VaultKeyringAccountStore] calls it under its own lock.
 */
class VaultAccessClock(
    private val dir: File,
    private val now: () -> PhoneTime,
) {
    constructor(context: Context) : this(
        dir = File(context.filesDir, DIR_NAME),
        now = {
            PhoneTime(
                wallMs = System.currentTimeMillis(),
                elapsedMs = SystemClock.elapsedRealtime(),
                boot = Settings.Global.getInt(
                    context.contentResolver,
                    Settings.Global.BOOT_COUNT,
                    UNKNOWN_BOOT,
                ),
            )
        },
    )

    /**
     * A moment on the wall clock, which the user can set, and on the clock that runs since the
     * phone's start number [boot], which nobody can set.
     */
    data class PhoneTime(val wallMs: Long, val elapsedMs: Long, val boot: Int)

    private val lastSuccess = mutableMapOf<String, PhoneTime?>()

    /** The current time, to be read before a request whose success is confirmed later. */
    fun currentTime(): PhoneTime = now()

    /** Records that the server accepted [userId] in a request sent at [at]. */
    fun confirm(userId: String, at: PhoneTime = now()) {
        lastSuccess[userId] = at
        // If this can't be written, the older time stays and access only ends sooner.
        runCatching { write(file = fileFor(userId), time = at) }
            .onFailure { Timber.w(it, "Could not store the time of the last success") }
    }

    /**
     * Returns how much longer [userId] may be used without the server, `0` when access is over.
     * Once it is over it stays so until [confirm], whatever the clock says later.
     */
    fun timeLeftMs(userId: String): Long {
        // A closed account is kept as null, so a file that couldn't be deleted isn't read again.
        if (userId !in lastSuccess) lastSuccess[userId] = read(fileFor(userId))
        val success = lastSuccess[userId]
        val current = now()
        val ageMs = when {
            success == null -> LIMIT_MS
            current.boot == success.boot && current.boot != UNKNOWN_BOOT ->
                current.elapsedMs - success.elapsedMs

            else -> current.wallMs - success.wallMs
        }
        // A negative age means the clock was set back, which must not add time.
        if (ageMs in 0L until LIMIT_MS) return LIMIT_MS - ageMs
        close(userId)
        return 0L
    }

    /** Ends access of [userId] until the next [confirm]. Returns `true` once that is on disk. */
    fun close(userId: String): Boolean {
        lastSuccess[userId] = null
        val file = fileFor(userId)
        if (!file.exists()) return true
        return file.delete().also { isDeleted -> if (isDeleted) syncDir() }
    }

    /** Ends access of every account. */
    fun closeAll() {
        lastSuccess.clear()
        dir.listFiles().orEmpty().forEach { it.delete() }
        syncDir()
    }

    private fun fileFor(userId: String): File = File(
        dir,
        Base64.getUrlEncoder().withoutPadding().encodeToString(userId.toByteArray()),
    )

    private fun read(file: File): PhoneTime? = runCatching {
        val (wallMs, elapsedMs, boot) = file.readText().split(' ')
        PhoneTime(wallMs = wallMs.toLong(), elapsedMs = elapsedMs.toLong(), boot = boot.toInt())
    }.getOrNull()

    private fun write(file: File, time: PhoneTime) {
        dir.mkdirs()
        val temp = File(dir, "${file.name}.tmp")
        FileOutputStream(temp).use { out ->
            out.write("${time.wallMs} ${time.elapsedMs} ${time.boot}".toByteArray())
            out.fd.sync()
        }
        Files.move(temp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
        syncDir()
    }

    private fun syncDir() {
        runCatching {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        }
    }

    /** The limit, and where the times are kept. */
    companion object {
        /** How long access goes on after the last success. */
        const val LIMIT_MS: Long = 24L * 60L * 60L * 1000L

        private const val DIR_NAME = "ky_vault_access"
        private const val UNKNOWN_BOOT = -1
    }
}
