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
import java.util.UUID

/**
 * Remembers when the server last accepted each keyring account and how long access may still go
 * on without it.
 *
 * Each account has one small file with that time. **No file means no access** until the next
 * success, so closing access is a deletion, which also works on a full disk and survives a
 * restart. A time from before the phone's last start gives no access either: only the clock that
 * runs since then can't be set by anybody, and it says nothing about the time before.
 *
 * Not thread safe: [VaultKeyringAccountStore] calls it under its own lock, except for [prepare]
 * and [Prepared.close], which wait for the disk and touch nothing that is shared.
 */
class VaultAccessClock(
    private val dir: File,
    private val now: () -> PhoneTime,
) {
    constructor(context: Context) : this(
        dir = File(context.filesDir, DIR_NAME),
        now = {
            PhoneTime(
                elapsedMs = SystemClock.elapsedRealtime(),
                boot = Settings.Global.getInt(
                    context.contentResolver,
                    Settings.Global.BOOT_COUNT,
                    UNKNOWN_BOOT,
                ),
            )
        },
    )

    /** A moment on the clock that runs since the phone's start number [boot]. */
    data class PhoneTime(val elapsedMs: Long, val boot: Int)

    /** The last success. [isMeasuredHere] is false if an earlier process of the app stored it. */
    private data class Success(val time: PhoneTime, val isMeasuredHere: Boolean)

    /** A success whose file is on the disk already, but doesn't count before [confirm]. */
    inner class Prepared internal constructor(
        internal val userId: String,
        internal val time: PhoneTime,
        internal val file: File?,
    ) : AutoCloseable {
        internal var isStored = false

        /** Call this outside of every lock: makes the stored time certain, or throws it away. */
        override fun close() {
            if (isStored) syncDir() else file?.delete()
        }
    }

    private val lastSuccess = mutableMapOf<String, Success?>()

    init {
        // Left by a process that ended before it could use or delete them.
        dir.listFiles { file -> file.name.endsWith(TEMP_SUFFIX) }.orEmpty().forEach { it.delete() }
    }

    /** The current time, to be read before a request whose success is confirmed later. */
    fun currentTime(): PhoneTime = now()

    /** Writes, but doesn't use yet, that the server accepted [userId] in a request sent at [at]. */
    fun prepare(userId: String, at: PhoneTime = now()): Prepared {
        val temp = File(dir, "${UUID.randomUUID()}$TEMP_SUFFIX")
        val file = runCatching {
            dir.mkdirs()
            FileOutputStream(temp).use { out ->
                out.write("${at.elapsedMs} ${at.boot}".toByteArray())
                out.fd.sync()
            }
            temp
        }
            .onFailure {
                Timber.w(it, "Could not store the time of the last success")
                temp.delete()
            }
            .getOrNull()
        return Prepared(userId = userId, time = at, file = file)
    }

    /** Lets [prepared] count from now on. Only renames its file, so it may run under a lock. */
    fun confirm(prepared: Prepared) {
        lastSuccess[prepared.userId] = Success(time = prepared.time, isMeasuredHere = true)
        // If this fails, the older time stays on the disk and access only ends sooner.
        val temp = prepared.file ?: return
        runCatching {
            val file = fileFor(prepared.userId)
            Files.move(temp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
            prepared.isStored = true
        }
            .onFailure { Timber.w(it, "Could not store the time of the last success") }
    }

    /**
     * Returns how much longer [userId] may be used without the server, `0` when access is over.
     * Once it is over it stays so until [confirm], whatever the clock says later.
     */
    fun timeLeftMs(userId: String): Long {
        // A closed account is kept as null, so a file that couldn't be deleted isn't read again.
        if (userId !in lastSuccess) {
            lastSuccess[userId] = read(fileFor(userId))?.let {
                Success(time = it, isMeasuredHere = false)
            }
        }
        val success = lastSuccess[userId]
        val current = now()
        if (success?.isFromEarlierStart(current) == true) return 0L
        val ageMs = success?.let { current.elapsedMs - it.time.elapsedMs } ?: LIMIT_MS
        if (ageMs in 0L until LIMIT_MS) return LIMIT_MS - ageMs
        close(userId)
        return 0L
    }

    /** Whether access of [userId] waits for the next success because the phone was restarted. */
    fun isWaitingAfterRestart(userId: String): Boolean =
        timeLeftMs(userId) == 0L && lastSuccess[userId] != null

    /**
     * A process can't be older than the phone's last start, so what it measured itself counts. If
     * the phone doesn't say which start it is, a stored time may be from an earlier one.
     */
    private fun Success.isFromEarlierStart(current: PhoneTime): Boolean =
        !isMeasuredHere && (current.boot == UNKNOWN_BOOT || current.boot != time.boot)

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
        val (elapsedMs, boot) = file.readText().split(' ')
        PhoneTime(elapsedMs = elapsedMs.toLong(), boot = boot.toInt())
    }.getOrNull()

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
        private const val TEMP_SUFFIX = ".tmp"
        private const val UNKNOWN_BOOT = -1
    }
}
