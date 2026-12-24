package com.x8bit.bitwarden.ky.keyring

import coil3.ImageLoader
import coil3.disk.DiskCache
import coil3.memory.MemoryCache
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import okio.Path.Companion.toOkioPath
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File

class CachedAccountFilesTest {
    @Test
    fun `copies are deleted and everything else stays`(@TempDir dir: File) {
        val cacheDir = dir.resolve("cache")
        val filesDir = dir.resolve("files")
        val imageDir = cacheDir.resolve("images")
        val copies = listOf(
            cacheDir.resolve("0a1b2c3d"),
            cacheDir.resolve("0a1b2c3d.enc"),
            cacheDir.resolve("folder/file"),
            filesDir.resolve("temp_send_file.bw"),
            filesDir.resolve("temp_send_file.enc"),
            filesDir.resolve("camera_temp/photo.jpg"),
        )
        val others = listOf(filesDir.resolve("datastore/settings"), imageDir.resolve("journal"))
        (copies + others).forEach {
            it.parentFile?.mkdirs()
            it.writeText("text")
        }
        val disk = mockk<DiskCache>(relaxed = true) {
            every { directory } returns imageDir.toOkioPath()
        }
        val memory = mockk<MemoryCache>(relaxed = true)
        val images = mockk<ImageLoader> {
            every { diskCache } returns disk
            every { memoryCache } returns memory
        }

        val files = CachedAccountFiles(cacheDir = cacheDir, filesDir = filesDir) { images }
        // Again when there is nothing left.
        repeat(2) { assertTrue(files.delete()) }

        assertEquals(emptyList<File>(), copies.filter { it.exists() })
        assertEquals(others, others.filter { it.exists() })
        verify(exactly = 2) {
            disk.clear()
            memory.clear()
        }
    }

    @Test
    fun `folder that can't be listed means not deleted, one that isn't there does`(
        @TempDir dir: File,
    ) {
        val images = mockk<ImageLoader> {
            every { diskCache } returns null
            every { memoryCache } returns null
        }
        val unlisted = mockk<File> {
            every { listFiles() } returns null
            every { exists() } returns true
        }
        val empty = dir.resolve("empty").apply { mkdirs() }
        val absent = dir.resolve("absent")

        assertFalse(CachedAccountFiles(cacheDir = unlisted, filesDir = empty) { images }.delete())
        assertFalse(CachedAccountFiles(cacheDir = empty, filesDir = unlisted) { images }.delete())
        assertTrue(CachedAccountFiles(cacheDir = absent, filesDir = absent) { images }.delete())
    }
}
