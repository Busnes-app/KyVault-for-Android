package com.x8bit.bitwarden.ky.keyring

import coil3.ImageLoader
import java.io.File

/**
 * Files that don't say whose they are: opened attachments, a file on its way into a Send, photos
 * taken for one, and website icons with the names of the sites. All are only copies.
 */
class CachedAccountFiles(
    private val cacheDir: File,
    private val filesDir: File,
    private val imageLoader: () -> ImageLoader,
) {
    /** Deletes them, for every account. Returns whether all of them are gone. */
    fun delete(): Boolean {
        val images = imageLoader()
        images.memoryCache?.clear()
        // It is open, so it has to empty itself. New icons of other accounts may come at any time.
        images.diskCache?.clear()
        val imageDir = images.diskCache?.directory?.toFile()
        val files = cacheDir.listFiles().orEmpty().filter { it != imageDir } +
            filesDir.listFiles().orEmpty().filter {
                it.name.startsWith(SEND_FILE_PREFIX) || it.name == CAMERA_DIR
            }
        return files.map { it.deleteRecursively() }.all { it }
    }

    private companion object {
        const val SEND_FILE_PREFIX = "temp_send_file."
        const val CAMERA_DIR = "camera_temp"
    }
}
