package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.network.model.OrganizationEventJson
import com.bitwarden.network.model.SyncResponseJson
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.EventDiskSource
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.PasswordHistoryDiskSource
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.entity.PasswordHistoryEntity
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource

/** Whether [userId] is an account on this phone. Not so any more once its sign-out has begun. */
internal fun AuthDiskSource.isAccountOnPhone(userId: String): Boolean =
    userState?.accounts?.keys.orEmpty().any { VaultKeyringUuid.equalsCanonical(it, userId) }

/**
 * Runs [write] only while [userId] is on this phone. A sign-out takes the account away under this
 * gate and deletes after that, so what comes late brings nothing back. For writes that don't
 * suspend, such as preferences; [SignedInWriter] is for the others.
 */
internal fun VaultKeyringLifecycleGate.writeIfOnPhone(
    authDiskSource: AuthDiskSource,
    userId: String,
    write: () -> Unit,
): Boolean = withGate {
    authDiskSource.isAccountOnPhone(userId = userId).also { if (it) write() }
}

/**
 * Writes what the SDK stores for [userId]. The SDK also stores during a sign-in, before the account
 * is on this phone, so a write counts until the first sign-out after this was made.
 */
class SdkStateWriter(
    private val userId: String,
    private val authDiskSource: AuthDiskSource,
    private val lifecycleGate: VaultKeyringLifecycleGate,
) {
    private val session = lifecycleGate.captureSessionSnapshot(userId)

    /** Runs [write], or nothing if the account was signed out. */
    fun write(write: () -> Unit) {
        lifecycleGate.withGate {
            if (lifecycleGate.isSessionCurrent(session) ||
                authDiskSource.isAccountOnPhone(userId = userId)
            ) {
                write()
            }
        }
    }
}

/**
 * Writes only for an account that is on this phone. An answer of the server can come after the
 * account was signed out or deleted, and must not bring anything back. The deletion takes the same
 * lock, so it comes after a write or prevents it.
 */
class SignedInWriter(
    private val authDiskSource: AuthDiskSource,
    private val accountStore: VaultKeyringAccountStore,
) {
    /** Runs [write] if [userId] is on this phone, and nothing otherwise. */
    suspend fun write(userId: String, write: suspend () -> Unit) {
        accountStore.withAccountCreationLock {
            if (authDiskSource.isAccountOnPhone(userId = userId)) write()
        }
    }
}

/** A [VaultDiskSource] that stores vault data through [writer]. */
class SignedInVaultDiskSource(
    private val source: VaultDiskSource,
    private val writer: SignedInWriter,
) : VaultDiskSource by source {
    override suspend fun saveCipher(userId: String, cipher: SyncResponseJson.Cipher) =
        writer.write(userId) { source.saveCipher(userId = userId, cipher = cipher) }

    override suspend fun saveCiphers(userId: String, ciphers: List<SyncResponseJson.Cipher>) =
        writer.write(userId) { source.saveCiphers(userId = userId, ciphers = ciphers) }

    override suspend fun saveCollection(userId: String, collection: SyncResponseJson.Collection) =
        writer.write(userId) { source.saveCollection(userId = userId, collection = collection) }

    override suspend fun saveFolder(userId: String, folder: SyncResponseJson.Folder) =
        writer.write(userId) { source.saveFolder(userId = userId, folder = folder) }

    override suspend fun saveFolders(userId: String, folders: List<SyncResponseJson.Folder>) =
        writer.write(userId) { source.saveFolders(userId = userId, folders = folders) }

    override suspend fun saveSend(userId: String, send: SyncResponseJson.Send) =
        writer.write(userId) { source.saveSend(userId = userId, send = send) }

    override suspend fun replaceVaultData(userId: String, vault: SyncResponseJson) =
        writer.write(userId) { source.replaceVaultData(userId = userId, vault = vault) }
}

/** An [EventDiskSource] that stores events through [writer]. */
class SignedInEventDiskSource(
    private val source: EventDiskSource,
    private val writer: SignedInWriter,
) : EventDiskSource by source {
    override suspend fun addOrganizationEvent(userId: String, event: OrganizationEventJson) =
        writer.write(userId) { source.addOrganizationEvent(userId = userId, event = event) }
}

/** A [PasswordHistoryDiskSource] that stores generated passwords through [writer]. */
class SignedInPasswordHistoryDiskSource(
    private val source: PasswordHistoryDiskSource,
    private val writer: SignedInWriter,
) : PasswordHistoryDiskSource by source {
    override suspend fun insertPasswordHistory(passwordHistoryEntity: PasswordHistoryEntity) =
        writer.write(passwordHistoryEntity.userId) {
            source.insertPasswordHistory(passwordHistoryEntity = passwordHistoryEntity)
        }
}
