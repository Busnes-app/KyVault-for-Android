package com.x8bit.bitwarden.ky.keyring

import com.bitwarden.core.ClientManagedTokens
import com.bitwarden.core.ClientSettings
import com.bitwarden.core.DeviceType
import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.InitUserCryptoRequest
import com.bitwarden.core.LocalUserDataKeyState
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.crypto.Kdf
import com.bitwarden.sdk.Client
import com.bitwarden.sdk.LocalUserDataKeyStateRepository
import com.bitwarden.sdk.ManagedSettingsBindingClient
import com.bitwarden.sdk.Repositories
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.auth.util.KdfParamsConstants.DEFAULT_PBKDF2_ITERATIONS
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import timber.log.Timber
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/** Tells whether account keys belong to a user key, before anything is stored or sent. */
fun interface AccountKeysCheck {
    /**
     * Whether [state] opens with [userKey]. That is only so for a V2 user key and the account keys
     * that were made with it.
     */
    suspend fun opens(
        userKey: ByteArray,
        state: WrappedAccountCryptographicState.V2,
        email: String,
    ): Boolean
}

/**
 * Opens the account keys with the SDK, in a client that is used once. Every unlock of the SDK
 * stores a key of its own and reads it back, so this client gets a memory of its own for it:
 * the storage of the app would refuse it, because the account isn't on this phone.
 *
 * @param userIdProvider Makes the ID of the client. The SDK takes nothing but a UUID.
 */
internal class SdkAccountKeysCheck(
    private val dispatcherManager: DispatcherManager,
    private val userIdProvider: () -> String = { UUID.randomUUID().toString() },
) : AccountKeysCheck {
    @Suppress("TooGenericExceptionCaught")
    override suspend fun opens(
        userKey: ByteArray,
        state: WrappedAccountCryptographicState.V2,
        email: String,
    ): Boolean = try {
        withContext(dispatcherManager.io) {
            createClient().use { client ->
                client.platform().state().registerClientManagedRepositories(memoryRepositories())
                client.crypto().initializeUserCrypto(
                    req = InitUserCryptoRequest(
                        userId = userIdProvider(),
                        accountCryptographicState = state,
                        kdfParams = Kdf.Pbkdf2(iterations = DEFAULT_PBKDF2_ITERATIONS.toUInt()),
                        email = email,
                        method = InitUserCryptoMethod.DecryptedKey(
                            decryptedUserKey = VaultKeyringProtocol
                                .encodeSdkDecryptedUserKey(userKey),
                        ),
                        upgradeToken = null,
                    ),
                )
            }
        }
        true
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Timber.w(e, "The SDK did not open the account keys")
        false
    }

    /** Opening keys makes no requests. The servers are set so that none could go elsewhere. */
    private fun createClient(): Client = Client(
        tokenProvider = object : ClientManagedTokens {
            override suspend fun getAccessToken(): String? = null
        },
        settings = ClientSettings(
            identityUrl = "${BuildConfig.HOSTED_VAULT_ORIGIN}/identity",
            apiUrl = "${BuildConfig.HOSTED_VAULT_ORIGIN}/api",
            userAgent = "",
            deviceType = DeviceType.ANDROID,
            deviceIdentifier = null,
            bitwardenClientVersion = null,
            bitwardenPackageType = null,
        ),
        managedSettings = ManagedSettingsBindingClient(),
    )

    private fun memoryRepositories(): Repositories = Repositories(
        cipher = null,
        folder = null,
        localUserDataKeyState = MemoryLocalUserDataKeyStateRepository(),
        organization = null,
        organizationSharedKey = null,
        policy = null,
        send = null,
    )
}

/** Keeps what the SDK stores only as long as its client. */
private class MemoryLocalUserDataKeyStateRepository : LocalUserDataKeyStateRepository {
    private val states = ConcurrentHashMap<String, LocalUserDataKeyState>()

    override suspend fun get(id: String): LocalUserDataKeyState? = states[id]

    override suspend fun has(id: String): Boolean = states.containsKey(id)

    override suspend fun list(): List<LocalUserDataKeyState> = states.values.toList()

    override suspend fun remove(id: String) {
        states.remove(id)
    }

    override suspend fun removeAll() = states.clear()

    override suspend fun removeBulk(keys: List<String>) = keys.forEach { states.remove(it) }

    override suspend fun set(id: String, value: LocalUserDataKeyState) {
        states[id] = value
    }

    override suspend fun setBulk(values: Map<String, LocalUserDataKeyState>) = states.putAll(values)
}
