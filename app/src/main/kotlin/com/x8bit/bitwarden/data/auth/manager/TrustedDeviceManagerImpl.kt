package com.x8bit.bitwarden.data.auth.manager

import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.core.data.util.flatMap
import com.bitwarden.crypto.TrustDeviceResponse
import com.bitwarden.network.service.DevicesService
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.manager.util.toUserStateJson
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore

/**
 * Default implementation of the [TrustedDeviceManager] used to establish trust with this device.
 */
class TrustedDeviceManagerImpl(
    private val authDiskSource: AuthDiskSource,
    private val vaultSdkSource: VaultSdkSource,
    private val devicesService: DevicesService,
    private val vaultKeyringAccountStore: VaultKeyringAccountStore? = null,
) : TrustedDeviceManager {
    override suspend fun trustThisDeviceIfNecessary(userId: String): Result<Boolean> {
        if (vaultKeyringAccountStore?.hasKeyringWrap(userId) == true) {
            vaultKeyringAccountStore.retireLegacyUnlockMaterial(userId)
            return false.asSuccess()
        }
        return if (authDiskSource.getShouldTrustDevice(userId = userId) != true) {
            authDiskSource.storeIsTdeLoginComplete(userId = userId, isTdeLoginComplete = true)
            false.asSuccess()
        } else {
            vaultSdkSource
                .getTrustDevice(userId = userId)
                .flatMap { trustThisDevice(userId = userId, trustDeviceResponse = it) }
                .also {
                    authDiskSource.storeShouldTrustDevice(
                        userId = userId,
                        shouldTrustDevice = null,
                    )
                }
                .map { true }
        }
    }

    override suspend fun trustThisDevice(
        userId: String,
        trustDeviceResponse: TrustDeviceResponse,
    ): Result<Unit> {
        if (vaultKeyringAccountStore?.hasKeyringWrap(userId) == true) {
            vaultKeyringAccountStore.retireLegacyUnlockMaterial(userId)
            return Unit.asSuccess()
        }
        return devicesService
            .trustDevice(
                appId = authDiskSource.uniqueAppId,
                encryptedDevicePrivateKey = trustDeviceResponse.protectedDevicePrivateKey,
                encryptedDevicePublicKey = trustDeviceResponse.protectedDevicePublicKey,
                encryptedUserKey = trustDeviceResponse.protectedUserKey,
            )
            .onSuccess {
                val write = {
                    authDiskSource.storeDeviceKey(
                        userId = userId,
                        deviceKey = trustDeviceResponse.deviceKey,
                    )
                    authDiskSource.userState = trustDeviceResponse.toUserStateJson(
                        userId = userId,
                        previousUserState = requireNotNull(authDiskSource.userState),
                    )
                    authDiskSource.storeIsTdeLoginComplete(userId = userId, isTdeLoginComplete = true)
                }
                vaultKeyringAccountStore?.runIfNotKeyringAccount(userId, write) ?: write()
            }
            .also { authDiskSource.storeShouldTrustDevice(userId = userId, shouldTrustDevice = null) }
            .map { }
    }
}
