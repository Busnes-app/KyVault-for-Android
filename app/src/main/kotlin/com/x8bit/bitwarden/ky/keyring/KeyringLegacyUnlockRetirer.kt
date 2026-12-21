package com.x8bit.bitwarden.ky.keyring

import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.clearPinMaterial
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.BiometricsEncryptionManager
import com.x8bit.bitwarden.data.platform.repository.model.VaultTimeout

/**
 * Single shared retirement routine for clearing all non-keyring unlock material whenever an
 * account becomes keyring-wrapped or a legacy unlock path is rejected.
 */
class KeyringLegacyUnlockRetirer(
    private val authDiskSource: AuthDiskSource,
    private val settingsDiskSource: SettingsDiskSource? = null,
    private val biometricsEncryptionManager: BiometricsEncryptionManager? = null,
) {
    fun retire(userId: String) {
        // 1. Clear all PIN unlock material.
        authDiskSource.clearPinMaterial(userId = userId)

        // 2. Clear auto-unlock key and replace a Never timeout with a safe locked timeout.
        authDiskSource.storeUserAutoUnlockKey(userId = userId, userAutoUnlockKey = null)
        if (settingsDiskSource != null &&
            settingsDiskSource.getVaultTimeoutInMinutes(userId = userId) == null
        ) {
            settingsDiskSource.storeVaultTimeoutInMinutes(
                userId = userId,
                vaultTimeoutInMinutes = VaultTimeout.FifteenMinutes.vaultTimeoutInMinutes,
            )
        }

        // 3. Clear legacy biometric unlock key, IV, integrity validity, and Keystore entry.
        if (biometricsEncryptionManager != null) {
            biometricsEncryptionManager.clearBiometrics(userId = userId)
        } else {
            settingsDiskSource?.systemBiometricIntegritySource?.let { systemIntegrity ->
                settingsDiskSource.storeAccountBiometricIntegrityValidity(
                    userId = userId,
                    systemBioIntegrityState = systemIntegrity,
                    value = null,
                )
            }
            authDiskSource.storeUserBiometricUnlockKey(userId = userId, biometricsKey = null)
            authDiskSource.storeUserBiometricInitVector(userId = userId, iv = null)
        }

        // 4. Clear device-trust unlock material.
        authDiskSource.storeDeviceKey(userId = userId, deviceKey = null)
        authDiskSource.storeShouldTrustDevice(userId = userId, shouldTrustDevice = null)
        authDiskSource.storeIsTdeLoginComplete(userId = userId, isTdeLoginComplete = null)
    }
}
