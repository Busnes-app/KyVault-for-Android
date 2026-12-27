package com.x8bit.bitwarden.data.platform.manager.sdk.statebridge

import com.bitwarden.core.MasterPasswordUnlockData
import com.bitwarden.core.StateBridgeForeignImpl
import com.bitwarden.core.V2UpgradeToken
import com.bitwarden.core.WebAuthnPrfUnlockData
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.crypto.EncString
import com.bitwarden.crypto.Kdf
import com.bitwarden.crypto.PasswordProtectedKeyEnvelope
import com.bitwarden.crypto.SymmetricCryptoKey
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.sdk.util.toKdfRequestModel
import com.x8bit.bitwarden.data.auth.repository.util.toSdkParams
import com.x8bit.bitwarden.data.auth.repository.util.updateKdf
import com.x8bit.bitwarden.data.auth.repository.util.updateMasterPasswordUnlock
import com.x8bit.bitwarden.data.vault.repository.util.toSdkMasterPasswordUnlock
import com.x8bit.bitwarden.data.vault.repository.util.toV2UpgradeToken
import com.x8bit.bitwarden.data.vault.repository.util.toV2UpgradeTokenJson
import com.x8bit.bitwarden.ky.keyring.SdkStateWriter
import com.x8bit.bitwarden.ky.keyring.requiresV2AccountKeys
import java.time.Instant

/**
 * A user-scoped implementation of a Bitwarden SDK [StateBridgeForeignImpl].
 */
@Suppress("TooManyFunctions")
internal class SdkStateBridge(
    private val userId: String,
    private val authDiskSource: AuthDiskSource,
    private val writer: SdkStateWriter,
) : StateBridgeForeignImpl {
    @Volatile
    private var inMemoryUserKey: SymmetricCryptoKey? = null

    override suspend fun setUserKey(value: SymmetricCryptoKey) {
        inMemoryUserKey = value
    }

    override suspend fun getUserKey(): SymmetricCryptoKey? = inMemoryUserKey

    override suspend fun clearUserKey() {
        inMemoryUserKey = null
    }

    override suspend fun setUserKeyId(value: String) {
        writer.write {
            authDiskSource.storeUserKeyId(userId = userId, userKeyId = value)
        }
    }

    override suspend fun getUserKeyId(): String? = authDiskSource.getUserKeyId(userId = userId)

    override suspend fun clearUserKeyId() {
        authDiskSource.storeUserKeyId(userId = userId, userKeyId = null)
    }

    override suspend fun setPersistentPinEnvelope(value: PasswordProtectedKeyEnvelope) {
        writer.write {
            authDiskSource.storePersistentPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = value,
            )
        }
    }

    override suspend fun getPersistentPinEnvelope(): PasswordProtectedKeyEnvelope? =
        authDiskSource.getPersistentPinProtectedUserKeyEnvelope(userId = userId)

    override suspend fun clearPersistentPinEnvelope() {
        authDiskSource.storePersistentPinProtectedUserKeyEnvelope(
            userId = userId,
            pinProtectedUserKeyEnvelope = null,
        )
    }

    override suspend fun setEphemeralPinEnvelope(value: PasswordProtectedKeyEnvelope) {
        writer.write {
            authDiskSource.storeEphemeralPinProtectedUserKeyEnvelope(
                userId = userId,
                pinProtectedUserKeyEnvelope = value,
            )
        }
    }

    override suspend fun getEphemeralPinEnvelope(): PasswordProtectedKeyEnvelope? =
        authDiskSource.getEphemeralPinProtectedUserKeyEnvelope(userId = userId)

    override suspend fun clearEphemeralPinEnvelope() {
        authDiskSource.storeEphemeralPinProtectedUserKeyEnvelope(
            userId = userId,
            pinProtectedUserKeyEnvelope = null,
        )
    }

    override suspend fun setEncryptedPin(value: EncString) {
        writer.write {
            authDiskSource.storeEncryptedPin(userId = userId, encryptedPin = value)
        }
    }

    override suspend fun getEncryptedPin(): EncString? =
        authDiskSource.getEncryptedPin(userId = userId)

    override suspend fun clearEncryptedPin() {
        authDiskSource.storeEncryptedPin(userId = userId, encryptedPin = null)
    }

    override suspend fun setPinLength(value: UInt) {
        writer.write {
            authDiskSource.storePinLength(userId = userId, pinLength = value.toInt())
        }
    }

    override suspend fun getPinLength(): UInt? =
        authDiskSource.getPinLength(userId = userId)?.toUInt()

    override suspend fun clearPinLength() {
        authDiskSource.storePinLength(userId = userId, pinLength = null)
    }

    override suspend fun setV2UpgradeToken(value: V2UpgradeToken) {
        writer.write {
            authDiskSource.storeV2UpgradeToken(
                userId = userId,
                v2UpgradeToken = value.toV2UpgradeTokenJson(),
            )
        }
    }

    override suspend fun getV2UpgradeToken(): V2UpgradeToken? =
        authDiskSource
            .getV2UpgradeToken(userId = userId)
            ?.takeUnless { authDiskSource.requiresV2AccountKeys(userId = userId) }
            ?.toV2UpgradeToken()

    override suspend fun clearV2UpgradeToken() {
        authDiskSource.storeV2UpgradeToken(userId = userId, v2UpgradeToken = null)
    }

    override suspend fun setAccountCryptographicState(value: WrappedAccountCryptographicState) {
        if (value !is WrappedAccountCryptographicState.V2 &&
            authDiskSource.requiresV2AccountKeys(userId = userId)
        ) {
            return
        }
        writer.write {
            authDiskSource.storeAccountCryptographicState(
                userId = userId,
                accountCryptographicState = value,
            )
        }
    }

    override suspend fun getAccountCryptographicState(): WrappedAccountCryptographicState? =
        authDiskSource.getAccountCryptographicState(userId = userId)

    override suspend fun clearAccountCryptographicState() {
        authDiskSource.storeAccountCryptographicState(
            userId = userId,
            accountCryptographicState = null,
        )
    }

    override suspend fun setMasterpasswordUnlockData(value: MasterPasswordUnlockData) {
        writer.write {
            authDiskSource.userState = authDiskSource.userState?.updateMasterPasswordUnlock(
                userId = userId,
                masterPasswordUnlock = value,
            )
        }
    }

    override suspend fun getMasterpasswordUnlockData(): MasterPasswordUnlockData? =
        authDiskSource
            .userState
            ?.accounts[userId]
            ?.profile
            ?.userDecryptionOptions
            ?.masterPasswordUnlock
            ?.toSdkMasterPasswordUnlock()

    override suspend fun clearMasterpasswordUnlockData() {
        writer.write {
            authDiskSource.userState = authDiskSource.userState?.updateMasterPasswordUnlock(
                userId = userId,
                masterPasswordUnlock = null,
            )
        }
    }

    override suspend fun getKdfConfig(): Kdf? =
        authDiskSource.userState?.accounts[userId]?.profile?.toSdkParams()

    override suspend fun setKdfConfig(value: Kdf) {
        writer.write {
            authDiskSource.userState = authDiskSource.userState?.updateKdf(
                userId = userId,
                kdf = value.toKdfRequestModel(),
            )
        }
    }

    override suspend fun clearKdfConfig() {
        writer.write {
            authDiskSource.userState = authDiskSource.userState?.updateKdf(
                userId = userId,
                kdf = null,
            )
        }
    }

    override suspend fun setV2EncryptedMigrationsGracePeriodStart(value: Instant) {
        writer.write {
            authDiskSource.storeV2EncryptedMigrationsGracePeriodStart(
                userId = userId,
                gracePeriodStart = value,
            )
        }
    }

    override suspend fun getV2EncryptedMigrationsGracePeriodStart(): Instant? =
        authDiskSource.getV2EncryptedMigrationsGracePeriodStart(userId = userId)

    override suspend fun clearV2EncryptedMigrationsGracePeriodStart() {
        authDiskSource.storeV2EncryptedMigrationsGracePeriodStart(
            userId = userId,
            gracePeriodStart = null,
        )
    }

    override suspend fun getWebauthnPrfUnlockData(): WebAuthnPrfUnlockData? {
        // We do not support unlock with WebAuthn, so we can just return null
        return null
    }

    override suspend fun setWebauthnPrfUnlockData(value: WebAuthnPrfUnlockData) {
        // We do not support unlock with WebAuthn, so this is a no-op
    }

    override suspend fun clearWebauthnPrfUnlockData() {
        // We do not support unlock with WebAuthn, so this is a no-op
    }
}
