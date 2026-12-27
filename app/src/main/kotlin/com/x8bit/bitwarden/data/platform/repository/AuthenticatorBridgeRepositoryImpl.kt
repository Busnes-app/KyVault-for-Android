package com.x8bit.bitwarden.data.platform.repository

import com.bitwarden.authenticatorbridge.model.SharedAccountData
import com.bitwarden.core.InitOrgCryptoRequest
import com.bitwarden.core.InitUserCryptoMethod
import com.bitwarden.core.InitUserCryptoRequest
import com.bitwarden.core.WrappedAccountCryptographicState
import com.bitwarden.core.data.repository.error.MissingPropertyException
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.core.data.util.flatMap
import com.bitwarden.data.repository.util.toEnvironmentUrlsOrDefault
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.repository.util.toSdkParams
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.ScopedVaultSdkSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.model.InitializeCryptoResult
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockResult
import com.x8bit.bitwarden.data.vault.repository.util.toEncryptedSdkCipher
import com.x8bit.bitwarden.data.vault.repository.util.toV2UpgradeToken
import com.x8bit.bitwarden.data.vault.repository.util.toVaultUnlockResult
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringLifecycleGate
import com.x8bit.bitwarden.ky.keyring.requiresV2AccountKeys

/**
 * Default implementation of [AuthenticatorBridgeRepository].
 */
class AuthenticatorBridgeRepositoryImpl(
    private val authDiskSource: AuthDiskSource,
    private val vaultDiskSource: VaultDiskSource,
    private val scopedVaultSdkSource: ScopedVaultSdkSource,
    private val vaultKeyringAccountStore: VaultKeyringAccountStore? = null,
    private val lifecycleGate: VaultKeyringLifecycleGate,
) : AuthenticatorBridgeRepository {

    override val authenticatorSyncSymmetricKey: ByteArray?
        get() {
            val doAnyAccountsHaveAuthenticatorSyncEnabled = authDiskSource
                .userState
                ?.accounts
                ?.keys
                ?.any { userId ->
                    // Authenticator sync is enabled if any accounts have an authenticator
                    // sync key stored:
                    authDiskSource.getAuthenticatorSyncUnlockKey(userId = userId) != null
                }
                ?: false
            return if (doAnyAccountsHaveAuthenticatorSyncEnabled) {
                authDiskSource.authenticatorSyncSymmetricKey
            } else {
                null
            }
        }

    @Suppress("LongMethod")
    override suspend fun getSharedAccounts(): SharedAccountData {
        return authDiskSource
            .userState
            ?.accounts
            .orEmpty()
            .mapNotNull { (userId, account) ->
                // Share nothing from an account whose access is paused.
                if (isAccessPaused(userId)) return@mapNotNull null
                // Grab the user's authenticator sync unlock key. If it is null,
                // the user has not enabled authenticator sync and we skip the account.
                val decryptedUserKey = authDiskSource.getAuthenticatorSyncUnlockKey(userId)
                    ?: return@mapNotNull null
                val vaultUnlockResult = unlockClient(
                    userId = userId,
                    account = account,
                    decryptedUserKey = decryptedUserKey,
                )
                when (vaultUnlockResult) {
                    is VaultUnlockResult.AuthenticationError,
                    is VaultUnlockResult.BiometricDecodingError,
                    is VaultUnlockResult.BiometricKeystoreAuthorizationError,
                    is VaultUnlockResult.GenericError,
                    is VaultUnlockResult.InvalidStateError,
                        -> {
                        // Not being able to unlock the user's vault with the
                        // decrypted unlock key is an unexpected case, but if it does
                        // happen we omit the account from list of shared accounts
                        // and remove that user's authenticator sync unlock key.
                        // This gives the user a way to potentially re-enable syncing
                        // (going to Account Security and re-enabling the toggle)
                        authDiskSource.storeAuthenticatorSyncUnlockKey(
                            userId = userId,
                            authenticatorSyncUnlockKey = null,
                        )
                        // Destroy our stand-alone instance of the vault.
                        scopedVaultSdkSource.clearCrypto(userId = userId)
                        return@mapNotNull null
                    }
                    // Proceed
                    VaultUnlockResult.Success -> Unit
                }

                // Vault is unlocked, query vault disk source for totp logins:
                val cipherData = vaultDiskSource
                    .getLoginCiphers(userId = userId)
                    // Filter out any deleted and archived ciphers.
                    .filter { it.deletedDate == null && it.archivedDate == null }
                    .mapNotNull {
                        scopedVaultSdkSource
                            .decryptCipher(userId = userId, cipher = it.toEncryptedSdkCipher())
                            .getOrNull()
                            ?.let { decryptedCipher ->
                                val cipherId = decryptedCipher.id ?: return@let null
                                val cipherName = decryptedCipher.name
                                val username = decryptedCipher.login?.username
                                decryptedCipher.login?.totp?.let { rawTotp ->
                                    SharedAccountData.CipherData(
                                        uri = rawTotp,
                                        id = cipherId,
                                        name = cipherName,
                                        username = username,
                                        isFavorite = decryptedCipher.favorite,
                                    )
                                }
                            }
                    }

                // Lock and destroy our stand-alone instance of the vault:
                scopedVaultSdkSource.clearCrypto(userId = userId)

                SharedAccountData.Account(
                    userId = userId,
                    name = account.profile.name,
                    email = account.profile.email,
                    environmentLabel = account
                        .settings
                        .environmentUrlData
                        .toEnvironmentUrlsOrDefault()
                        .label,
                    cipherData = cipherData,
                )
            }
            .let { accounts ->
                // Access may have ended, or the account may be gone, since its codes were read.
                lifecycleGate.withGate {
                    val signedInUserIds = authDiskSource.userState?.accounts?.keys.orEmpty()
                    accounts.filter { it.userId in signedInUserIds && !isAccessPaused(it.userId) }
                }
            }
            .let(::SharedAccountData)
    }

    private fun isAccessPaused(userId: String): Boolean {
        val store = vaultKeyringAccountStore ?: return false
        val isRecordMissing = authDiskSource.hasKeyringAccountProvenance(userId) &&
            !store.hasValidKindRecord(userId)
        return isRecordMissing || store.accessPause(userId) != null
    }

    private suspend fun unlockClient(
        userId: String,
        account: AccountJson,
        decryptedUserKey: String,
    ): VaultUnlockResult {
        val accountCryptographicState = authDiskSource
            .getAccountCryptographicState(userId = userId)
            ?: return VaultUnlockResult.InvalidStateError(
                error = MissingPropertyException("Account Cryptographic State"),
            )
        val requiresV2 = authDiskSource.requiresV2AccountKeys(userId = userId)
        if (requiresV2 && accountCryptographicState !is WrappedAccountCryptographicState.V2) {
            return VaultUnlockResult.InvalidStateError(
                error = IllegalStateException(
                    "This account only opens with complete V2 account keys.",
                ),
            )
        }

        return scopedVaultSdkSource
            .initializeCrypto(
                userId = userId,
                request = InitUserCryptoRequest(
                    accountCryptographicState = accountCryptographicState,
                    userId = userId,
                    kdfParams = account.profile.toSdkParams(),
                    email = account.profile.email,
                    method = InitUserCryptoMethod.DecryptedKey(
                        decryptedUserKey = decryptedUserKey,
                    ),
                    upgradeToken = authDiskSource
                        .getV2UpgradeToken(userId = userId)
                        ?.takeUnless { requiresV2 }
                        ?.toV2UpgradeToken(),
                ),
            )
            .flatMap { result ->
                // Initialize the SDK for organizations if necessary
                val organizationKeys = authDiskSource.getOrganizationKeys(userId = userId)
                if (organizationKeys != null && result is InitializeCryptoResult.Success) {
                    scopedVaultSdkSource.initializeOrganizationCrypto(
                        userId = userId,
                        request = InitOrgCryptoRequest(organizationKeys = organizationKeys),
                    )
                } else {
                    result.asSuccess()
                }
            }
            .fold(
                onFailure = { VaultUnlockResult.GenericError(error = it) },
                onSuccess = { it.toVaultUnlockResult() },
            )
    }
}
