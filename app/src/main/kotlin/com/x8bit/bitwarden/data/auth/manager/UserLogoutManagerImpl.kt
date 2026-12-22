package com.x8bit.bitwarden.data.auth.manager

import androidx.annotation.StringRes
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.core.data.manager.toast.ToastManager
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.ui.platform.resource.BitwardenString
import com.x8bit.bitwarden.data.auth.datasource.disk.AuthDiskSource
import com.x8bit.bitwarden.data.auth.manager.model.LogoutEvent
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import com.x8bit.bitwarden.data.platform.datasource.disk.PushDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.SettingsDiskSource
import com.x8bit.bitwarden.data.platform.manager.CredentialExchangeRegistryManager
import com.x8bit.bitwarden.data.platform.manager.policy.UserNotificationPolicyManager
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.GeneratorDiskSource
import com.x8bit.bitwarden.data.tools.generator.datasource.disk.PasswordHistoryDiskSource
import com.x8bit.bitwarden.data.vault.datasource.disk.VaultDiskSource
import com.x8bit.bitwarden.data.vault.datasource.sdk.VaultSdkSource
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountPolicy
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager
import com.x8bit.bitwarden.ky.keyring.VaultKeyringLifecycleGate
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import timber.log.Timber

/**
 * Primary implementation of [UserLogoutManager].
 */
@Suppress("LongParameterList")
internal class UserLogoutManagerImpl(
    private val authDiskSource: AuthDiskSource,
    private val generatorDiskSource: GeneratorDiskSource,
    private val passwordHistoryDiskSource: PasswordHistoryDiskSource,
    private val pushDiskSource: PushDiskSource,
    private val settingsDiskSource: SettingsDiskSource,
    private val toastManager: ToastManager,
    private val vaultDiskSource: VaultDiskSource,
    private val vaultSdkSource: VaultSdkSource,
    private val credentialExchangeRegistryManager: CredentialExchangeRegistryManager,
    private val userNotificationPolicyManager: UserNotificationPolicyManager,
    dispatcherManager: DispatcherManager,
    private val vaultKeyringFlowManager: VaultKeyringFlowManager? = null,
    private val vaultKeyringAccountStore: VaultKeyringAccountStore? = null,
    private val vaultUserKeyStore: VaultUserKeyStore? = null,
    private val lifecycleGate: VaultKeyringLifecycleGate = VaultKeyringLifecycleGate(),
) : UserLogoutManager {
    private val unconfinedScope = CoroutineScope(dispatcherManager.unconfined)
    private val mainScope = CoroutineScope(dispatcherManager.main)
    private val ioScope = CoroutineScope(dispatcherManager.io)

    private val mutableLogoutEventFlow: MutableSharedFlow<LogoutEvent> =
        bufferedMutableSharedFlow()
    override val logoutEventFlow: SharedFlow<LogoutEvent> = mutableLogoutEventFlow.asSharedFlow()

    override fun logout(userId: String, reason: LogoutReason) {
        authDiskSource.userState ?: return
        Timber.d("logout reason=$reason")
        val isSecurityStamp = reason == LogoutReason.SecurityStamp
        if (isSecurityStamp) {
            showToast(message = BitwardenString.login_expired)
        }

        lifecycleGate.requestAccountInvalidation(userId)
        var ableToSwitchToNewAccount = false
        var deletionEpoch = 0L
        lifecycleGate.withGate {
            lifecycleGate.bumpAccountInvalidatedInsideGate(userId)
            ableToSwitchToNewAccount = switchUserIfAvailable(
                currentUserId = userId,
                isSecurityStamp = isSecurityStamp,
            )

            if (!ableToSwitchToNewAccount) {
                lifecycleGate.setActiveUserInsideGate(null)
                // Update the user information and log out.
                authDiskSource.userState = null
            }

            val hasKeyringEvidence = VaultKeyringAccountPolicy.hasAccountSpecificKeyringEvidence(
                userId = userId,
                authDiskSource = authDiskSource,
                vaultKeyringAccountStore = vaultKeyringAccountStore,
                vaultUserKeyStore = vaultUserKeyStore,
            )
            val wipedKind = if (hasKeyringEvidence) {
                vaultKeyringFlowManager?.wipeForTier1(userId) ?: true
            } else {
                true
            }
            deletionEpoch = clearAuthAndCryptoSynchronously(userId = userId)
            if (hasKeyringEvidence && !wipedKind) {
                // Re-assert durable provenance when kind removal failed so the account stays closed.
                authDiskSource.storeKeyringAccountProvenance(userId = userId, isKeyring = true)
            }
        }
        clearAuxiliaryDiskSources(userId = userId)
        if (!ableToSwitchToNewAccount) {
            // Unregister the application from CXP Export since there are no other accounts.
            ioScope.launch { credentialExchangeRegistryManager.unregister() }
        }
        launchAsyncVaultDataDeletion(userId = userId, deletionEpoch = deletionEpoch)
        mutableLogoutEventFlow.tryEmit(LogoutEvent(loggedOutUserId = userId))
    }

    override fun wipeTokensAndKeyringForTier2(userId: String, reason: LogoutReason) {
        Timber.d("wipeTokensAndKeyringForTier2 reason=$reason")
        lifecycleGate.requestAccountInvalidation(userId)
        lifecycleGate.withGate {
            lifecycleGate.bumpAccountInvalidatedInsideGate(userId)
            vaultKeyringFlowManager?.wipeForTier2(userId)
            vaultSdkSource.clearCrypto(userId = userId)
            authDiskSource.storeAccountTokens(userId = userId, accountTokens = null)
        }
        mutableLogoutEventFlow.tryEmit(LogoutEvent(loggedOutUserId = userId))
    }

    override fun softLogout(userId: String, reason: LogoutReason) {
        Timber.d("softLogout reason=$reason")
        val isSecurityStamp = reason == LogoutReason.SecurityStamp
        if (isSecurityStamp) {
            showToast(message = BitwardenString.login_expired)
        }

        // Save any data that will still need to be retained after otherwise clearing all data
        val vaultTimeoutInMinutes = settingsDiskSource.getVaultTimeoutInMinutes(userId = userId)
        val vaultTimeoutAction = settingsDiskSource.getVaultTimeoutAction(userId = userId)
        val encryptedPin = authDiskSource.getEncryptedPin(userId = userId)
        val pinLength = authDiskSource.getPinLength(userId = userId)
        val pinProtectedUserKey = authDiskSource.getPinProtectedUserKey(userId = userId)
        val ephemeralPinProtectedUserKeyEnvelope = authDiskSource
            .getEphemeralPinProtectedUserKeyEnvelope(userId = userId)
        val persistentPinProtectedUserKeyEnvelope = authDiskSource
            .getPersistentPinProtectedUserKeyEnvelope(userId = userId)
        val shouldClearOnSoftLogout = userNotificationPolicyManager
            .shouldClearOnSoftLogout(userId = userId)
        val vaultPolicyBannerDismissedDate = settingsDiskSource
            .getVaultPolicyBannerDismissedDate(userId = userId)
        val shouldShowPlanBadge = settingsDiskSource.getShouldShowPlanBadge(userId = userId)

        lifecycleGate.requestAccountInvalidation(userId)
        var hasKeyringEvidence = false
        var deletionEpoch = 0L
        lifecycleGate.withGate {
            lifecycleGate.bumpAccountInvalidatedInsideGate(userId)
            hasKeyringEvidence = VaultKeyringAccountPolicy.hasAccountSpecificKeyringEvidence(
                userId = userId,
                authDiskSource = authDiskSource,
                vaultKeyringAccountStore = vaultKeyringAccountStore,
                vaultUserKeyStore = vaultUserKeyStore,
            )
            val hadKeyringProvenance = authDiskSource.hasKeyringAccountProvenance(userId = userId)

            if (hasKeyringEvidence) {
                vaultKeyringFlowManager?.wipeForTier2(userId)
            }
            deletionEpoch = clearAuthAndCryptoSynchronously(userId = userId)
            if (hadKeyringProvenance) {
                authDiskSource.storeKeyringAccountProvenance(userId = userId, isKeyring = true)
            }
        }
        clearAuxiliaryDiskSources(userId = userId)
        launchAsyncVaultDataDeletion(userId = userId, deletionEpoch = deletionEpoch)
        mutableLogoutEventFlow.tryEmit(LogoutEvent(loggedOutUserId = userId))

        // Restore data that is still required
        settingsDiskSource.apply {
            storeVaultTimeoutInMinutes(
                userId = userId,
                vaultTimeoutInMinutes = vaultTimeoutInMinutes,
            )
            storeVaultTimeoutAction(userId = userId, vaultTimeoutAction = vaultTimeoutAction)
            storeShouldShowPlanBadge(userId = userId, shouldShow = shouldShowPlanBadge)
            if (!shouldClearOnSoftLogout) {
                // We make sure the data is preserved if it should not be cleared.
                storeVaultPolicyBannerDismissedDate(
                    userId = userId,
                    dismissalRevisionDate = vaultPolicyBannerDismissedDate,
                )
            }
        }
        if (!hasKeyringEvidence) {
            authDiskSource.apply {
                storeEncryptedPin(userId = userId, encryptedPin = encryptedPin)
                storePinLength(userId = userId, pinLength = pinLength)
                storePinProtectedUserKey(userId = userId, pinProtectedUserKey = pinProtectedUserKey)
                storeEphemeralPinProtectedUserKeyEnvelope(
                    userId = userId,
                    pinProtectedUserKeyEnvelope = ephemeralPinProtectedUserKeyEnvelope,
                )
                storePersistentPinProtectedUserKeyEnvelope(
                    userId = userId,
                    pinProtectedUserKeyEnvelope = persistentPinProtectedUserKeyEnvelope,
                )
            }
        }
    }

    private fun clearAuthAndCryptoSynchronously(userId: String): Long {
        val deletionEpoch = vaultKeyringAccountStore?.currentRegistrationEpoch(userId) ?: 0L
        vaultSdkSource.clearCrypto(userId = userId)
        authDiskSource.clearData(userId = userId)
        return deletionEpoch
    }

    private fun clearAuxiliaryDiskSources(userId: String) {
        generatorDiskSource.clearData(userId = userId)
        pushDiskSource.clearData(userId = userId)
        settingsDiskSource.clearData(userId = userId)
    }

    private fun launchAsyncVaultDataDeletion(userId: String, deletionEpoch: Long) {
        unconfinedScope.launch {
            val store = vaultKeyringAccountStore
            if (store != null) {
                store.withAccountCreationLock {
                    if (store.currentRegistrationEpoch(userId) == deletionEpoch) {
                        passwordHistoryDiskSource.clearPasswordHistories(userId = userId)
                        vaultDiskSource.deleteVaultData(userId = userId)
                    }
                }
            } else {
                passwordHistoryDiskSource.clearPasswordHistories(userId = userId)
                vaultDiskSource.deleteVaultData(userId = userId)
            }
        }
    }

    private fun showToast(@StringRes message: Int) {
        mainScope.launch { toastManager.show(messageId = message) }
    }

    private fun switchUserIfAvailable(
        currentUserId: String,
        isSecurityStamp: Boolean,
    ): Boolean {
        val currentUserState = authDiskSource.userState ?: return false

        val currentAccountsMap = currentUserState.accounts

        // Remove the active user from the accounts map
        val updatedAccounts = currentAccountsMap.filterKeys { it != currentUserId }

        // Check if there is a new active user
        return if (updatedAccounts.isNotEmpty()) {
            if (currentUserId == currentUserState.activeUserId && !isSecurityStamp) {
                showToast(message = BitwardenString.account_switched_automatically)
            }

            // If we logged out a non-active user, we want to leave the active user unchanged.
            // If we logged out the active user, we want to set the active user to the first one
            // in the list.
            val updatedActiveUserId = currentUserState
                .activeUserId
                .takeUnless { it == currentUserId }
                ?: updatedAccounts.entries.first().key

            // Update the gate's owned active user before writing userState so the switch observer
            // recognizes this direct transition without invalidating the remaining active account.
            lifecycleGate.setActiveUserInsideGate(updatedActiveUserId)
            // Update the user information and emit an updated token
            authDiskSource.userState = currentUserState.copy(
                activeUserId = updatedActiveUserId,
                accounts = updatedAccounts,
            )
            true
        } else {
            false
        }
    }
}
