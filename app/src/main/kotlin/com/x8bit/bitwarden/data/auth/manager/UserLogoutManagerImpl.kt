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
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore.AccessPause
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager
import com.x8bit.bitwarden.ky.keyring.VaultKeyringLifecycleGate
import com.x8bit.bitwarden.ky.keyring.VaultKeyringUuid
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import timber.log.Timber

// Android cuts a toast after two lines, so these stay short.
private const val SIGN_OUT_INCOMPLETE_MESSAGE: String =
    "Some data couldn't be deleted yet. The app tries again at its next start."

private const val SIGN_OUT_NOT_STARTED_MESSAGE: String =
    "You're still signed in: the phone couldn't save the sign-out. Free up storage."

/**
 * Off until the server has a code of its own for sessions that somebody ended by hand, which now
 * look like a removed account.
 *
 * Before it is switched on: `CachedAccountFiles` must leave files alone that another account is
 * using at that moment, such as an attachment, a photo or a file on its way into a Send.
 */
private const val IS_ENDED_ACCOUNT_ERASED: Boolean = false

/**
 * Primary implementation of [UserLogoutManager].
 */
@Suppress("LongParameterList", "TooManyFunctions")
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
    private val lifecycleGate: VaultKeyringLifecycleGate,
    override val isEndedAccountErased: Boolean = IS_ENDED_ACCOUNT_ERASED,
    private val scheduleDeletion: (isNew: Boolean) -> Unit = {},
    private val deleteEndedAccountData: suspend (userId: String) -> Boolean = { true },
) : UserLogoutManager {
    private val unconfinedScope = CoroutineScope(dispatcherManager.unconfined)
    private val mainScope = CoroutineScope(dispatcherManager.main)
    private val ioScope = CoroutineScope(dispatcherManager.io)

    private val mutableLogoutEventFlow: MutableSharedFlow<LogoutEvent> =
        bufferedMutableSharedFlow()
    override val logoutEventFlow: SharedFlow<LogoutEvent> = mutableLogoutEventFlow.asSharedFlow()

    init {
        // The app may have stopped between the record of an end and the job that finishes it.
        val hasEndedAccount = vaultKeyringAccountStore
            ?.run { pendingSignOuts().any { isEnded(it) } } == true
        if (hasEndedAccount) scheduleDeletionSafely(isNew = false)
        // Finish sign-outs that failed or were interrupted before the last restart.
        resumePendingSignOuts()
    }

    override fun resumePendingSignOuts() {
        vaultKeyringAccountStore?.pendingSignOuts()?.forEach { signOut(it, isResumed = true) }
    }

    /**
     * Whether a recorded sign-out of [userId] may delete now. Call this inside the gate: a new
     * sign-in may have begun since the record was read, and owns the data then.
     */
    private fun mayResumeSignOut(userId: String): Boolean {
        val store = vaultKeyringAccountStore ?: return false
        if (!store.isSignOutPending(userId) || store.isOrdinaryLoginInProgress(userId)) return false
        if (hasKeyringEvidence(userId = userId)) return true
        // Signed in without keyring evidence: a new, ordinary account.
        store.dropSignOut(userId)
        return false
    }

    override fun logout(userId: String, reason: LogoutReason) {
        if (authDiskSource.userState == null &&
            vaultKeyringAccountStore?.isSignOutPending(userId) != true
        ) {
            return
        }
        Timber.d("logout reason=$reason")
        val isSecurityStamp = reason == LogoutReason.SecurityStamp
        if (isSecurityStamp) {
            showToast(message = BitwardenString.login_expired)
        }
        val isDeletion = reason is LogoutReason.Click || reason is LogoutReason.AccountDelete
        if (!isDeletion && hasKeyringEvidence(userId = userId)) {
            pauseKeyringAccount(userId = userId, reason = reason)
            return
        }
        signOut(userId = userId, isSecurityStamp = isSecurityStamp)
    }

    /**
     * Signs [userId] out and deletes its data. [isResumed] means that this only finishes what is
     * recorded already, and does nothing if a new sign-in has taken over.
     */
    @Suppress("LongMethod")
    private fun signOut(
        userId: String,
        isSecurityStamp: Boolean = false,
        isResumed: Boolean = false,
    ) {
        val isKeyring = isResumed || hasKeyringEvidence(userId = userId)
        if (!isResumed) lifecycleGate.requestAccountInvalidation(userId)
        var ableToSwitchToNewAccount = false
        var deletionEpoch = 0L
        val hasStarted = lifecycleGate.withGate {
            if (isResumed && !mayResumeSignOut(userId = userId)) return@withGate false
            lifecycleGate.bumpAccountInvalidatedInsideGate(userId)
            // Nothing is deleted before the sign-out is on disk, or a restart could not finish it.
            if (isKeyring && vaultKeyringAccountStore?.isSignOutPending(userId) == false &&
                !vaultKeyringAccountStore.recordSignOut(userId)
            ) {
                return@withGate false
            }
            // While the account, and with it the address, is still known.
            if (vaultKeyringAccountStore?.isEnded(userId) == true) {
                forgetRememberedEmail(userId = userId)
            }
            ableToSwitchToNewAccount = switchUserIfAvailable(
                currentUserId = userId,
                isSecurityStamp = isSecurityStamp,
            )

            if (!ableToSwitchToNewAccount) {
                lifecycleGate.setActiveUserInsideGate(null)
                // Update the user information and log out.
                authDiskSource.userState = null
            }

            val wipedKind = if (isKeyring) {
                vaultKeyringFlowManager?.wipeForTier1(userId) ?: true
            } else {
                true
            }
            deletionEpoch = clearAuthAndCryptoSynchronously(userId = userId)
            if (isKeyring && !wipedKind) {
                // Re-assert durable provenance when kind removal failed so the account stays closed.
                authDiskSource.storeKeyringAccountProvenance(userId = userId, isKeyring = true)
            }
            true
        }
        if (!hasStarted) {
            if (isResumed) return
            Timber.w("Keyring sign-out could not be recorded")
            mainScope.launch { toastManager.show(message = SIGN_OUT_NOT_STARTED_MESSAGE) }
            return
        }
        clearAuxiliaryDiskSources(userId = userId)
        if (!ableToSwitchToNewAccount) {
            // Unregister the application from CXP Export since there are no other accounts.
            ioScope.launch { credentialExchangeRegistryManager.unregister() }
        }
        if (isKeyring && vaultKeyringAccountStore != null) {
            launchKeyringSignOutCompletion(userId = userId, store = vaultKeyringAccountStore)
        } else {
            launchAsyncVaultDataDeletion(userId = userId, deletionEpoch = deletionEpoch)
        }
        mutableLogoutEventFlow.tryEmit(LogoutEvent(loggedOutUserId = userId))
    }

    override fun pauseKeyringAccount(userId: String, reason: LogoutReason) {
        Timber.d("pauseKeyringAccount reason=$reason")
        val store = vaultKeyringAccountStore
        val isSuspension = reason is LogoutReason.OrganizationSuspended
        val pause = if (isSuspension) AccessPause.SUSPENDED else AccessPause.REFUSED
        // The hourly check hears the same answer again. That must not end a sign-in under way. A
        // refusal already asks for a new sign-in, so a suspension adds nothing to it.
        val current = store?.accessPause(userId)
        if (current == pause || current == AccessPause.REFUSED) return
        lifecycleGate.requestAccountInvalidation(userId)
        lifecycleGate.withGate {
            lifecycleGate.bumpAccountInvalidatedInsideGate(userId)
            val isStored = if (isSuspension) {
                store?.recordSuspension(userId)
            } else {
                store?.recordRefusal(userId)
            }
            if (isStored == false) Timber.w("The pause could not be stored")
            vaultSdkSource.clearCrypto(userId = userId)
        }
        mutableLogoutEventFlow.tryEmit(LogoutEvent(loggedOutUserId = userId))
    }

    override fun endKeyringAccount(userId: String, isSameSession: () -> Boolean) {
        val isRecorded = lifecycleGate.withGate {
            val store = vaultKeyringAccountStore
            if (!isSameSession()) {
                false
            } else if (isEndedAccountErased &&
                store?.recordSignOut(userId, isEnded = true) == true
            ) {
                true
            } else {
                pauseKeyringAccount(userId = userId, reason = LogoutReason.AccountEnded)
                false
            }
        }
        if (!isRecorded) return
        // Outside the gate: this waits for the disk, the Keystore and other locks.
        scheduleDeletionSafely(isNew = true)
        signOut(userId = userId, isResumed = true)
    }

    /**
     * Has Android finish the deletion if it stops the app before that. The deletion itself never
     * depends on it, and the next start of the app schedules it again.
     */
    @Suppress("TooGenericExceptionCaught")
    private fun scheduleDeletionSafely(isNew: Boolean) {
        try {
            scheduleDeletion(isNew)
        } catch (e: Exception) {
            Timber.w(e, "The deletion of an ended account could not be scheduled")
        }
    }

    /** Clears the address the sign-in screen offers, unless another account here has it too. */
    private fun forgetRememberedEmail(userId: String) {
        val accounts = authDiskSource.userState?.accounts.orEmpty()
        val email = accounts[userId]?.profile?.email ?: return
        val isShared = accounts.any { (id, account) ->
            id != userId && account.profile.email.equals(email, ignoreCase = true)
        }
        if (!isShared && email.equals(authDiskSource.rememberedEmailAddress, ignoreCase = true)) {
            authDiskSource.rememberedEmailAddress = null
        }
    }

    override fun softLogout(userId: String, reason: LogoutReason) {
        Timber.d("softLogout reason=$reason")
        val isSecurityStamp = reason == LogoutReason.SecurityStamp
        if (isSecurityStamp) {
            showToast(message = BitwardenString.login_expired)
        }
        if (reason != LogoutReason.Timeout && hasKeyringEvidence(userId = userId)) {
            pauseKeyringAccount(userId = userId, reason = reason)
            return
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
        var isKeyring = false
        var deletionEpoch = 0L
        lifecycleGate.withGate {
            lifecycleGate.bumpAccountInvalidatedInsideGate(userId)
            isKeyring = hasKeyringEvidence(userId = userId)
            val hadKeyringProvenance = authDiskSource.hasKeyringAccountProvenance(userId = userId)

            if (isKeyring) {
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
        if (!isKeyring) {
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

    private fun hasKeyringEvidence(userId: String): Boolean =
        (vaultKeyringAccountStore?.isSignOutPending(userId) == true && !isSignedIn(userId)) ||
            VaultKeyringAccountPolicy.hasAccountSpecificKeyringEvidence(
                userId = userId,
                authDiskSource = authDiskSource,
                vaultKeyringAccountStore = vaultKeyringAccountStore,
                vaultUserKeyStore = vaultUserKeyStore,
            )

    private fun isSignedIn(userId: String): Boolean =
        authDiskSource.userState?.accounts?.keys.orEmpty().any {
            VaultKeyringUuid.equalsCanonical(it, userId)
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

    /**
     * Deletes the remaining local data of a signed-out keyring account and verifies that it is
     * gone. Until then the sign-out stays recorded, the user is told, and the next start retries.
     */
    @Suppress("TooGenericExceptionCaught")
    private fun launchKeyringSignOutCompletion(userId: String, store: VaultKeyringAccountStore) {
        unconfinedScope.launch {
            store.withAccountCreationLock {
                // A new sign-in to the same account has taken over its data.
                if (!store.isSignOutPending(userId) ||
                    store.isOrdinaryLoginInProgress(userId) ||
                    isSignedIn(userId)
                ) {
                    return@withAccountCreationLock
                }
                val isWiped = try {
                    // The account and its tokens were only removed in memory until this returns.
                    vaultKeyringFlowManager?.wipeRemainingAccountData(userId) == true &&
                        authDiskSource.verifySignedOutOnDisk(userId = userId) &&
                        (!store.isEnded(userId) || deleteEndedAccountData(userId))
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Timber.w(e, "Keyring sign-out could not delete all local data")
                    false
                }
                if (isWiped) {
                    store.finishSignOut(userId)
                } else if (store.isEnded(userId)) {
                    // It has a notice of its own.
                    store.reportUnfinishedSignOut()
                } else {
                    mainScope.launch { toastManager.show(message = SIGN_OUT_INCOMPLETE_MESSAGE) }
                }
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
