package com.x8bit.bitwarden.ui.auth.feature.vaultunlock

import android.os.Parcelable
import androidx.compose.ui.graphics.Color
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.viewModelScope
import com.bitwarden.core.data.manager.dispatcher.DispatcherManager
import com.bitwarden.ui.platform.base.BaseViewModel
import com.bitwarden.ui.platform.base.DeferredBackgroundEvent
import com.bitwarden.ui.platform.base.util.hexToColor
import com.bitwarden.ui.platform.components.account.model.AccountSummary
import com.bitwarden.ui.platform.components.account.util.initials
import com.bitwarden.ui.platform.resource.BitwardenString
import com.bitwarden.ui.util.Text
import com.bitwarden.ui.util.asText
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import com.x8bit.bitwarden.data.auth.repository.model.UserState
import com.x8bit.bitwarden.data.auth.repository.model.VaultUnlockType
import com.x8bit.bitwarden.data.credentials.manager.BitwardenCredentialManager
import com.x8bit.bitwarden.data.credentials.model.CreateCredentialRequest
import com.x8bit.bitwarden.data.credentials.model.Fido2CredentialAssertionRequest
import com.x8bit.bitwarden.data.credentials.model.GetCredentialsRequest
import com.x8bit.bitwarden.data.platform.manager.AppResumeManager
import com.x8bit.bitwarden.data.platform.manager.SpecialCircumstanceManager
import com.x8bit.bitwarden.data.platform.manager.model.SpecialCircumstance
import com.x8bit.bitwarden.data.platform.manager.util.toCreateCredentialRequestOrNull
import com.x8bit.bitwarden.data.platform.manager.util.toFido2AssertionRequestOrNull
import com.x8bit.bitwarden.data.platform.manager.util.toGetCredentialsRequestOrNull
import com.x8bit.bitwarden.data.platform.util.userFriendlyMessage
import com.x8bit.bitwarden.data.vault.manager.VaultLockManager
import com.x8bit.bitwarden.data.vault.repository.VaultRepository
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockResult
import com.x8bit.bitwarden.ky.keyring.VaultAppLinksPreflight
import com.x8bit.bitwarden.ky.keyring.VaultAppLinksPreflightClient
import com.x8bit.bitwarden.ky.keyring.VaultBrowserSelection
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringSignInCoordinator
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyStore
import com.x8bit.bitwarden.ui.auth.feature.auth.AuthGraph
import com.x8bit.bitwarden.ui.auth.feature.keyring.KeyringBrowserChoice
import com.x8bit.bitwarden.ui.auth.feature.keyring.KeyringBrowserInstallChoice
import com.x8bit.bitwarden.ui.auth.feature.keyring.KeyringSignInDialog
import com.x8bit.bitwarden.ui.auth.feature.vaultunlock.model.UnlockType
import com.x8bit.bitwarden.ui.auth.feature.vaultunlock.util.emptyInputDialogMessage
import com.x8bit.bitwarden.ui.auth.feature.vaultunlock.util.unlockScreenErrorMessage
import com.x8bit.bitwarden.ui.vault.feature.vault.util.toAccountSummaries
import com.x8bit.bitwarden.ui.vault.feature.vault.util.toAccountSummary
import com.x8bit.bitwarden.ui.vault.feature.vault.util.toActiveAccountSummary
import dagger.assisted.Assisted
import dagger.assisted.AssistedFactory
import dagger.assisted.AssistedInject
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.collections.immutable.ImmutableList
import kotlinx.collections.immutable.toImmutableList
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.parcelize.IgnoredOnParcel
import kotlinx.parcelize.Parcelize
import javax.crypto.Cipher

private const val KEY_STATE = "state"
private const val KEYSTORE_AUTH_FAILURES_BEFORE_CLEAR = 2

/**
 * Manages application state for the initial vault unlock screen.
 */
@Suppress("TooManyFunctions", "LongParameterList")
@HiltViewModel(assistedFactory = VaultUnlockViewModel.Factory::class)
class VaultUnlockViewModel @AssistedInject constructor(
    @Assisted route: AuthGraph.VaultUnlockRoute,
    private val authRepository: AuthRepository,
    private val vaultRepo: VaultRepository,
    private val specialCircumstanceManager: SpecialCircumstanceManager,
    private val bitwardenCredentialManager: BitwardenCredentialManager,
    private val appResumeManager: AppResumeManager,
    private val vaultLockManager: VaultLockManager,
    private val vaultUserKeyStore: VaultUserKeyStore,
    private val vaultKeyringAccountStore: VaultKeyringAccountStore,
    private val vaultKeyringSignInCoordinator: VaultKeyringSignInCoordinator,
    private val vaultAppLinksPreflightClient: VaultAppLinksPreflightClient,
    private val dispatcherManager: DispatcherManager,
    savedStateHandle: SavedStateHandle,
) : BaseViewModel<VaultUnlockState, VaultUnlockEvent, VaultUnlockAction>(
    // We load the state from the savedStateHandle for testing purposes.
    initialState = savedStateHandle[KEY_STATE] ?: run {
        val userState = authRepository.userStateFlow.value
        val activeAccount = userState?.activeAccount ?: run {
            // We use this empty account to avoid a crash that can occur during a race condition.
            // The state-based navigation brought us here but the UserState has now been set to
            // null, we just need to wait here a short while longer and state-based navigation will
            // get us out of here.
            UserState.EMPTY_ACCOUNT
        }
        val accountSummaries = userState?.toAccountSummaries().orEmpty().toImmutableList()
        val activeAccountSummary = activeAccount.toAccountSummary(isActive = true)
        val vaultUnlockType = activeAccount.vaultUnlockType
        val hasNoMasterPassword = !activeAccount.hasMasterPassword
        if (!activeAccount.hasManualUnlockMechanism) {
            // There is no valid way to unlock this app.
            authRepository.logout(
                reason = LogoutReason.InvalidState(source = "VaultUnlockViewModel"),
            )
        }

        val isKeyringAccount = vaultKeyringAccountStore.isKeyringAccount(activeAccount.userId)
        val hasKeyringAnomaly = vaultKeyringSignInCoordinator.isKeyringAnomaly(activeAccount.userId)
        val keyringIssuer = if (isKeyringAccount && !hasKeyringAnomaly) {
            vaultKeyringAccountStore.getAccountKind(activeAccount.userId)?.issuer
        } else {
            null
        }
        val isHostedKeyring = vaultAppLinksPreflightClient.isHostedBrand &&
            (isKeyringAccount || hasKeyringAnomaly) &&
            (hasKeyringAnomaly ||
                vaultAppLinksPreflightClient.isHostedKrotriEnvironment(activeAccount.environment))
        val accessPause = vaultKeyringAccountStore.accessPause(activeAccount.userId)
        val specialCircumstance = specialCircumstanceManager.specialCircumstance
        val showAccountMenu =
            route.unlockType == UnlockType.STANDARD &&
                (specialCircumstance !is SpecialCircumstance.ProviderGetCredentials &&
                    specialCircumstance !is SpecialCircumstance.Fido2Assertion)
        VaultUnlockState(
            accountSummaries = accountSummaries,
            avatarColorString = activeAccountSummary.avatarColorHex,
            hideInput = (hasNoMasterPassword &&
                vaultUnlockType == VaultUnlockType.MASTER_PASSWORD) ||
                isKeyringAccount ||
                hasKeyringAnomaly,
            initials = activeAccountSummary.initials,
            email = activeAccountSummary.email,
            dialog = null,
            environmentUrl = activeAccount.environment.label,
            input = "",
            isBiometricEnabled = activeAccount.isBiometricsEnabled,
            isBiometricsValid = if (isKeyringAccount || hasKeyringAnomaly) {
                !hasKeyringAnomaly &&
                    accessPause == null &&
                    keyringIssuer != null &&
                    vaultUserKeyStore.hasCachedKeyFor(
                        vaultUserUuid = activeAccount.userId,
                        issuer = keyringIssuer,
                    )
            } else {
                authRepository.isBiometricIntegrityValid(activeAccount.userId)
            },
            showAccountMenu = showAccountMenu,
            showBiometricInvalidatedMessage = false,
            vaultUnlockType = vaultUnlockType,
            userId = activeAccount.userId,
            getCredentialsRequest = specialCircumstance?.toGetCredentialsRequestOrNull(),
            fido2CredentialAssertionRequest = specialCircumstance?.toFido2AssertionRequestOrNull(),
            createCredentialRequest = specialCircumstance?.toCreateCredentialRequestOrNull(),
            hasMasterPassword = activeAccount.hasMasterPassword,
            isFromLockFlow = vaultLockManager.isFromLockFlow,
            isKrotriUnlockAvailable = isHostedKeyring,
            isKeyringAccount = isKeyringAccount,
            hasKeyringAnomaly = hasKeyringAnomaly,
            accessPause = accessPause,
        )
    },
) {
    /**
     * Factory for creating a [VaultUnlockViewModel] for a specific [AuthGraph.VaultUnlockRoute].
     */
    @AssistedFactory
    interface Factory {
        /**
         * Creates a [VaultUnlockViewModel] for the given [route].
         */
        fun create(route: AuthGraph.VaultUnlockRoute): VaultUnlockViewModel
    }

    private data class PendingKeyringPrompt(
        val userId: String,
        val issuer: String,
        val accountGeneration: Long,
        val cacheRevision: Long,
    )

    /**
     * Incremented on every active-account switch (including A -> B -> A) so late biometric
     * callbacks and suspended SDK initializations cannot unlock or mutate the wrong session.
     */
    private var activeAccountGeneration: Long = 0L

    private var lastObservedActiveUserId: String? = state.userId

    /**
     * Tracks the `(userId, issuer, accountGeneration)` bound to an open keyring biometric prompt
     * so a late authentication callback after an account or issuer switch is cleanly ignored.
     */
    private var pendingKeyringPrompt: PendingKeyringPrompt? = null

    private var accessRetryJob: Job? = null

    init {
        authRepository
            .userStateFlow
            .onEach {
                sendAction(VaultUnlockAction.Internal.UserStateUpdateReceive(userState = it))
            }
            .launchIn(viewModelScope)

        vaultKeyringSignInCoordinator
            .stateFlow
            .map { VaultUnlockAction.Internal.KrotriSignInStateReceived(it) }
            .onEach(::sendAction)
            .launchIn(viewModelScope)

        promptForBiometricsIfAvailable()
        retryAccessAfterOutage()

        // only when navigating from vault to lock we should not display biometrics
        // subsequent views of the lock screen should display biometrics if available
        vaultLockManager.isFromLockFlow = false
        mutableStateFlow.update { it.copy(isFromLockFlow = false) }
    }

    override fun onCleared() {
        // TODO: This is required because there is an OS-level leak occurring that leaves the
        //   ViewModel in memory. We should remove this when that leak is fixed. (BIT-2287)
        mutableStateFlow.update { it.copy(input = "") }
        super.onCleared()
    }

    override fun handleAction(action: VaultUnlockAction) {
        when (action) {
            VaultUnlockAction.AddAccountClick -> handleAddAccountClick()
            VaultUnlockAction.DismissDialog -> handleDismissDialog()
            VaultUnlockAction.ConfirmLogoutClick -> handleConfirmLogoutClick()
            is VaultUnlockAction.InputChanged -> handleInputChanged(action)
            is VaultUnlockAction.LockAccountClick -> handleLockAccountClick(action)
            is VaultUnlockAction.LogoutAccountClick -> handleLogoutAccountClick(action)
            is VaultUnlockAction.SwitchAccountClick -> handleSwitchAccountClick(action)
            VaultUnlockAction.BiometricsLockOut -> handleBiometricsLockOut()
            VaultUnlockAction.BiometricsUnlockClick -> handleBiometricsUnlockClick()
            VaultUnlockAction.Resumed -> handleResumed()
            is VaultUnlockAction.BiometricsUnlockSuccess -> handleBiometricsUnlockSuccess(action)
            VaultUnlockAction.UnlockClick -> handleUnlockClick()
            VaultUnlockAction.KrotriUnlockClick -> {
                handleKrotriUnlockClick(isAnomalyRecovery = false)
            }
            VaultUnlockAction.RecoverKeyringAnomalyClick -> {
                handleKrotriUnlockClick(isAnomalyRecovery = true)
            }

            VaultUnlockAction.OpenAppLinksSettingsClick -> handleOpenAppLinksSettingsClick()
            is VaultUnlockAction.KrotriBrowserSelected -> handleKrotriBrowserSelected(action)
            is VaultUnlockAction.InstallBrowserClick -> handleInstallBrowserClick(action)
            VaultUnlockAction.CancelKrotriSignInClick -> handleCancelKrotriSignInClick()
            is VaultUnlockAction.Internal -> handleInternalAction(action)
            VaultUnlockAction.BiometricsNoLongerSupported -> {
                handleBiometricsNoLongerSupported()
            }

            VaultUnlockAction.DismissBiometricsNoLongerSupportedDialog -> {
                handleDismissBiometricsNoLongerSupportedDialog()
            }
        }
    }

    private fun handleBiometricsNoLongerSupported() {
        mutableStateFlow.update {
            it.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.BiometricsNoLongerSupported,
            )
        }
    }

    private fun handleDismissBiometricsNoLongerSupportedDialog() {
        mutableStateFlow.update {
            it.copy(dialog = null)
        }
        authRepository.logout(reason = LogoutReason.Biometrics.NoLongerSupported)
        authRepository.hasPendingAccountAddition = true
    }

    private fun handleAddAccountClick() {
        authRepository.hasPendingAccountAddition = true
    }

    private fun handleDismissDialog() {
        vaultKeyringSignInCoordinator.dismissError()
        mutableStateFlow.update { it.copy(dialog = null, keyringDialog = null) }
        when {
            state.getCredentialsRequest != null -> {
                sendEvent(
                    VaultUnlockEvent.GetCredentialsError(
                        BitwardenString
                            .credential_operation_failed_because_user_could_not_be_verified
                            .asText(),
                    ),
                )
            }

            state.fido2CredentialAssertionRequest != null -> {
                sendEvent(
                    VaultUnlockEvent.Fido2CredentialAssertionError(
                        BitwardenString.passkey_operation_failed_because_user_could_not_be_verified
                            .asText(),
                    ),
                )
            }

            else -> Unit
        }
    }

    private fun handleConfirmLogoutClick() {
        authRepository.logout(reason = LogoutReason.Click(source = "VaultUnlockViewModel"))
    }

    private fun handleInputChanged(action: VaultUnlockAction.InputChanged) {
        mutableStateFlow.update {
            it.copy(input = action.input)
        }
    }

    private fun handleLockAccountClick(action: VaultUnlockAction.LockAccountClick) {
        vaultRepo.lockVault(userId = action.accountSummary.userId, isUserInitiated = true)
    }

    private fun handleLogoutAccountClick(action: VaultUnlockAction.LogoutAccountClick) {
        authRepository.logout(
            userId = action.accountSummary.userId,
            reason = LogoutReason.Click(source = "VaultUnlockViewModel"),
        )
    }

    private fun handleSwitchAccountClick(action: VaultUnlockAction.SwitchAccountClick) {
        onActiveAccountChanged(newActiveUserId = action.accountSummary.userId)
        authRepository.switchAccount(userId = action.accountSummary.userId)
    }

    private fun handleBiometricsLockOut() {
        authRepository.logout(reason = LogoutReason.Biometrics.Lockout)
    }

    /** Access may have ended while this screen was open or out of sight. */
    private fun handleResumed() {
        if (vaultKeyringAccountStore.accessPause(state.userId) == state.accessPause) {
            retryAccessAfterOutage()
        } else {
            showCurrentAccess()
        }
    }

    private fun showCurrentAccess() {
        handleUserStateUpdateReceive(
            VaultUnlockAction.Internal.UserStateUpdateReceive(
                userState = authRepository.userStateFlow.value,
            ),
        )
    }

    private fun handleBiometricsUnlockClick() {
        if (vaultKeyringAccountStore.accessPause(state.userId) != null) {
            pendingKeyringPrompt = null
            showCurrentAccess()
            return
        }
        if (vaultKeyringAccountStore.isKeyringAccount(state.userId)) {
            val kind = vaultKeyringAccountStore.getAccountKind(state.userId)
            if (kind == null) {
                pendingKeyringPrompt = null
                mutableStateFlow.update {
                    it.copy(
                        isBiometricsValid = false,
                        showBiometricInvalidatedMessage = true,
                    )
                }
                return
            }
            when (
                val prepared = vaultUserKeyStore.prepareUnlock(
                    expectedVaultUserUuid = state.userId,
                    expectedIssuer = kind.issuer,
                )
            ) {
                is VaultUserKeyStore.PrepareResult.Ready -> {
                    pendingKeyringPrompt = PendingKeyringPrompt(
                        userId = state.userId,
                        issuer = kind.issuer,
                        accountGeneration = activeAccountGeneration,
                        cacheRevision = vaultUserKeyStore.changesFlow.value,
                    )
                    sendEvent(
                        event = VaultUnlockEvent.PromptForBiometrics(
                            cipher = prepared.cipher,
                            isDeviceCredentialAllowed = true,
                        ),
                    )
                }

                VaultUserKeyStore.PrepareResult.Unavailable -> {
                    pendingKeyringPrompt = null
                    mutableStateFlow.update {
                        it.copy(
                            dialog = VaultUnlockState.VaultUnlockDialog.Error(
                                title = BitwardenString.an_error_has_occurred.asText(),
                                message = BitwardenString.generic_error_message.asText(),
                            ),
                        )
                    }
                }

                VaultUserKeyStore.PrepareResult.DifferentAccount,
                VaultUserKeyStore.PrepareResult.NoDeviceLock,
                VaultUserKeyStore.PrepareResult.Invalidated,
                    -> {
                    pendingKeyringPrompt = null
                    // Spec §7.5 & Test A3: no cached unlock for this account (or cache wiped);
                    // prompt fresh Krotri Account unlock without regenerating the user key.
                    mutableStateFlow.update {
                        it.copy(
                            isBiometricsValid = false,
                            showBiometricInvalidatedMessage = true,
                        )
                    }
                }
            }
            return
        }
        val cipher = authRepository.getOrCreateCipher(state.userId)
        if (cipher != null) {
            pendingKeyringPrompt = null
            sendEvent(
                event = VaultUnlockEvent.PromptForBiometrics(
                    cipher = cipher,
                ),
            )
        } else {
            mutableStateFlow.update {
                it.copy(
                    isBiometricsValid = false,
                    showBiometricInvalidatedMessage = !authRepository
                        .isAccountBiometricIntegrityValid(state.userId),
                )
            }
        }
    }

    @Suppress("ReturnCount")
    private fun handleBiometricsUnlockSuccess(action: VaultUnlockAction.BiometricsUnlockSuccess) {
        val activeUserId = authRepository.activeUserId ?: return
        val expectedPrompt = pendingKeyringPrompt
        pendingKeyringPrompt = null
        if (vaultKeyringAccountStore.isKeyringAccount(activeUserId)) {
            val boundPrompt = expectedPrompt ?: return
            val boundScope = vaultKeyringAccountStore.getRecordScope(activeUserId) ?: return
            if (!isPromptStillCurrent(boundPrompt) || boundPrompt.issuer != boundScope.issuer) {
                // Active account, issuer, or generation changed while prompt was open; drop.
                return
            }
            mutableStateFlow.update { it.copy(dialog = VaultUnlockState.VaultUnlockDialog.Loading) }
            viewModelScope.launch {
                val vaultUnlockResult = when (
                    val decrypted = vaultUserKeyStore.finishUnlock(action.cipher, boundScope)
                ) {
                    is VaultUserKeyStore.DecryptResult.Success -> {
                        try {
                            if (!isPromptStillCurrent(boundPrompt)) {
                                clearStaleLoadingDialogIfMatchingUser(boundPrompt.userId)
                                return@launch
                            }
                            vaultRepo.unlockVaultWithKeyringKey(
                                verifiedKey = decrypted.verifiedKey,
                                isStillCurrent = { isPromptStillCurrent(boundPrompt) },
                            )
                        } finally {
                            decrypted.verifiedKey.wipe()
                        }
                    }

                    VaultUserKeyStore.DecryptResult.Invalidated -> {
                        VaultUnlockResult.BiometricDecodingError(error = null)
                    }

                    VaultUserKeyStore.DecryptResult.Unavailable -> {
                        VaultUnlockResult.GenericError(error = null)
                    }
                }
                if (!isPromptStillCurrent(boundPrompt)) {
                    if (vaultUnlockResult is VaultUnlockResult.Success) {
                        vaultRepo.lockVault(
                            userId = boundPrompt.userId,
                            isUserInitiated = false,
                        )
                    }
                    clearStaleLoadingDialogIfMatchingUser(boundPrompt.userId)
                    return@launch
                }
                sendAction(
                    VaultUnlockAction.Internal.ReceiveVaultUnlockResult(
                        userId = boundPrompt.userId,
                        vaultUnlockResult = vaultUnlockResult,
                        isBiometricLogin = true,
                    ),
                )
            }
            return
        }
        if (expectedPrompt != null) {
            // A keyring prompt completed after switching to a non-keyring account; ignore it.
            return
        }
        mutableStateFlow.update { it.copy(dialog = VaultUnlockState.VaultUnlockDialog.Loading) }
        viewModelScope.launch {
            val vaultUnlockResult = vaultRepo.unlockVaultWithBiometrics(cipher = action.cipher)
            sendAction(
                VaultUnlockAction.Internal.ReceiveVaultUnlockResult(
                    userId = activeUserId,
                    vaultUnlockResult = vaultUnlockResult,
                    isBiometricLogin = true,
                ),
            )
        }
    }

    private fun handleUnlockClick() {
        val activeUserId = authRepository.activeUserId ?: return
        if (vaultKeyringAccountStore.isKeyringAccount(activeUserId)) {
            return
        }

        if (state.input.isEmpty()) {
            mutableStateFlow.update {
                it.copy(
                    dialog = VaultUnlockState.VaultUnlockDialog.Error(
                        title = BitwardenString.an_error_has_occurred.asText(),
                        message = it.vaultUnlockType.emptyInputDialogMessage,
                    ),
                )
            }
            return
        }

        mutableStateFlow.update { it.copy(dialog = VaultUnlockState.VaultUnlockDialog.Loading) }
        viewModelScope.launch {
            val vaultUnlockResult = when (state.vaultUnlockType) {
                VaultUnlockType.MASTER_PASSWORD -> {
                    vaultRepo.unlockVaultWithMasterPassword(
                        state.input,
                    )
                }

                VaultUnlockType.PIN -> {
                    vaultRepo.unlockVaultWithPin(
                        state.input,
                    )
                }
            }
            sendAction(
                VaultUnlockAction.Internal.ReceiveVaultUnlockResult(
                    userId = activeUserId,
                    vaultUnlockResult = vaultUnlockResult,
                    isBiometricLogin = false,
                ),
            )
        }
    }

    private fun handleKrotriUnlockClick(isAnomalyRecovery: Boolean) {
        if (!state.isKrotriUnlockAvailable && !isAnomalyRecovery) return
        when (val status = vaultAppLinksPreflightClient.checkAppLinks()) {
            VaultAppLinksPreflight.AppLinkStatus.Verified -> {
                resolveBrowserAndStartKrotriUnlock(isAnomalyRecovery = isAnomalyRecovery)
            }

            VaultAppLinksPreflight.AppLinkStatus.LinkHandlingDisabled -> {
                mutableStateFlow.update {
                    it.copy(keyringDialog = KeyringSignInDialog.AppLinksDisabled)
                }
            }

            is VaultAppLinksPreflight.AppLinkStatus.DomainUnverified -> {
                mutableStateFlow.update {
                    it.copy(keyringDialog = KeyringSignInDialog.DomainUnverified(status.host))
                }
            }

            VaultAppLinksPreflight.AppLinkStatus.Unavailable -> {
                mutableStateFlow.update {
                    it.copy(
                        dialog = VaultUnlockState.VaultUnlockDialog.Error(
                            title = BitwardenString.an_error_has_occurred.asText(),
                            message = "Krotri sign-in is unavailable in this build.".asText(),
                        ),
                    )
                }
            }
        }
    }

    private fun resolveBrowserAndStartKrotriUnlock(isAnomalyRecovery: Boolean) {
        when (val selection = vaultAppLinksPreflightClient.resolvePinnedBrowserSelection()) {
            is VaultBrowserSelection.Direct -> {
                startKrotriUnlock(
                    browserPackage = selection.browser.packageName,
                    isAnomalyRecovery = isAnomalyRecovery,
                )
            }

            is VaultBrowserSelection.Picker -> {
                mutableStateFlow.update {
                    it.copy(
                        keyringDialog = KeyringSignInDialog.BrowserPicker(
                            choices = selection.browsers.map { browser ->
                                KeyringBrowserChoice(
                                    packageName = browser.packageName,
                                    displayName = browser.displayName,
                                )
                            }.toImmutableList(),
                            isAnomalyRecovery = isAnomalyRecovery,
                        ),
                    )
                }
            }

            is VaultBrowserSelection.InstallRequired -> {
                mutableStateFlow.update {
                    it.copy(
                        keyringDialog = KeyringSignInDialog.BrowserInstallRequired(
                            candidates = selection.candidates.map { candidate ->
                                KeyringBrowserInstallChoice(
                                    packageName = candidate.packageName,
                                    displayName = candidate.displayName,
                                    installUrl = candidate.installUrl,
                                )
                            }.toImmutableList(),
                        ),
                    )
                }
            }
        }
    }

    private fun handleOpenAppLinksSettingsClick() {
        mutableStateFlow.update { it.copy(keyringDialog = null) }
        sendEvent(VaultUnlockEvent.OpenAppLinksSettings)
    }

    private fun handleKrotriBrowserSelected(action: VaultUnlockAction.KrotriBrowserSelected) {
        startKrotriUnlock(
            browserPackage = action.packageName,
            isAnomalyRecovery = action.isAnomalyRecovery,
        )
    }

    private fun handleInstallBrowserClick(action: VaultUnlockAction.InstallBrowserClick) {
        mutableStateFlow.update { it.copy(keyringDialog = null) }
        sendEvent(VaultUnlockEvent.LaunchBrowserInstall(installUrl = action.installUrl))
    }

    private fun handleCancelKrotriSignInClick() {
        vaultKeyringSignInCoordinator.cancelSignIn()
        mutableStateFlow.update { it.copy(keyringDialog = null) }
    }

    private fun startKrotriUnlock(
        browserPackage: String,
        isAnomalyRecovery: Boolean,
    ) {
        val targetUserId = state.userId
        mutableStateFlow.update {
            it.copy(dialog = null, keyringDialog = KeyringSignInDialog.InProgress)
        }
        viewModelScope.launch {
            val result = if (isAnomalyRecovery) {
                vaultKeyringSignInCoordinator.recoverAnomalyAndStartSignIn(userId = targetUserId)
            } else {
                vaultKeyringSignInCoordinator.startSignIn()
            }
            when (result) {
                is VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl -> {
                    sendEvent(
                        VaultUnlockEvent.LaunchKrotriCustomTab(
                            browserPackage = browserPackage,
                            authorizeUrl = result.url,
                        ),
                    )
                }

                is VaultKeyringSignInCoordinator.StartSignInResult.Failed -> {
                    showKrotriSignInError(
                        message = result.message,
                        isForActiveAccount = targetUserId == authRepository.activeUserId,
                    )
                }
            }
        }
    }

    private fun handleKrotriSignInStateReceived(
        action: VaultUnlockAction.Internal.KrotriSignInStateReceived,
    ) {
        when (val signInState = action.signInState) {
            VaultKeyringSignInCoordinator.SignInState.Idle,
            is VaultKeyringSignInCoordinator.SignInState.OfferBiometricCacheSave,
                -> {
                mutableStateFlow.update { current ->
                    if (current.keyringDialog is KeyringSignInDialog.InProgress) {
                        current.copy(keyringDialog = null)
                    } else {
                        current
                    }
                }
            }

            VaultKeyringSignInCoordinator.SignInState.InProgress -> {
                mutableStateFlow.update {
                    it.copy(keyringDialog = KeyringSignInDialog.InProgress)
                }
            }

            is VaultKeyringSignInCoordinator.SignInState.Error -> {
                showKrotriSignInError(
                    message = signInState.message,
                    isForActiveAccount = signInState.isFor(authRepository.activeUserId),
                )
            }
        }
    }

    private fun showKrotriSignInError(message: String, isForActiveAccount: Boolean) {
        mutableStateFlow.update {
            it.copy(
                keyringDialog = null,
                dialog = if (isForActiveAccount) {
                    VaultUnlockState.VaultUnlockDialog.Error(
                        title = BitwardenString.an_error_has_occurred.asText(),
                        message = message.asText(),
                    )
                } else {
                    it.dialog
                },
            )
        }
    }

    private fun handleInternalAction(action: VaultUnlockAction.Internal) {
        when (action) {
            is VaultUnlockAction.Internal.ReceiveVaultUnlockResult -> {
                handleReceiveVaultUnlockResult(action)
            }

            is VaultUnlockAction.Internal.UserStateUpdateReceive -> {
                handleUserStateUpdateReceive(action)
            }

            is VaultUnlockAction.Internal.KrotriSignInStateReceived -> {
                handleKrotriSignInStateReceived(action)
            }
        }
    }

    private fun handleReceiveVaultUnlockResult(
        action: VaultUnlockAction.Internal.ReceiveVaultUnlockResult,
    ) {
        if (action.userId != authRepository.activeUserId) {
            // The active user has automatically switched before receiving the event. Ignore any
            // results and just clear any loading dialog.
            mutableStateFlow.update { it.copy(dialog = null) }
            return
        }

        // Mark the user verified for this session if the unlock result is Success.
        bitwardenCredentialManager.isUserVerified =
            action.vaultUnlockResult is VaultUnlockResult.Success &&
                state.isUnlockingForCredentialManagerRequest

        when (val result = action.vaultUnlockResult) {
            is VaultUnlockResult.AuthenticationError -> {
                mutableStateFlow.update {
                    it.copy(
                        dialog = VaultUnlockState.VaultUnlockDialog.Error(
                            title = BitwardenString.an_error_has_occurred.asText(),
                            message = if (action.isBiometricLogin) {
                                BitwardenString.generic_error_message.asText()
                            } else {
                                state.vaultUnlockType.unlockScreenErrorMessage
                            },
                            throwable = result.error?.takeIf { _ -> action.isBiometricLogin },
                        ),
                    )
                }
            }

            is VaultUnlockResult.BiometricDecodingError -> {
                if (!vaultKeyringAccountStore.isKeyringAccount(state.userId)) {
                    authRepository.clearBiometrics(userId = state.userId)
                }
                mutableStateFlow.update {
                    it.copy(
                        isBiometricsValid = false,
                        dialog = VaultUnlockState.VaultUnlockDialog.Error(
                            title = BitwardenString.biometrics_failed.asText(),
                            message = BitwardenString.biometrics_decoding_failure.asText(),
                        ),
                    )
                }
            }

            is VaultUnlockResult.BiometricKeystoreAuthorizationError -> {
                handleBiometricKeystoreAuthorizationError(result)
            }

            is VaultUnlockResult.GenericError,
            is VaultUnlockResult.InvalidStateError,
                -> {
                mutableStateFlow.update {
                    it.copy(
                        dialog = VaultUnlockState.VaultUnlockDialog.Error(
                            title = BitwardenString.an_error_has_occurred.asText(),
                            message = (result as? VaultUnlockResult.GenericError)
                                ?.error
                                ?.userFriendlyMessage
                                ?.asText()
                                ?: BitwardenString.generic_error_message.asText(),
                            throwable = (result as? VaultUnlockResult.InvalidStateError)?.error
                                ?: (result as? VaultUnlockResult.GenericError)?.error,
                        ),
                    )
                }
            }

            VaultUnlockResult.Success -> handleVaultUnlockSuccess()
        }
    }

    private fun handleVaultUnlockSuccess() {
        if (specialCircumstanceManager.specialCircumstance == null) {
            specialCircumstanceManager.specialCircumstance =
                appResumeManager.getResumeSpecialCircumstance()
        }

        mutableStateFlow.update {
            it.copy(
                dialog = null,
                keystoreAuthorizationFailureCount = 0,
            )
        }
        // Don't do anything, we'll navigate to the right place.
    }

    private fun handleBiometricKeystoreAuthorizationError(
        result: VaultUnlockResult.BiometricKeystoreAuthorizationError,
    ) {
        val failureCount = state.keystoreAuthorizationFailureCount + 1
        if (failureCount >= KEYSTORE_AUTH_FAILURES_BEFORE_CLEAR) {
            if (!vaultKeyringAccountStore.isKeyringAccount(state.userId)) {
                authRepository.clearBiometrics(userId = state.userId)
            }
            mutableStateFlow.update {
                it.copy(
                    isBiometricsValid = false,
                    keystoreAuthorizationFailureCount = failureCount,
                    dialog = VaultUnlockState.VaultUnlockDialog.Error(
                        title = BitwardenString.biometrics_failed.asText(),
                        message = BitwardenString.biometrics_decoding_failure.asText(),
                        throwable = result.error,
                    ),
                )
            }
            return
        }

        mutableStateFlow.update {
            it.copy(
                keystoreAuthorizationFailureCount = failureCount,
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    title = BitwardenString.an_error_has_occurred.asText(),
                    message = BitwardenString.generic_error_message.asText(),
                    throwable = result.error,
                ),
            )
        }
    }

    private fun handleUserStateUpdateReceive(
        action: VaultUnlockAction.Internal.UserStateUpdateReceive,
    ) {
        // Leave the current data alone if there is no UserState; we are in the process of logging
        // out.
        val userState = action.userState ?: run {
            onActiveAccountChanged(newActiveUserId = null)
            return
        }

        onActiveAccountChanged(newActiveUserId = userState.activeUserId)

        // If the Vault is being unlocked for a FIDO 2 request, make sure we're unlocking the
        // correct Vault
        state.credentialManagerRequestUserId
            ?.let { fido2RequestUserId ->
                // If the current Vault is not the selected Vault, switch accounts.
                if (userState.activeUserId != fido2RequestUserId) {
                    authRepository.switchAccount(fido2RequestUserId)
                    return
                }
            }
        // If the Vault is already unlocked, do nothing.
        if (userState.activeAccount.isVaultUnlocked) return
        // If the user state has changed to add a new account, do nothing.
        if (userState.hasPendingAccountAddition) return

        mutableStateFlow.update {
            val accountSummaries = userState.toAccountSummaries()
            val activeAccountSummary = userState.toActiveAccountSummary()
            val isKeyring = vaultKeyringAccountStore.isKeyringAccount(userState.activeUserId)
            val hasAnomaly = vaultKeyringSignInCoordinator.isKeyringAnomaly(userState.activeUserId)
            val keyringIssuer = if (isKeyring && !hasAnomaly) {
                vaultKeyringAccountStore.getAccountKind(userState.activeUserId)?.issuer
            } else {
                null
            }
            val isHostedKeyring = vaultAppLinksPreflightClient.isHostedBrand &&
                (isKeyring || hasAnomaly) &&
                (hasAnomaly ||
                    vaultAppLinksPreflightClient.isHostedKrotriEnvironment(
                        userState.activeAccount.environment,
                    ))
            val hasNoMasterPassword = !userState.activeAccount.hasMasterPassword
            val accessPause = vaultKeyringAccountStore.accessPause(userState.activeUserId)
            it.copy(
                userId = userState.activeUserId,
                initials = activeAccountSummary.initials,
                avatarColorString = activeAccountSummary.avatarColorHex,
                accountSummaries = accountSummaries,
                email = activeAccountSummary.email,
                environmentUrl = userState.activeAccount.environment.label,
                hideInput = (hasNoMasterPassword &&
                    userState.activeAccount.vaultUnlockType == VaultUnlockType.MASTER_PASSWORD) ||
                    isKeyring ||
                    hasAnomaly,
                isBiometricEnabled = userState.activeAccount.isBiometricsEnabled,
                isBiometricsValid = if (isKeyring || hasAnomaly) {
                    !hasAnomaly &&
                        accessPause == null &&
                        keyringIssuer != null &&
                        vaultUserKeyStore.hasCachedKeyFor(
                            vaultUserUuid = userState.activeUserId,
                            issuer = keyringIssuer,
                        )
                } else {
                    it.isBiometricsValid
                },
                showBiometricInvalidatedMessage = it.showBiometricInvalidatedMessage &&
                    it.userId == userState.activeUserId,
                vaultUnlockType = userState.activeAccount.vaultUnlockType,
                input = "",
                hasMasterPassword = userState.activeAccount.hasMasterPassword,
                isKrotriUnlockAvailable = isHostedKeyring,
                isKeyringAccount = isKeyring,
                hasKeyringAnomaly = hasAnomaly,
                accessPause = accessPause,
                keystoreAuthorizationFailureCount = if (it.userId != userState.activeUserId) {
                    0
                } else {
                    it.keystoreAuthorizationFailureCount
                },
            )
        }

        // If the new account has biometrics available, automatically prompt for biometrics.
        promptForBiometricsIfAvailable()
        retryAccessAfterOutage()
    }

    /**
     * Asks the server for a new token while access waits for its next answer. A success ends the
     * pause, so the user does not have to sign in again.
     */
    private fun retryAccessAfterOutage() {
        val userId = state.userId
        val accessPause = state.accessPause
        if (accessPause?.endsWithSuccess != true) return
        if (accessRetryJob?.isActive == true) return
        accessRetryJob = viewModelScope.launch {
            withContext(dispatcherManager.io) {
                authRepository.refreshAccessTokenSynchronously(userId = userId)
            }
            if (vaultKeyringAccountStore.accessPause(userId) != accessPause) {
                showCurrentAccess()
            }
        }
    }

    private fun promptForBiometricsIfAvailable() {
        if (vaultKeyringAccountStore.isKeyringAccount(state.userId)) {
            if (!state.showBiometricLogin) return
            val kind = vaultKeyringAccountStore.getAccountKind(state.userId) ?: return
            when (
                val prepared = vaultUserKeyStore.prepareUnlock(
                    expectedVaultUserUuid = state.userId,
                    expectedIssuer = kind.issuer,
                )
            ) {
                is VaultUserKeyStore.PrepareResult.Ready -> {
                    // Asked for first, so a key that can't be used any more goes at once.
                    if (state.isFromLockFlow) return
                    pendingKeyringPrompt = PendingKeyringPrompt(
                        userId = state.userId,
                        issuer = kind.issuer,
                        accountGeneration = activeAccountGeneration,
                        cacheRevision = vaultUserKeyStore.changesFlow.value,
                    )
                    sendEvent(
                        VaultUnlockEvent.PromptForBiometrics(
                            cipher = prepared.cipher,
                            isDeviceCredentialAllowed = true,
                        ),
                    )
                }

                VaultUserKeyStore.PrepareResult.Unavailable -> {
                    pendingKeyringPrompt = null
                }

                VaultUserKeyStore.PrepareResult.DifferentAccount,
                VaultUserKeyStore.PrepareResult.NoDeviceLock,
                VaultUserKeyStore.PrepareResult.Invalidated,
                    -> {
                    pendingKeyringPrompt = null
                    mutableStateFlow.update {
                        it.copy(isBiometricsValid = false, showBiometricInvalidatedMessage = true)
                    }
                }
            }
            return
        }
        val cipher = authRepository.getOrCreateCipher(state.userId)
        if (state.showBiometricLogin && cipher != null && !state.isFromLockFlow) {
            pendingKeyringPrompt = null
            sendEvent(VaultUnlockEvent.PromptForBiometrics(cipher = cipher))
        }
    }

    private fun onActiveAccountChanged(newActiveUserId: String?) {
        if (newActiveUserId != lastObservedActiveUserId) {
            lastObservedActiveUserId = newActiveUserId
            activeAccountGeneration++
        }
    }

    private fun isPromptStillCurrent(prompt: PendingKeyringPrompt): Boolean =
        authRepository.activeUserId == prompt.userId &&
            activeAccountGeneration == prompt.accountGeneration &&
            vaultUserKeyStore.changesFlow.value == prompt.cacheRevision &&
            authRepository.userStateFlow.value
                ?.accounts
                ?.firstOrNull { it.userId == prompt.userId }
                ?.isLoggedIn != false

    private fun clearStaleLoadingDialogIfMatchingUser(userId: String) {
        mutableStateFlow.update { current ->
            if (current.userId == userId &&
                current.dialog is VaultUnlockState.VaultUnlockDialog.Loading
            ) {
                current.copy(dialog = null)
            } else {
                current
            }
        }
    }
}

/**
 * Models state of the vault unlock screen.
 */
@Parcelize
data class VaultUnlockState(
    val accountSummaries: ImmutableList<AccountSummary>,
    private val avatarColorString: String,
    val hideInput: Boolean,
    val initials: String,
    val email: String,
    val environmentUrl: String,
    val dialog: VaultUnlockDialog?,
    // We never want this saved since the input is sensitive data.
    @IgnoredOnParcel val input: String = "",
    val isBiometricsValid: Boolean,
    val isBiometricEnabled: Boolean,
    val showAccountMenu: Boolean,
    val showBiometricInvalidatedMessage: Boolean,
    val vaultUnlockType: VaultUnlockType,
    val userId: String,
    val getCredentialsRequest: GetCredentialsRequest? = null,
    val fido2CredentialAssertionRequest: Fido2CredentialAssertionRequest? = null,
    val createCredentialRequest: CreateCredentialRequest? = null,
    private val hasMasterPassword: Boolean,
    val isFromLockFlow: Boolean,
    val keystoreAuthorizationFailureCount: Int = 0,
    val isKrotriUnlockAvailable: Boolean = false,
    val isKeyringAccount: Boolean = false,
    val hasKeyringAnomaly: Boolean = false,
    val accessPause: VaultKeyringAccountStore.AccessPause? = null,
    val keyringDialog: KeyringSignInDialog? = null,
) : Parcelable {

    /**
     * The [Color] of the avatar.
     */
    val avatarColor: Color get() = avatarColorString.hexToColor()

    /**
     * Indicates if we should display the button login with biometrics.
     */
    val showBiometricLogin: Boolean get() = isBiometricEnabled && isBiometricsValid

    /**
     * Indicates if we want force focus on Master Password \ PIN input field and show keyboard.
     */
    val showKeyboard: Boolean get() = !showBiometricLogin && !hideInput

    /**
     * Returns the user ID present in the current CredentialManager request, or null when no request
     * is present.
     */
    val credentialManagerRequestUserId: String?
        get() = getCredentialsRequest?.userId ?: fido2CredentialAssertionRequest?.userId

    /**
     * Indicates if the Vault is being unlocked for a CredentialManager request.
     */
    val isUnlockingForCredentialManagerRequest: Boolean
        get() = getCredentialsRequest != null ||
            fido2CredentialAssertionRequest != null ||
            createCredentialRequest != null

    /**
     * If the user requires biometrics to be able to unlock the account. A keyring account never
     * does, because a new sign-in opens it too.
     */
    val requiresBiometricsLogin: Boolean
        get() = !isKeyringAccount && when (vaultUnlockType) {
            VaultUnlockType.MASTER_PASSWORD -> !hasMasterPassword && isBiometricEnabled
            VaultUnlockType.PIN -> false
        }

    /**
     * Represents the various dialogs the vault unlock screen can display.
     */
    sealed class VaultUnlockDialog : Parcelable {
        /**
         * Represents an error dialog.
         */
        @Parcelize
        data class Error(
            val title: Text,
            val message: Text,
            val throwable: Throwable? = null,
        ) : VaultUnlockDialog()

        /**
         * Represents a loading state dialog.
         */
        @Parcelize
        data object Loading : VaultUnlockDialog()

        /**
         * Show dialog for when biometrics the user has is no longer supported.
         */
        @Parcelize
        data object BiometricsNoLongerSupported : VaultUnlockDialog()
    }
}

/**
 * Models events for the vault unlock screen.
 */
sealed class VaultUnlockEvent {
    /**
     * Prompts the user for biometrics unlock.
     */
    data class PromptForBiometrics(
        val cipher: Cipher,
        val isDeviceCredentialAllowed: Boolean = false,
    ) : VaultUnlockEvent(), DeferredBackgroundEvent

    /**
     * Completes the get credentials request with an error response.
     */
    data class GetCredentialsError(val message: Text) : VaultUnlockEvent()

    /**
     * Completes the FIDO2 credential assertion request with an error response.
     */
    data class Fido2CredentialAssertionError(val message: Text) : VaultUnlockEvent()

    /**
     * Opens Android App Links settings for Krotri Vault.
     */
    data object OpenAppLinksSettings : VaultUnlockEvent()

    /**
     * Launches the validated Krotri authorize URL inside the selected cert-pinned Custom Tab.
     */
    data class LaunchKrotriCustomTab(
        val browserPackage: String,
        val authorizeUrl: String,
    ) : VaultUnlockEvent()

    /**
     * Opens the store/download URL for a supported browser.
     */
    data class LaunchBrowserInstall(val installUrl: String) : VaultUnlockEvent()
}

/**
 * Models actions for the vault unlock screen.
 */
sealed class VaultUnlockAction {
    /**
     * The user has clicked the add account button.
     */
    data object AddAccountClick : VaultUnlockAction()

    /**
     * The user dismissed the currently displayed dialog.
     */
    data object DismissDialog : VaultUnlockAction()

    /**
     * The user has dismissed the biometrics not supported dialog
     */
    data object DismissBiometricsNoLongerSupportedDialog : VaultUnlockAction()

    /**
     * The user has clicked on the logout confirmation button.
     */
    data object ConfirmLogoutClick : VaultUnlockAction()

    /**
     * The user has modified the input.
     */
    data class InputChanged(
        val input: String,
    ) : VaultUnlockAction()

    /**
     * Indicates the user has clicked on the given [accountSummary] information in order to lock
     * the associated account's vault.
     */
    data class LockAccountClick(
        val accountSummary: AccountSummary,
    ) : VaultUnlockAction()

    /**
     * Indicates the user has clicked on the given [accountSummary] information in order to log out
     * of that account.
     */
    data class LogoutAccountClick(
        val accountSummary: AccountSummary,
    ) : VaultUnlockAction()

    /**
     * The user has clicked the an account to switch too.
     */
    data class SwitchAccountClick(
        val accountSummary: AccountSummary,
    ) : VaultUnlockAction()

    /**
     * The user has clicked the biometrics button.
     */
    data object BiometricsUnlockClick : VaultUnlockAction()

    /**
     * The screen has come to the foreground.
     */
    data object Resumed : VaultUnlockAction()

    /**
     * The user has received a successful response from the biometrics call.
     */
    data class BiometricsUnlockSuccess(
        val cipher: Cipher,
    ) : VaultUnlockAction()

    /**
     * The user has attempted to login with biometrics too many times and has been locked out.
     */
    data object BiometricsLockOut : VaultUnlockAction()

    /**
     * The user has biometric unlock setup that is no longer valid.
     */
    data object BiometricsNoLongerSupported : VaultUnlockAction()

    /**
     * The user has clicked the unlock button.
     */
    data object UnlockClick : VaultUnlockAction()

    /**
     * The user has clicked "Unlock with Krotri" on a keyring account.
     */
    data object KrotriUnlockClick : VaultUnlockAction()

    /**
     * The user has clicked "Recover with Krotri" when a keyring metadata or cache anomaly exists.
     */
    data object RecoverKeyringAnomalyClick : VaultUnlockAction()

    /**
     * The user clicked "Open settings" on the App Links preflight dialog.
     */
    data object OpenAppLinksSettingsClick : VaultUnlockAction()

    /**
     * The user selected a verified Custom Tabs browser from the picker.
     */
    data class KrotriBrowserSelected(
        val packageName: String,
        val isAnomalyRecovery: Boolean,
    ) : VaultUnlockAction()

    /**
     * The user selected a supported browser install link.
     */
    data class InstallBrowserClick(
        val installUrl: String,
    ) : VaultUnlockAction()

    /**
     * The user cancelled the active Krotri unlock flow.
     */
    data object CancelKrotriSignInClick : VaultUnlockAction()

    /**
     * Models actions that the [VaultUnlockViewModel] itself might send.
     */
    sealed class Internal : VaultUnlockAction() {
        /**
         * Indicates a vault unlock result has been received.
         */
        data class ReceiveVaultUnlockResult(
            val userId: String,
            val vaultUnlockResult: VaultUnlockResult,
            val isBiometricLogin: Boolean,
        ) : Internal()

        /**
         * Indicates a change in user state has been received.
         */
        data class UserStateUpdateReceive(
            val userState: UserState?,
        ) : Internal()

        /**
         * Indicates a state transition from [VaultKeyringSignInCoordinator].
         */
        data class KrotriSignInStateReceived(
            val signInState: VaultKeyringSignInCoordinator.SignInState,
        ) : Internal()
    }
}
