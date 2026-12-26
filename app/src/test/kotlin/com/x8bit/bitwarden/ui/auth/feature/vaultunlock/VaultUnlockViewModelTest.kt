package com.x8bit.bitwarden.ui.auth.feature.vaultunlock

import androidx.lifecycle.SavedStateHandle
import app.cash.turbine.test
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.data.datasource.disk.base.FakeSharedPreferences
import com.bitwarden.core.data.util.asFailure
import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.ui.platform.base.BaseViewModelTest
import com.bitwarden.ui.platform.components.account.model.AccountSummary
import com.bitwarden.ui.platform.resource.BitwardenString
import com.bitwarden.ui.util.asText
import com.x8bit.bitwarden.data.auth.datasource.disk.model.OnboardingStatus
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import com.x8bit.bitwarden.data.auth.repository.model.SwitchAccountResult
import com.x8bit.bitwarden.data.auth.repository.model.UserState
import com.x8bit.bitwarden.data.auth.repository.model.VaultUnlockType
import com.x8bit.bitwarden.data.credentials.manager.BitwardenCredentialManager
import com.x8bit.bitwarden.data.credentials.model.createMockFido2CredentialAssertionRequest
import com.x8bit.bitwarden.data.credentials.model.createMockGetCredentialsRequest
import com.x8bit.bitwarden.data.platform.manager.AppResumeManager
import com.x8bit.bitwarden.data.platform.manager.SpecialCircumstanceManager
import com.x8bit.bitwarden.data.platform.manager.model.FirstTimeState
import com.x8bit.bitwarden.data.platform.manager.model.SpecialCircumstance
import com.x8bit.bitwarden.data.vault.manager.VaultLockManager
import com.x8bit.bitwarden.data.vault.repository.VaultRepository
import com.x8bit.bitwarden.data.vault.repository.model.VaultUnlockResult
import com.x8bit.bitwarden.ky.crypto.UnsupportedKeySettingsException
import com.x8bit.bitwarden.ky.keyring.VaultAppLinksPreflight
import com.x8bit.bitwarden.ky.keyring.VaultAppLinksPreflightClient
import com.x8bit.bitwarden.ky.keyring.VaultBrowserAllowList
import com.x8bit.bitwarden.ky.keyring.VaultBrowserSelection
import com.x8bit.bitwarden.ky.keyring.VaultAccessClock
import com.x8bit.bitwarden.ky.keyring.VaultKeyringAccountStore
import com.x8bit.bitwarden.ky.keyring.VaultKeyringErrorCode
import com.x8bit.bitwarden.ky.keyring.VaultKeyringSignInCoordinator
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyRecordFormat
import com.x8bit.bitwarden.ky.keyring.VaultUserKeyStore
import com.x8bit.bitwarden.ui.auth.feature.auth.AuthGraph
import com.x8bit.bitwarden.ui.auth.feature.keyring.KeyringSignInDialog
import com.x8bit.bitwarden.ui.auth.feature.vaultunlock.model.UnlockType
import com.x8bit.bitwarden.ui.auth.feature.vaultunlock.util.unlockScreenInputLabel
import com.x8bit.bitwarden.ui.vault.feature.vault.util.toAccountSummary
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.verify
import java.io.File
import kotlinx.collections.immutable.persistentListOf
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import javax.crypto.Cipher
import org.junit.jupiter.api.io.TempDir
import com.x8bit.bitwarden.ky.keyring.acceptNow
import com.x8bit.bitwarden.ky.keyring.completeSignIn

@Suppress("LargeClass")
class VaultUnlockViewModelTest : BaseViewModelTest() {

    @TempDir
    lateinit var tempDir: File

    private val mutableUserStateFlow = MutableStateFlow<UserState?>(DEFAULT_USER_STATE)
    private val authRepository = mockk<AuthRepository> {
        every { activeUserId } answers { mutableUserStateFlow.value?.activeUserId }
        every { userStateFlow } returns mutableUserStateFlow
        every { hasPendingAccountAddition } returns false
        every { hasPendingAccountAddition = any() } just runs
        every { logout(reason = any()) } just runs
        every { logout(userId = any(), reason = any()) } just runs
        every { switchAccount(any()) } returns SwitchAccountResult.AccountSwitched
        every { getOrCreateCipher(userId = any()) } returns CIPHER
        every { isBiometricIntegrityValid(userId = any()) } returns true
    }
    private val vaultRepository: VaultRepository = mockk(relaxed = true) {
        every { lockVault(any(), any()) } just runs
    }
    private val bitwardenCredentialManager: BitwardenCredentialManager = mockk {
        every { isUserVerified } returns true
        every { isUserVerified = any() } just runs
    }

    private val specialCircumstanceManager: SpecialCircumstanceManager = mockk {
        every { specialCircumstance } returns null
        every { specialCircumstance = any() } answers { }
    }

    private val appResumeManager: AppResumeManager = mockk {
        every { getResumeSpecialCircumstance() } returns null
    }

    private val vaultLockManager: VaultLockManager = mockk(relaxed = true) {
        every { isFromLockFlow } returns false
    }

    private val mutableKrotriSignInStateFlow =
        MutableStateFlow<VaultKeyringSignInCoordinator.SignInState>(
            VaultKeyringSignInCoordinator.SignInState.Idle,
        )

    private val defaultKeyringCoordinator: VaultKeyringSignInCoordinator = mockk(relaxed = true) {
        every { stateFlow } returns mutableKrotriSignInStateFlow
        every { isKeyringAnomaly(any()) } returns false
    }

    private val defaultPreflightClient: VaultAppLinksPreflightClient = mockk(relaxed = true) {
        every { isHostedBrand } returns false
        every { isHostedKrotriEnvironment(any()) } returns false
    }

    @Test
    fun `on init with biometrics enabled and valid should emit PromptForBiometrics`() = runTest {
        val initialState = DEFAULT_STATE.copy(
            isBiometricEnabled = true,
            isBiometricsValid = true,
        )
        val viewModel = createViewModel(state = initialState)

        viewModel.eventFlow.test {
            assertEquals(VaultUnlockEvent.PromptForBiometrics(CIPHER), awaitItem())
        }
    }

    @Test
    fun `initial state should be correct when not set`() {
        val viewModel = createViewModel()
        assertEquals(DEFAULT_STATE, viewModel.stateFlow.value)
        verify { authRepository.getOrCreateCipher(USER_ID) }
    }

    @Test
    fun `initial state should be correct when UserState is not present`() {
        mutableUserStateFlow.update { null }
        val viewModel = createViewModel()
        assertEquals(
            DEFAULT_STATE.copy(
                accountSummaries = persistentListOf(),
                avatarColorString = "#ff000000",
                initials = "",
                email = "",
                userId = "",
            ),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `initial state should be correct when set`() {
        val state = DEFAULT_STATE.copy(
            input = "pass",
        )
        val viewModel = createViewModel(state = state)
        assertEquals(state, viewModel.stateFlow.value)
    }

    @Test
    fun `on init should logout when has no master password, no pin, and no biometrics`() {
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(
                    vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
                    isBiometricsEnabled = false,
                    hasMasterPassword = false,
                ),
            ),
        )
        createViewModel()

        verify(exactly = 1) {
            authRepository.logout(
                reason = LogoutReason.InvalidState(source = "VaultUnlockViewModel"),
            )
        }
    }

    @Test
    fun `on init should not logout when has no master password and no pin, with biometrics`() {
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(
                    vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
                    isBiometricsEnabled = true,
                    trustedDevice = TRUSTED_DEVICE,
                    hasMasterPassword = false,
                ),
            ),
        )
        createViewModel()

        verify(exactly = 0) {
            authRepository.logout(reason = any())
        }
    }

    @Test
    fun `on init should not logout when has no master password and no biometrics, with pin`() {
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(
                    vaultUnlockType = VaultUnlockType.PIN,
                    isBiometricsEnabled = false,
                    trustedDevice = TRUSTED_DEVICE,
                    hasMasterPassword = false,
                ),
            ),
        )
        createViewModel()

        verify(exactly = 0) {
            authRepository.logout(reason = any())
        }
    }

    @Test
    fun `showAccountMenu should be true when unlockType is not STANDARD`() {
        val viewModel = createViewModel(unlockType = UnlockType.TDE)
        assertFalse(viewModel.stateFlow.value.showAccountMenu)
    }

    @Test
    fun `showAccountMenu should be false when unlocking for FIDO 2 credential discovery`() {
        every {
            specialCircumstanceManager.specialCircumstance
        } returns SpecialCircumstance.ProviderGetCredentials(
            createMockGetCredentialsRequest(number = 1),
        )
        val viewModel = createViewModel()

        assertFalse(viewModel.stateFlow.value.showAccountMenu)
    }

    @Test
    fun `showAccountMenu should be false when unlocking for FIDO 2 credential authentication`() {
        every {
            specialCircumstanceManager.specialCircumstance
        } returns SpecialCircumstance.Fido2Assertion(
            createMockFido2CredentialAssertionRequest(number = 1),
        )
        val viewModel = createViewModel()

        assertFalse(viewModel.stateFlow.value.showAccountMenu)
    }

    @Test
    fun `UserState updates with a null value should do nothing`() {
        val viewModel = createViewModel()
        assertEquals(
            DEFAULT_STATE,
            viewModel.stateFlow.value,
        )

        mutableUserStateFlow.value = null

        assertEquals(
            DEFAULT_STATE,
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `UserState updates with a non-null unlocked account should not update the state`() {
        val viewModel = createViewModel()
        assertEquals(
            DEFAULT_STATE,
            viewModel.stateFlow.value,
        )

        mutableUserStateFlow.value =
            DEFAULT_USER_STATE.copy(
                accounts = listOf(
                    UserState.Account(
                        userId = "activeUserId",
                        name = "Other User",
                        email = "active+test@bitwarden.com",
                        avatarColorHex = "#00aaaa",
                        environment = Environment.Prod.Us,
                        isPremium = true,
                        isPremiumFromSelf = true,
                        isLoggedIn = true,
                        isVaultUnlocked = true,
                        needsPasswordReset = false,
                        isBiometricsEnabled = false,
                        organizations = emptyList(),
                        needsMasterPassword = false,
                        trustedDevice = null,
                        hasMasterPassword = true,
                        isUsingKeyConnector = false,
                        onboardingStatus = OnboardingStatus.COMPLETE,
                        firstTimeState = FirstTimeState(showImportLoginsCard = true),
                        isExportable = true,
                        creationDate = null,
                    ),
                ),
            )

        assertEquals(
            DEFAULT_STATE,
            viewModel.stateFlow.value,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `UserState updates with a non-null locked account should update the account information in the state`() {
        val viewModel = createViewModel()
        assertEquals(
            DEFAULT_STATE,
            viewModel.stateFlow.value,
        )

        mutableUserStateFlow.value =
            DEFAULT_USER_STATE.copy(
                accounts = listOf(
                    UserState.Account(
                        userId = "activeUserId",
                        name = "Other User",
                        email = "active+test@bitwarden.com",
                        avatarColorHex = "#00aaaa",
                        environment = Environment.Prod.Us,
                        isPremium = true,
                        isPremiumFromSelf = true,
                        isLoggedIn = true,
                        isVaultUnlocked = false,
                        needsPasswordReset = false,
                        isBiometricsEnabled = true,
                        organizations = emptyList(),
                        needsMasterPassword = false,
                        trustedDevice = null,
                        hasMasterPassword = true,
                        isUsingKeyConnector = false,
                        onboardingStatus = OnboardingStatus.COMPLETE,
                        firstTimeState = FirstTimeState(showImportLoginsCard = true),
                        isExportable = true,
                        creationDate = null,
                    ),
                ),
            )

        assertEquals(
            DEFAULT_STATE.copy(
                avatarColorString = "#00aaaa",
                initials = "OU",
                email = "active+test@bitwarden.com",
                accountSummaries = persistentListOf(
                    AccountSummary(
                        userId = "activeUserId",
                        name = "Other User",
                        email = "active+test@bitwarden.com",
                        avatarColorHex = "#00aaaa",
                        environmentLabel = "bitwarden.com",
                        isActive = true,
                        isLoggedIn = true,
                        isVaultUnlocked = false,
                    ),
                ),
                isBiometricEnabled = true,
            ),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `UserState updates with a non-null locked account should clear view state input`() {
        val password = "abc1234"
        val initialState = DEFAULT_STATE.copy(
            input = password,
            accountSummaries = persistentListOf(
                DEFAULT_ACCOUNT
                    .copy(isVaultUnlocked = false)
                    .toAccountSummary(true),
            ),
        )
        val viewModel = createViewModel(state = initialState)

        assertEquals(
            initialState,
            viewModel.stateFlow.value,
        )

        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(isVaultUnlocked = false),
            ),
        )

        assertEquals(
            initialState.copy(input = ""),
            viewModel.stateFlow.value,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `UserState updates with a FIDO2 GetCredentialsRequest should switch accounts when the requested user is not the active user`() {
        val mockFido2GetCredentialsRequest = createMockGetCredentialsRequest(number = 1)
        val initialState = DEFAULT_STATE.copy(
            getCredentialsRequest = mockFido2GetCredentialsRequest,
            accountSummaries = persistentListOf(
                DEFAULT_ACCOUNT
                    .copy(isVaultUnlocked = false)
                    .toAccountSummary(isActive = true),
            ),
        )

        val viewModel = createViewModel(state = initialState)

        assertEquals(
            initialState,
            viewModel.stateFlow.value,
        )

        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(isVaultUnlocked = false),
            ),
        )

        verify {
            authRepository.switchAccount(mockFido2GetCredentialsRequest.userId)
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `UserState updates with a FIDO2 GetCredentialsRequest should not switch accounts when the requested user is the active user`() {
        val mockFido2GetCredentialsRequest = createMockGetCredentialsRequest(
            number = 1,
            userId = DEFAULT_USER_STATE.activeUserId,
        )
        val initialState = DEFAULT_STATE.copy(
            getCredentialsRequest = mockFido2GetCredentialsRequest,
            accountSummaries = persistentListOf(
                DEFAULT_ACCOUNT
                    .copy(isVaultUnlocked = false)
                    .toAccountSummary(isActive = true),
            ),
            userId = mockFido2GetCredentialsRequest.userId,
        )

        val viewModel = createViewModel(state = initialState)

        assertEquals(
            initialState,
            viewModel.stateFlow.value,
        )

        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(isVaultUnlocked = false),
            ),
        )

        verify(exactly = 0) {
            authRepository.switchAccount(any())
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `UserState updates with a FIDO2 CredentialAssertionRequest should switch accounts when the requested user is not the active user`() {
        val mockFido2CredentialAssertionRequest =
            createMockFido2CredentialAssertionRequest(number = 1)
        val initialState = DEFAULT_STATE.copy(
            fido2CredentialAssertionRequest = mockFido2CredentialAssertionRequest,
            accountSummaries = persistentListOf(
                DEFAULT_ACCOUNT
                    .copy(isVaultUnlocked = false)
                    .toAccountSummary(isActive = true),
            ),
        )

        val viewModel = createViewModel(state = initialState)

        assertEquals(
            initialState,
            viewModel.stateFlow.value,
        )

        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(isVaultUnlocked = false),
            ),
        )

        verify {
            authRepository.switchAccount(mockFido2CredentialAssertionRequest.userId)
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `UserState updates with a FIDO2 CredentialAssertionRequest should not switch accounts when the requested user is the active user`() {
        val mockFido2CredentialAssertionRequest =
            createMockFido2CredentialAssertionRequest(
                number = 1,
                userId = DEFAULT_USER_STATE.activeUserId,
            )
        val initialState = DEFAULT_STATE.copy(
            fido2CredentialAssertionRequest = mockFido2CredentialAssertionRequest,
            accountSummaries = persistentListOf(
                DEFAULT_ACCOUNT
                    .copy(isVaultUnlocked = false)
                    .toAccountSummary(isActive = true),
            ),
            userId = mockFido2CredentialAssertionRequest.userId,
        )

        val viewModel = createViewModel(state = initialState)

        assertEquals(
            initialState,
            viewModel.stateFlow.value,
        )

        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(isVaultUnlocked = false),
            ),
        )

        verify(exactly = 0) {
            authRepository.switchAccount(any())
        }
    }

    @Test
    fun `on BiometricsUnlockClick should emit PromptForBiometrics when cipher is non-null`() =
        runTest {
            val viewModel = createViewModel()

            viewModel.eventFlow.test {
                viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
                assertEquals(VaultUnlockEvent.PromptForBiometrics(CIPHER), awaitItem())
            }
            verify { authRepository.getOrCreateCipher(USER_ID) }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `on BiometricsUnlockClick should not emit PromptForBiometrics when isFromLockFlow is true`() =
        runTest {
            val initialState =
                DEFAULT_STATE.copy(
                    isBiometricsValid = true,
                    isBiometricEnabled = true,
                    isFromLockFlow = true,
                )
            val viewModel = createViewModel(
                state = initialState,
            )

            viewModel.eventFlow.test {
                expectNoEvents()
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockClick should disable isBiometricsValid and show message when cipher is null and integrity check returns false`() {
        val initialState = DEFAULT_STATE.copy(isBiometricsValid = true)
        val viewModel = createViewModel(state = initialState)
        every { authRepository.getOrCreateCipher(USER_ID) } returns null
        every { authRepository.isAccountBiometricIntegrityValid(USER_ID) } returns false

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
        assertEquals(
            initialState.copy(
                isBiometricsValid = false,
                showBiometricInvalidatedMessage = true,
            ),
            viewModel.stateFlow.value,
        )
        verify { authRepository.getOrCreateCipher(USER_ID) }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockClick should disable isBiometricsValid and not show message when cipher is null and integrity check returns true`() {
        val initialState = DEFAULT_STATE.copy(isBiometricsValid = true)
        val viewModel = createViewModel(state = initialState)
        every { authRepository.getOrCreateCipher(USER_ID) } returns null
        every { authRepository.isAccountBiometricIntegrityValid(USER_ID) } returns true

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
        assertEquals(
            initialState.copy(
                isBiometricsValid = false,
                showBiometricInvalidatedMessage = false,
            ),
            viewModel.stateFlow.value,
        )
        verify { authRepository.getOrCreateCipher(USER_ID) }
    }

    @Test
    fun `on AddAccountClick should set hasPendingAccountAddition to true on the AuthRepository`() {
        val viewModel = createViewModel()
        viewModel.trySendAction(VaultUnlockAction.AddAccountClick)
        verify {
            authRepository.hasPendingAccountAddition = true
        }
    }

    @Test
    fun `on DismissDialog should clear the dialog state`() = runTest {
        val initialState = DEFAULT_STATE.copy(dialog = VaultUnlockState.VaultUnlockDialog.Loading)
        val viewModel = createViewModel(state = initialState)
        viewModel.trySendAction(VaultUnlockAction.DismissDialog)
        assertEquals(
            initialState.copy(dialog = null),
            viewModel.stateFlow.value,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on DismissDialog should emit Fido2GetCredentialsError when state has Fido2GetCredentialsRequest`() =
        runTest {
            val initialState = DEFAULT_STATE.copy(
                getCredentialsRequest = createMockGetCredentialsRequest(number = 1),
            )
            val viewModel = createViewModel(state = initialState)
            viewModel.trySendAction(VaultUnlockAction.DismissDialog)
            viewModel.eventFlow.test {
                assertEquals(
                    VaultUnlockEvent.GetCredentialsError(
                        BitwardenString
                            .credential_operation_failed_because_user_could_not_be_verified
                            .asText(),
                    ),
                    awaitItem(),
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `on DismissDialog should emit Fido2CredentialAssertionError when state has Fido2CredentialAssertionRequest`() =
        runTest {
            val initialState = DEFAULT_STATE.copy(
                fido2CredentialAssertionRequest = createMockFido2CredentialAssertionRequest(
                    number = 1,
                ),
            )
            val viewModel = createViewModel(state = initialState)
            viewModel.trySendAction(VaultUnlockAction.DismissDialog)
            viewModel.eventFlow.test {
                assertEquals(
                    VaultUnlockEvent.Fido2CredentialAssertionError(
                        BitwardenString.passkey_operation_failed_because_user_could_not_be_verified
                            .asText(),
                    ),
                    awaitItem(),
                )
            }
        }

    @Test
    fun `on ConfirmLogoutClick should call logout on the AuthRepository`() {
        val viewModel = createViewModel()
        viewModel.trySendAction(VaultUnlockAction.ConfirmLogoutClick)
        verify(exactly = 1) {
            authRepository.logout(
                reason = LogoutReason.Click(source = "VaultUnlockViewModel"),
            )
        }
    }

    @Test
    fun `on PasswordInputChanged should update the password input state`() = runTest {
        val viewModel = createViewModel()
        val password = "abcd1234"
        viewModel.trySendAction(VaultUnlockAction.InputChanged(input = password))
        assertEquals(
            DEFAULT_STATE.copy(input = password),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `on LockAccountClick should call lockVault for the given account`() {
        val accountUserId = "userId"
        val accountSummary = mockk<AccountSummary> {
            every { userId } returns accountUserId
        }
        val viewModel = createViewModel()

        viewModel.trySendAction(VaultUnlockAction.LockAccountClick(accountSummary))

        verify { vaultRepository.lockVault(userId = accountUserId, isUserInitiated = true) }
    }

    @Test
    fun `on LogoutAccountClick should call logout for the given account`() {
        val accountUserId = "userId"
        val accountSummary = mockk<AccountSummary> {
            every { userId } returns accountUserId
        }
        val viewModel = createViewModel()

        viewModel.trySendAction(VaultUnlockAction.LogoutAccountClick(accountSummary))

        verify(exactly = 1) {
            authRepository.logout(
                userId = accountUserId,
                reason = LogoutReason.Click(source = "VaultUnlockViewModel"),
            )
        }
    }

    @Test
    fun `on SwitchAccountClick should switch to the given account`() = runTest {
        val viewModel = createViewModel()
        val updatedUserId = "updatedUserId"
        viewModel.trySendAction(
            VaultUnlockAction.SwitchAccountClick(
                accountSummary = mockk {
                    every { userId } returns updatedUserId
                },
            ),
        )
        verify { authRepository.switchAccount(userId = updatedUserId) }
    }

    @Test
    fun `switching accounts should prompt for biometrics if new account has biometrics enabled`() =
        runTest {
            val account = DEFAULT_ACCOUNT.copy(
                isVaultUnlocked = false,
                isBiometricsEnabled = true,
            )
            val initialState = DEFAULT_STATE.copy(isBiometricsValid = true)
            val viewModel = createViewModel(state = initialState)
            mutableUserStateFlow.update {
                it?.copy(
                    activeUserId = account.userId,
                    accounts = listOf(account),
                )
            }

            viewModel.eventFlow.test {
                assertEquals(VaultUnlockEvent.PromptForBiometrics(CIPHER), awaitItem())
                expectNoEvents()
            }
            // The initial state causes this to be called as well as the change.
            verify(exactly = 2) {
                authRepository.getOrCreateCipher(USER_ID)
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `switching accounts should not prompt for biometrics if new account has biometrics enabled`() =
        runTest {
            val account = DEFAULT_ACCOUNT.copy(
                isVaultUnlocked = false,
                isBiometricsEnabled = true,
            )
            val initialState = DEFAULT_STATE.copy(isBiometricsValid = true)
            val viewModel = createViewModel(state = initialState)
            mutableUserStateFlow.update {
                it?.copy(
                    activeUserId = account.userId,
                    accounts = listOf(account),
                    hasPendingAccountAddition = true,
                )
            }

            viewModel.eventFlow.test {
                expectNoEvents()
            }
            // Only the call for the initial state should be called.
            verify(exactly = 1) {
                authRepository.getOrCreateCipher(USER_ID)
            }
        }

    @Test
    fun `on UnlockClick for empty password should display error dialog`() {
        val password = ""
        val initialState = DEFAULT_STATE.copy(
            input = password,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
        )
        val viewModel = createViewModel(state = initialState)

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    BitwardenString.an_error_has_occurred.asText(),
                    BitwardenString.validation_field_required.asText(
                        initialState.vaultUnlockType.unlockScreenInputLabel,
                    ),
                ),
            ),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `on UnlockClick for password unlock should display error dialog on AuthenticationError`() {
        val password = "abcd1234"
        val initialState = DEFAULT_STATE.copy(
            input = password,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
        )
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithMasterPassword(password)
        } returns VaultUnlockResult.AuthenticationError(error = Throwable("Fail"))

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    BitwardenString.an_error_has_occurred.asText(),
                    BitwardenString.invalid_master_password.asText(),
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithMasterPassword(password)
        }
    }

    @Test
    fun `on UnlockClick for password unlock should display error dialog on GenericError`() {
        val password = "abcd1234"
        val initialState = DEFAULT_STATE.copy(
            input = password,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
        )
        val viewModel = createViewModel(state = initialState)
        val error = Throwable("Fail")
        coEvery {
            vaultRepository.unlockVaultWithMasterPassword(password)
        } returns VaultUnlockResult.GenericError(error = error)

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    BitwardenString.an_error_has_occurred.asText(),
                    BitwardenString.generic_error_message.asText(),
                    throwable = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithMasterPassword(password)
        }
    }

    @Test
    fun `on UnlockClick for password unlock should say what to do on unsupported key settings`() {
        val password = "abcd1234"
        val initialState = DEFAULT_STATE.copy(
            input = password,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
        )
        val viewModel = createViewModel(state = initialState)
        val error = UnsupportedKeySettingsException("What to change")
        coEvery {
            vaultRepository.unlockVaultWithMasterPassword(password)
        } returns VaultUnlockResult.GenericError(error = error)

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)

        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    BitwardenString.an_error_has_occurred.asText(),
                    "What to change".asText(),
                    throwable = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `on UnlockClick for password unlock should display error dialog on InvalidStateError`() {
        val password = "abcd1234"
        val initialState = DEFAULT_STATE.copy(
            input = password,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
        )
        val error = Throwable("Fail")
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithMasterPassword(password)
        } returns VaultUnlockResult.InvalidStateError(error = error)

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    BitwardenString.an_error_has_occurred.asText(),
                    BitwardenString.generic_error_message.asText(),
                    throwable = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithMasterPassword(password)
        }
    }

    @Test
    fun `on UnlockClick for password unlock should clear dialog on success`() {
        val password = "abcd1234"
        val initialState = DEFAULT_STATE.copy(
            input = password,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
        )
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithMasterPassword(password)
        } returns VaultUnlockResult.Success

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(dialog = null),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithMasterPassword(password)
        }
    }

    @Test
    fun `on UnlockClick for password unlock should clear dialog when user has changed`() {
        val password = "abcd1234"
        val initialState = DEFAULT_STATE.copy(
            input = password,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
        )
        val resultFlow = bufferedMutableSharedFlow<VaultUnlockResult>()
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithMasterPassword(password)
        } coAnswers { resultFlow.first() }

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(dialog = VaultUnlockState.VaultUnlockDialog.Loading),
            viewModel.stateFlow.value,
        )

        val updatedUserId = "updatedUserId"
        mutableUserStateFlow.update {
            it?.copy(
                activeUserId = updatedUserId,
                accounts = listOf(DEFAULT_ACCOUNT.copy(userId = updatedUserId)),
            )
        }
        val error = Throwable("Fail")
        resultFlow.tryEmit(VaultUnlockResult.GenericError(error = error))

        assertEquals(
            initialState.copy(dialog = null),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithMasterPassword(password)
        }
    }

    @Test
    fun `on UnlockClick for empty PIN should display error dialog`() {
        val password = ""
        val initialState = DEFAULT_STATE.copy(
            input = password,
            vaultUnlockType = VaultUnlockType.PIN,
        )
        val viewModel = createViewModel(state = initialState)

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    BitwardenString.an_error_has_occurred.asText(),
                    BitwardenString.validation_field_required.asText(
                        initialState.vaultUnlockType.unlockScreenInputLabel,
                    ),
                ),
            ),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `on UnlockClick for PIN unlock should display error dialog on AuthenticationError`() {
        val pin = "1234"
        val initialState = DEFAULT_STATE.copy(
            input = pin,
            vaultUnlockType = VaultUnlockType.PIN,
        )
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithPin(pin)
        } returns VaultUnlockResult.AuthenticationError(error = Throwable("Fail"))

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    title = BitwardenString.an_error_has_occurred.asText(),
                    message = BitwardenString.invalid_pin.asText(),
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithPin(pin)
        }
    }

    @Test
    fun `on UnlockClick for PIN unlock should display error dialog on GenericError`() {
        val pin = "1234"
        val initialState = DEFAULT_STATE.copy(
            input = pin,
            vaultUnlockType = VaultUnlockType.PIN,
        )
        val viewModel = createViewModel(state = initialState)
        val error = Throwable("Fail")
        coEvery {
            vaultRepository.unlockVaultWithPin(pin)
        } returns VaultUnlockResult.GenericError(error = error)

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    title = BitwardenString.an_error_has_occurred.asText(),
                    message = BitwardenString.generic_error_message.asText(),
                    throwable = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithPin(pin)
        }
    }

    @Test
    fun `on UnlockClick for PIN unlock should display error dialog on InvalidStateError`() {
        val pin = "1234"
        val initialState = DEFAULT_STATE.copy(
            input = pin,
            vaultUnlockType = VaultUnlockType.PIN,
        )
        val viewModel = createViewModel(state = initialState)
        val error = Throwable("Fail")
        coEvery {
            vaultRepository.unlockVaultWithPin(pin)
        } returns VaultUnlockResult.InvalidStateError(error = error)

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    title = BitwardenString.an_error_has_occurred.asText(),
                    message = BitwardenString.generic_error_message.asText(),
                    throwable = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithPin(pin)
        }
    }

    @Test
    fun `on UnlockClick for PIN unlock should clear dialog on success`() {
        val pin = "1234"
        val initialState = DEFAULT_STATE.copy(
            input = pin,
            vaultUnlockType = VaultUnlockType.PIN,
        )
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithPin(pin)
        } returns VaultUnlockResult.Success

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(dialog = null),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithPin(pin)
        }
    }

    @Test
    fun `on UnlockClick for PIN unlock should clear dialog when user has changed`() {
        val pin = "1234"
        val initialState = DEFAULT_STATE.copy(
            input = pin,
            vaultUnlockType = VaultUnlockType.PIN,
        )
        val resultFlow = bufferedMutableSharedFlow<VaultUnlockResult>()
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithPin(pin)
        } coAnswers { resultFlow.first() }

        viewModel.trySendAction(VaultUnlockAction.UnlockClick)
        assertEquals(
            initialState.copy(dialog = VaultUnlockState.VaultUnlockDialog.Loading),
            viewModel.stateFlow.value,
        )

        val updatedUserId = "updatedUserId"
        mutableUserStateFlow.update {
            it?.copy(
                activeUserId = updatedUserId,
                accounts = listOf(DEFAULT_ACCOUNT.copy(userId = updatedUserId)),
            )
        }
        val error = Throwable("Fail")
        resultFlow.tryEmit(VaultUnlockResult.GenericError(error = error))

        assertEquals(
            initialState.copy(dialog = null),
            viewModel.stateFlow.value,
        )
        coVerify {
            vaultRepository.unlockVaultWithPin(pin)
        }
    }

    @Test
    fun `on BiometricsLockOut should log the current user out`() = runTest {
        every { authRepository.logout(reason = any()) } just runs
        val viewModel = createViewModel()

        viewModel.trySendAction(VaultUnlockAction.BiometricsLockOut)

        verify(exactly = 1) {
            authRepository.logout(reason = LogoutReason.Biometrics.Lockout)
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockSuccess should display error dialog on unlockVaultWithBiometrics AuthenticationError without clearing biometrics and allow retry`() =
        runTest {
            val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
            mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
                accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
            )
            val viewModel = createViewModel(state = initialState)
            val error = Throwable("Fail")
            coEvery {
                vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
            } returns VaultUnlockResult.AuthenticationError(error = error)

            viewModel.eventFlow.test {
                assertEquals(VaultUnlockEvent.PromptForBiometrics(CIPHER), awaitItem())

                viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

                val expectedErrorState = initialState.copy(
                    dialog = VaultUnlockState.VaultUnlockDialog.Error(
                        title = BitwardenString.an_error_has_occurred.asText(),
                        message = BitwardenString.generic_error_message.asText(),
                        throwable = error,
                    ),
                )
                assertEquals(expectedErrorState, viewModel.stateFlow.value)
                verify(exactly = 0) {
                    authRepository.clearBiometrics(userId = any())
                    bitwardenCredentialManager.isUserVerified = true
                }

                viewModel.trySendAction(VaultUnlockAction.DismissDialog)
                assertEquals(expectedErrorState.copy(dialog = null), viewModel.stateFlow.value)

                val retryCipher = mockk<Cipher>()
                every { authRepository.getOrCreateCipher(USER_ID) } returns retryCipher

                viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
                assertEquals(VaultUnlockEvent.PromptForBiometrics(retryCipher), awaitItem())

                coEvery {
                    vaultRepository.unlockVaultWithBiometrics(cipher = retryCipher)
                } returns VaultUnlockResult.Success

                viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(retryCipher))
                assertEquals(
                    expectedErrorState.copy(dialog = null),
                    viewModel.stateFlow.value,
                )
                verify(exactly = 0) {
                    authRepository.clearBiometrics(userId = any())
                    bitwardenCredentialManager.isUserVerified = true
                }
                coVerify(exactly = 1) {
                    vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
                    vaultRepository.unlockVaultWithBiometrics(cipher = retryCipher)
                }
                verify { authRepository.getOrCreateCipher(USER_ID) }
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockSuccess should preserve biometrics on the first Keystore authorization error and clear them on the second`() =
        runTest {
            val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
            mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
                accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
            )
            val viewModel = createViewModel(state = initialState)
            val error = Throwable("Fail")
            coEvery {
                vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
            } returns VaultUnlockResult.BiometricKeystoreAuthorizationError(error = error)
            every { authRepository.clearBiometrics(userId = USER_ID) } just runs

            viewModel.eventFlow.test {
                assertEquals(VaultUnlockEvent.PromptForBiometrics(CIPHER), awaitItem())

                viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

                val firstFailureState = initialState.copy(
                    keystoreAuthorizationFailureCount = 1,
                    dialog = VaultUnlockState.VaultUnlockDialog.Error(
                        title = BitwardenString.an_error_has_occurred.asText(),
                        message = BitwardenString.generic_error_message.asText(),
                        throwable = error,
                    ),
                )
                assertEquals(firstFailureState, viewModel.stateFlow.value)
                verify(exactly = 0) {
                    authRepository.clearBiometrics(userId = any())
                    bitwardenCredentialManager.isUserVerified = true
                }

                viewModel.trySendAction(VaultUnlockAction.DismissDialog)
                assertEquals(firstFailureState.copy(dialog = null), viewModel.stateFlow.value)

                val retryCipher = mockk<Cipher>()
                every { authRepository.getOrCreateCipher(USER_ID) } returns retryCipher
                coEvery {
                    vaultRepository.unlockVaultWithBiometrics(cipher = retryCipher)
                } returns VaultUnlockResult.BiometricKeystoreAuthorizationError(error = error)

                viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
                assertEquals(VaultUnlockEvent.PromptForBiometrics(retryCipher), awaitItem())

                viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(retryCipher))

                assertEquals(
                    initialState.copy(
                        isBiometricsValid = false,
                        keystoreAuthorizationFailureCount = 2,
                        dialog = VaultUnlockState.VaultUnlockDialog.Error(
                            title = BitwardenString.biometrics_failed.asText(),
                            message = BitwardenString.biometrics_decoding_failure.asText(),
                            throwable = error,
                        ),
                    ),
                    viewModel.stateFlow.value,
                )
                verify(exactly = 1) {
                    authRepository.clearBiometrics(userId = USER_ID)
                }
                verify(exactly = 0) {
                    bitwardenCredentialManager.isUserVerified = true
                }
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockSuccess should clear biometrics on a Keystore authorization error when the state already holds a prior failure`() {
        val initialState = DEFAULT_STATE.copy(
            isBiometricEnabled = true,
            keystoreAuthorizationFailureCount = 1,
        )
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
        )
        val viewModel = createViewModel(state = initialState)
        val error = Throwable("Fail")
        coEvery {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        } returns VaultUnlockResult.BiometricKeystoreAuthorizationError(error = error)
        every { authRepository.clearBiometrics(userId = USER_ID) } just runs

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

        assertEquals(
            initialState.copy(
                isBiometricsValid = false,
                keystoreAuthorizationFailureCount = 2,
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    title = BitwardenString.biometrics_failed.asText(),
                    message = BitwardenString.biometrics_decoding_failure.asText(),
                    throwable = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
        verify(exactly = 1) { authRepository.clearBiometrics(userId = USER_ID) }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockSuccess should not clear biometrics when a Keystore authorization error follows a successful unlock`() =
        runTest {
            val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
            mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
                accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
            )
            val viewModel = createViewModel(state = initialState)
            val error = Throwable("Fail")
            coEvery {
                vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
            } returns VaultUnlockResult.BiometricKeystoreAuthorizationError(error = error)
            every { authRepository.clearBiometrics(userId = any()) } just runs

            viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))
            verify(exactly = 0) { authRepository.clearBiometrics(userId = any()) }
            assertEquals(1, viewModel.stateFlow.value.keystoreAuthorizationFailureCount)

            coEvery {
                vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
            } returns VaultUnlockResult.Success
            viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))
            assertEquals(initialState.copy(dialog = null), viewModel.stateFlow.value)

            coEvery {
                vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
            } returns VaultUnlockResult.BiometricKeystoreAuthorizationError(error = error)
            viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

            assertEquals(
                initialState.copy(
                    keystoreAuthorizationFailureCount = 1,
                    dialog = VaultUnlockState.VaultUnlockDialog.Error(
                        title = BitwardenString.an_error_has_occurred.asText(),
                        message = BitwardenString.generic_error_message.asText(),
                        throwable = error,
                    ),
                ),
                viewModel.stateFlow.value,
            )
            verify(exactly = 0) { authRepository.clearBiometrics(userId = any()) }
        }

    @Test
    fun `keystore authorization failure count should reset when the active user changes`() {
        val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
        )
        val viewModel = createViewModel(state = initialState)
        val error = Throwable("Fail")
        coEvery {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        } returns VaultUnlockResult.BiometricKeystoreAuthorizationError(error = error)
        every { authRepository.clearBiometrics(userId = any()) } just runs

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))
        verify(exactly = 0) { authRepository.clearBiometrics(userId = any()) }
        assertEquals(1, viewModel.stateFlow.value.keystoreAuthorizationFailureCount)

        val updatedUserId = "updatedUserId"
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            activeUserId = updatedUserId,
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(
                    userId = updatedUserId,
                    isVaultUnlocked = false,
                    isBiometricsEnabled = true,
                ),
            ),
        )
        assertEquals(0, viewModel.stateFlow.value.keystoreAuthorizationFailureCount)

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

        verify(exactly = 0) { authRepository.clearBiometrics(userId = any()) }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockSuccess should display error dialog on unlockVaultWithBiometrics GenericError`() {
        val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
        )
        val viewModel = createViewModel(state = initialState)
        val error = Throwable("Fail")
        coEvery {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        } returns VaultUnlockResult.GenericError(error = error)

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    title = BitwardenString.an_error_has_occurred.asText(),
                    message = BitwardenString.generic_error_message.asText(),
                    throwable = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify(exactly = 1) {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockSuccess should disable biometrics and display error dialog on unlockVaultWithBiometrics BiometricDecodingError`() {
        val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
        )
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        } returns VaultUnlockResult.BiometricDecodingError(error = Throwable("Fail"))
        every { authRepository.clearBiometrics(userId = USER_ID) } just runs

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

        assertEquals(
            initialState.copy(
                isBiometricsValid = false,
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    title = BitwardenString.biometrics_failed.asText(),
                    message = BitwardenString.biometrics_decoding_failure.asText(),
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify(exactly = 1) {
            authRepository.clearBiometrics(userId = USER_ID)
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on BiometricsUnlockSuccess should display error dialog on unlockVaultWithBiometrics InvalidStateError`() {
        val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
        )
        val viewModel = createViewModel(state = initialState)
        val error = Throwable("Fail")
        coEvery {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        } returns VaultUnlockResult.InvalidStateError(error = error)

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

        assertEquals(
            initialState.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.Error(
                    title = BitwardenString.an_error_has_occurred.asText(),
                    message = BitwardenString.generic_error_message.asText(),
                    throwable = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
        coVerify(exactly = 1) {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        }
    }

    @Test
    fun `on BiometricsUnlockSuccess should clear dialog on unlockVaultWithBiometrics success`() {
        val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
        )
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        } returns VaultUnlockResult.Success

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

        assertEquals(
            initialState.copy(dialog = null),
            viewModel.stateFlow.value,
        )
        coVerify(exactly = 1) {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        }
    }

    @Test
    fun `on BiometricsUnlockSuccess should clear dialog when user has changed`() {
        val initialState = DEFAULT_STATE.copy(isBiometricEnabled = true)
        mutableUserStateFlow.value = DEFAULT_USER_STATE.copy(
            accounts = listOf(DEFAULT_ACCOUNT.copy(isBiometricsEnabled = true)),
        )
        val resultFlow = bufferedMutableSharedFlow<VaultUnlockResult>()
        val viewModel = createViewModel(state = initialState)
        coEvery {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        } coAnswers { resultFlow.first() }

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

        assertEquals(
            initialState.copy(dialog = VaultUnlockState.VaultUnlockDialog.Loading),
            viewModel.stateFlow.value,
        )
        val updatedUserId = "updatedUserId"
        mutableUserStateFlow.update {
            it?.copy(
                activeUserId = updatedUserId,
                accounts = listOf(DEFAULT_ACCOUNT.copy(userId = updatedUserId)),
            )
        }
        val error = Throwable("Fail")
        resultFlow.tryEmit(VaultUnlockResult.GenericError(error = error))
        assertEquals(initialState.copy(dialog = null), viewModel.stateFlow.value)
        coVerify(exactly = 1) {
            vaultRepository.unlockVaultWithBiometrics(cipher = CIPHER)
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on ReceiveVaultUnlockResult should set FIDO 2 user verification state to verified when result is Success`() {
        val viewModel = createViewModel(
            state = DEFAULT_STATE.copy(
                getCredentialsRequest = mockk(relaxed = true),
            ),
        )
        viewModel.trySendAction(
            VaultUnlockAction.Internal.ReceiveVaultUnlockResult(
                userId = "activeUserId",
                vaultUnlockResult = VaultUnlockResult.Success,
                isBiometricLogin = true,
            ),
        )

        verify { bitwardenCredentialManager.isUserVerified = true }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on ReceiveVaultUnlockResult should set FIDO 2 user verification state to not verified when result is not Success`() {
        val viewModel = createViewModel()

        viewModel.trySendAction(
            VaultUnlockAction.Internal.ReceiveVaultUnlockResult(
                userId = "activeUserId",
                vaultUnlockResult = VaultUnlockResult.InvalidStateError(error = null),
                isBiometricLogin = false,
            ),
        )

        verify { bitwardenCredentialManager.isUserVerified = false }
    }

    @Test
    fun `on BiometricsNoLongerSupported should show correct dialog state`() {
        val viewModel = createViewModel()
        viewModel.trySendAction(VaultUnlockAction.BiometricsNoLongerSupported)
        assertEquals(
            DEFAULT_STATE.copy(
                dialog = VaultUnlockState.VaultUnlockDialog.BiometricsNoLongerSupported,
            ),
            viewModel.stateFlow.value,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on DismissBiometricsNoLongerSupportedDialog should dismiss dialog state and log the user out`() {
        val viewModel = createViewModel()
        viewModel.trySendAction(VaultUnlockAction.DismissBiometricsNoLongerSupportedDialog)
        assertEquals(
            DEFAULT_STATE.copy(
                dialog = null,
            ),
            viewModel.stateFlow.value,
        )
        verify(exactly = 1) {
            authRepository.logout(reason = LogoutReason.Biometrics.NoLongerSupported)
            authRepository.hasPendingAccountAddition = true
        }
    }

    @Test
    fun `keyring biometrics uses VaultUserKeyStore and drops late callback after user switch`() =
        runTest {
            val keyringIssuer = "https://id.krotri.app"
            val keyringScope = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = keyringIssuer,
                orgId = "org-1",
                userId = "ky-1",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val keyringAccountStore = mockk<VaultKeyringAccountStore> {
                every { accessPause(any()) } returns null
                every { isKeyringAccount(USER_ID) } returns true
                every { hasKeyringWrap(USER_ID) } returns true
                every { isKeyringAccount("otherUserId") } returns false
                every { hasKeyringWrap("otherUserId") } returns false
                every { getAccountKind(USER_ID) } returns
                    VaultKeyringAccountStore.KeyringAccountIdentity(
                        vaultUserUuid = USER_ID,
                        issuer = keyringIssuer,
                        orgId = "org-1",
                        kyUserId = "ky-1",
                    )
                every { getRecordScope(USER_ID) } returns keyringScope
            }
            val keyringUserKeyStore = mockk<VaultUserKeyStore> {
                every { changesFlow } returns MutableStateFlow(0L)
                every { hasCachedKeyFor(USER_ID, keyringIssuer) } returns true
                every { prepareUnlock(USER_ID, keyringIssuer) } returns
                    VaultUserKeyStore.PrepareResult.Ready(CIPHER)
            }
            val keyringAccount = DEFAULT_ACCOUNT.copy(
                hasMasterPassword = false,
                isBiometricsEnabled = true,
                hasKeyringWrap = true,
            )
            val otherAccount = DEFAULT_ACCOUNT.copy(
                userId = "otherUserId",
                email = "other@bitwarden.com",
                hasKeyringWrap = false,
            )
            mutableUserStateFlow.value = UserState(
                activeUserId = USER_ID,
                accounts = listOf(keyringAccount, otherAccount),
            )

            val viewModel = VaultUnlockViewModel(
                route = AuthGraph.VaultUnlockRoute(unlockType = UnlockType.STANDARD),
                savedStateHandle = SavedStateHandle(),
                authRepository = authRepository,
                vaultRepo = vaultRepository,
                bitwardenCredentialManager = bitwardenCredentialManager,
                specialCircumstanceManager = specialCircumstanceManager,
                appResumeManager = appResumeManager,
                vaultLockManager = vaultLockManager,
                vaultUserKeyStore = keyringUserKeyStore,
                vaultKeyringAccountStore = keyringAccountStore,
                vaultKeyringSignInCoordinator = defaultKeyringCoordinator,
                vaultAppLinksPreflightClient = defaultPreflightClient,
                dispatcherManager = FakeDispatcherManager(),
            )

            viewModel.eventFlow.test {
                assertEquals(VaultUnlockEvent.PromptForBiometrics(CIPHER, true), awaitItem())
            }
            // Legacy cipher path must NEVER be invoked for a keyring account.
            verify(exactly = 0) {
                authRepository.getOrCreateCipher(USER_ID)
                authRepository.clearBiometrics(USER_ID)
            }

            // Switch active account while prompt is open, then deliver late biometric callback.
            mutableUserStateFlow.value = UserState(
                activeUserId = "otherUserId",
                accounts = listOf(keyringAccount, otherAccount),
            )
            viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))

            // Late callback must be dropped without finishing unlock or unlocking the wrong user.
            verify(exactly = 0) {
                keyringUserKeyStore.finishUnlock(any(), any())
            }
            coVerify(exactly = 0) {
                vaultRepository.unlockVaultWithKeyringKey(any())
                vaultRepository.unlockVaultWithBiometrics(any())
            }
        }

    @Test
    fun `account switch during suspended keyring unlock re-locks account A and preserves B UI`() =
        runTest {
            val keyringIssuer = "https://id.krotri.app"
            val scopeA = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = keyringIssuer,
                orgId = "org-1",
                userId = "ky-A",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val keyringAccountStore = mockk<VaultKeyringAccountStore> {
                every { accessPause(any()) } returns null
                every { isKeyringAccount(USER_ID) } returns true
                every { hasKeyringWrap(USER_ID) } returns true
                every { isKeyringAccount("userB") } returns false
                every { hasKeyringWrap("userB") } returns false
                every { getAccountKind(USER_ID) } returns
                    VaultKeyringAccountStore.KeyringAccountIdentity(
                        vaultUserUuid = USER_ID,
                        issuer = keyringIssuer,
                        orgId = "org-1",
                        kyUserId = "ky-A",
                    )
                every { getRecordScope(USER_ID) } returns scopeA
            }
            val verifiedKey = mockk<com.x8bit.bitwarden.ky.keyring.KeyringVerifiedUserKey>(
                relaxed = true,
            )
            val keyringUserKeyStore = mockk<VaultUserKeyStore> {
                every { changesFlow } returns MutableStateFlow(0L)
                every { hasCachedKeyFor(USER_ID, keyringIssuer) } returns true
                every { prepareUnlock(USER_ID, keyringIssuer) } returns
                    VaultUserKeyStore.PrepareResult.Ready(CIPHER)
                every { finishUnlock(CIPHER, scopeA) } returns
                    VaultUserKeyStore.DecryptResult.Success(verifiedKey)
            }
            val unlockStarted = CompletableDeferred<Unit>()
            val finishUnlockDeferred = CompletableDeferred<VaultUnlockResult>()
            var capturedIsStillCurrent: (() -> Boolean)? = null
            val localVaultRepo = mockk<VaultRepository>(relaxed = true) {
                coEvery { unlockVaultWithKeyringKey(verifiedKey, any()) } coAnswers {
                    capturedIsStillCurrent = secondArg()
                    assertTrue(capturedIsStillCurrent!!.invoke())
                    unlockStarted.complete(Unit)
                    finishUnlockDeferred.await()
                }
            }
            val accountA = DEFAULT_ACCOUNT.copy(
                userId = USER_ID,
                email = "a@krotri.app",
                isVaultUnlocked = false,
                hasMasterPassword = false,
                isBiometricsEnabled = true,
                hasKeyringWrap = true,
            )
            val accountB = DEFAULT_ACCOUNT.copy(
                userId = "userB",
                email = "b@bitwarden.com",
                isVaultUnlocked = false,
                hasMasterPassword = true,
                isBiometricsEnabled = false,
                hasKeyringWrap = false,
            )
            mutableUserStateFlow.value = UserState(
                activeUserId = USER_ID,
                accounts = listOf(accountA, accountB),
            )

            val viewModel = VaultUnlockViewModel(
                route = AuthGraph.VaultUnlockRoute(unlockType = UnlockType.STANDARD),
                savedStateHandle = SavedStateHandle(),
                authRepository = authRepository,
                vaultRepo = localVaultRepo,
                bitwardenCredentialManager = bitwardenCredentialManager,
                specialCircumstanceManager = specialCircumstanceManager,
                appResumeManager = appResumeManager,
                vaultLockManager = vaultLockManager,
                vaultUserKeyStore = keyringUserKeyStore,
                vaultKeyringAccountStore = keyringAccountStore,
                vaultKeyringSignInCoordinator = defaultKeyringCoordinator,
                vaultAppLinksPreflightClient = defaultPreflightClient,
                dispatcherManager = FakeDispatcherManager(),
            )

            // Trigger biometric unlock on A; it suspends inside unlockVaultWithKeyringKey.
            viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))
            unlockStarted.await()

            // Switch active account A -> B while SDK init is suspended.
            mutableUserStateFlow.value = UserState(
                activeUserId = "userB",
                accounts = listOf(accountA, accountB),
            )
            val stateOnB = viewModel.stateFlow.value
            assertEquals("userB", stateOnB.userId)
            assertFalse(capturedIsStillCurrent!!.invoke())

            // Complete suspended SDK unlock for A -> must immediately re-lock A and keep B intact.
            finishUnlockDeferred.complete(VaultUnlockResult.Success)
            verify(exactly = 1) {
                localVaultRepo.lockVault(userId = USER_ID, isUserInitiated = false)
            }
            assertEquals("userB", viewModel.stateFlow.value.userId)
            assertEquals(stateOnB.dialog, viewModel.stateFlow.value.dialog)
        }

    @Test
    fun `switch A to B to A during suspended keyring unlock re-locks A via generation check`() =
        runTest {
            val keyringIssuer = "https://id.krotri.app"
            val scopeA = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = keyringIssuer,
                orgId = "org-1",
                userId = "ky-A",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val keyringAccountStore = mockk<VaultKeyringAccountStore> {
                every { accessPause(any()) } returns null
                every { isKeyringAccount(USER_ID) } returns true
                every { hasKeyringWrap(USER_ID) } returns true
                every { isKeyringAccount("userB") } returns false
                every { hasKeyringWrap("userB") } returns false
                every { getAccountKind(USER_ID) } returns
                    VaultKeyringAccountStore.KeyringAccountIdentity(
                        vaultUserUuid = USER_ID,
                        issuer = keyringIssuer,
                        orgId = "org-1",
                        kyUserId = "ky-A",
                    )
                every { getRecordScope(USER_ID) } returns scopeA
            }
            val verifiedKey = mockk<com.x8bit.bitwarden.ky.keyring.KeyringVerifiedUserKey>(
                relaxed = true,
            )
            val keyringUserKeyStore = mockk<VaultUserKeyStore> {
                every { changesFlow } returns MutableStateFlow(0L)
                every { hasCachedKeyFor(USER_ID, keyringIssuer) } returns true
                every { prepareUnlock(USER_ID, keyringIssuer) } returns
                    VaultUserKeyStore.PrepareResult.Ready(CIPHER)
                every { finishUnlock(CIPHER, scopeA) } returns
                    VaultUserKeyStore.DecryptResult.Success(verifiedKey)
            }
            val unlockStarted = CompletableDeferred<Unit>()
            val finishUnlockDeferred = CompletableDeferred<VaultUnlockResult>()
            var capturedIsStillCurrent: (() -> Boolean)? = null
            val localVaultRepo = mockk<VaultRepository>(relaxed = true) {
                coEvery { unlockVaultWithKeyringKey(verifiedKey, any()) } coAnswers {
                    capturedIsStillCurrent = secondArg()
                    assertTrue(capturedIsStillCurrent!!.invoke())
                    unlockStarted.complete(Unit)
                    finishUnlockDeferred.await()
                }
            }
            val accountA = DEFAULT_ACCOUNT.copy(
                userId = USER_ID,
                email = "a@krotri.app",
                isVaultUnlocked = false,
                hasMasterPassword = false,
                isBiometricsEnabled = true,
                hasKeyringWrap = true,
            )
            val accountB = DEFAULT_ACCOUNT.copy(
                userId = "userB",
                email = "b@bitwarden.com",
                isVaultUnlocked = false,
                hasMasterPassword = true,
                isBiometricsEnabled = false,
                hasKeyringWrap = false,
            )
            mutableUserStateFlow.value = UserState(
                activeUserId = USER_ID,
                accounts = listOf(accountA, accountB),
            )

            val viewModel = VaultUnlockViewModel(
                route = AuthGraph.VaultUnlockRoute(unlockType = UnlockType.STANDARD),
                savedStateHandle = SavedStateHandle(),
                authRepository = authRepository,
                vaultRepo = localVaultRepo,
                bitwardenCredentialManager = bitwardenCredentialManager,
                specialCircumstanceManager = specialCircumstanceManager,
                appResumeManager = appResumeManager,
                vaultLockManager = vaultLockManager,
                vaultUserKeyStore = keyringUserKeyStore,
                vaultKeyringAccountStore = keyringAccountStore,
                vaultKeyringSignInCoordinator = defaultKeyringCoordinator,
                vaultAppLinksPreflightClient = defaultPreflightClient,
                dispatcherManager = FakeDispatcherManager(),
            )

            viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))
            unlockStarted.await()

            // Switch A -> B -> A while SDK unlock is suspended; generation changes 0 -> 1 -> 2.
            mutableUserStateFlow.value = UserState(
                activeUserId = "userB",
                accounts = listOf(accountA, accountB),
            )
            mutableUserStateFlow.value = UserState(
                activeUserId = USER_ID,
                accounts = listOf(accountA, accountB),
            )
            assertFalse(capturedIsStillCurrent!!.invoke())

            finishUnlockDeferred.complete(VaultUnlockResult.InvalidStateError(null))
            verify(exactly = 0) {
                localVaultRepo.lockVault(userId = USER_ID, isUserInitiated = false)
            }
            assertEquals(null, viewModel.stateFlow.value.dialog)
        }

    @Test
    @Suppress("MaxLineLength")
    fun `Tier 2 wipe during paused keyring SDK initialization invalidates unlock and keeps vault locked`() =
        runTest {
            val keyringIssuer = "https://id.krotri.app"
            val scopeA = VaultUserKeyRecordFormat.Scope(
                packageName = "org.kysecurity.vault",
                issuer = keyringIssuer,
                orgId = "org-1",
                userId = "ky-A",
                vaultUserUuid = USER_ID,
                keyVersion = 1,
            )
            val keyringAccountStore = mockk<VaultKeyringAccountStore> {
                every { accessPause(any()) } returns null
                every { isKeyringAccount(USER_ID) } returns true
                every { hasKeyringWrap(USER_ID) } returns true
                every { getAccountKind(USER_ID) } returns
                    VaultKeyringAccountStore.KeyringAccountIdentity(
                        vaultUserUuid = USER_ID,
                        issuer = keyringIssuer,
                        orgId = "org-1",
                        kyUserId = "ky-A",
                    )
                every { getRecordScope(USER_ID) } returns scopeA
            }
            val verifiedKey = mockk<com.x8bit.bitwarden.ky.keyring.KeyringVerifiedUserKey>(
                relaxed = true,
            )
            val cacheRevisionFlow = MutableStateFlow(1L)
            val keyringUserKeyStore = mockk<VaultUserKeyStore> {
                every { changesFlow } returns cacheRevisionFlow
                every { hasCachedKeyFor(USER_ID, keyringIssuer) } returns true
                every { prepareUnlock(USER_ID, keyringIssuer) } returns
                    VaultUserKeyStore.PrepareResult.Ready(CIPHER)
                every { finishUnlock(CIPHER, scopeA) } returns
                    VaultUserKeyStore.DecryptResult.Success(verifiedKey)
            }
            val unlockStarted = CompletableDeferred<Unit>()
            val finishUnlockDeferred = CompletableDeferred<Unit>()
            var capturedIsStillCurrent: (() -> Boolean)? = null
            var publishedUnlocked = false
            val localVaultRepo = mockk<VaultRepository>(relaxed = true) {
                coEvery { unlockVaultWithKeyringKey(verifiedKey, any()) } coAnswers {
                    capturedIsStillCurrent = secondArg()
                    assertTrue(capturedIsStillCurrent!!.invoke())
                    unlockStarted.complete(Unit)
                    finishUnlockDeferred.await()
                    if (!capturedIsStillCurrent!!.invoke()) {
                        VaultUnlockResult.InvalidStateError(null)
                    } else {
                        publishedUnlocked = true
                        VaultUnlockResult.Success
                    }
                }
            }
            val accountA = DEFAULT_ACCOUNT.copy(
                userId = USER_ID,
                email = "a@krotri.app",
                isLoggedIn = true,
                isVaultUnlocked = false,
                hasMasterPassword = false,
                isBiometricsEnabled = true,
                hasKeyringWrap = true,
            )
            mutableUserStateFlow.value = UserState(
                activeUserId = USER_ID,
                accounts = listOf(accountA),
            )

            val viewModel = VaultUnlockViewModel(
                route = AuthGraph.VaultUnlockRoute(unlockType = UnlockType.STANDARD),
                savedStateHandle = SavedStateHandle(),
                authRepository = authRepository,
                vaultRepo = localVaultRepo,
                bitwardenCredentialManager = bitwardenCredentialManager,
                specialCircumstanceManager = specialCircumstanceManager,
                appResumeManager = appResumeManager,
                vaultLockManager = vaultLockManager,
                vaultUserKeyStore = keyringUserKeyStore,
                vaultKeyringAccountStore = keyringAccountStore,
                vaultKeyringSignInCoordinator = defaultKeyringCoordinator,
                vaultAppLinksPreflightClient = defaultPreflightClient,
                dispatcherManager = FakeDispatcherManager(),
            )

            viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockSuccess(CIPHER))
            unlockStarted.await()

            // Simulate Tier 2 wipe for the same active account (bumps cached key revision and
            // clears tokens while activeUserId and accountGeneration remain unchanged).
            cacheRevisionFlow.value = 2L
            assertFalse(capturedIsStillCurrent!!.invoke())

            // Even if cache revision stayed equal, clearing tokens (isLoggedIn = false) also
            // invalidates the in-flight unlock.
            cacheRevisionFlow.value = 1L
            mutableUserStateFlow.value = UserState(
                activeUserId = USER_ID,
                accounts = listOf(accountA.copy(isLoggedIn = false)),
            )
            assertFalse(capturedIsStillCurrent!!.invoke())

            cacheRevisionFlow.value = 2L
            finishUnlockDeferred.complete(Unit)
            assertFalse(publishedUnlocked)
            assertEquals(null, viewModel.stateFlow.value.dialog)
        }

    @Test
    fun `a Krotri sign-in error is shown to its own account only`() = runTest {
        val viewModel = createViewModel()
        every { authRepository.activeUserId } returns "otherUserId"
        val error = VaultKeyringSignInCoordinator.SignInState.Error(
            code = VaultKeyringErrorCode.UNAVAILABLE,
            message = "message",
            accountId = USER_ID,
        )
        mutableKrotriSignInStateFlow.value = error
        assertEquals(null, viewModel.stateFlow.value.dialog)

        mutableKrotriSignInStateFlow.value = VaultKeyringSignInCoordinator.SignInState.Idle
        every { authRepository.activeUserId } returns USER_ID
        mutableKrotriSignInStateFlow.value = error
        assertEquals(
            VaultUnlockState.VaultUnlockDialog.Error(
                title = BitwardenString.an_error_has_occurred.asText(),
                message = "message".asText(),
            ),
            viewModel.stateFlow.value.dialog,
        )
    }

    @Test
    fun `keyring anomaly recovery runs preflight and calls recoverAnomalyAndStartSignIn`() =
        runTest {
            val chrome = VaultBrowserAllowList.ENTRIES.first()
            val coordinator = mockk<VaultKeyringSignInCoordinator>(relaxed = true) {
                every { stateFlow } returns mutableKrotriSignInStateFlow
                every { isKeyringAnomaly(USER_ID) } returns true
                coEvery { recoverAnomalyAndStartSignIn(USER_ID, any()) } returns
                    VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl(
                        "https://id.krotri.app/oauth/authorize?state=recover",
                    )
            }
            val preflight = mockk<VaultAppLinksPreflightClient>(relaxed = true) {
                every { isHostedBrand } returns true
                every { isHostedKrotriEnvironment(any()) } returns true
                every { checkAppLinks() } returns VaultAppLinksPreflight.AppLinkStatus.Verified
                every { resolvePinnedBrowserSelection() } returns
                    VaultBrowserSelection.Direct(chrome)
            }
            val keyringAccountStore = mockk<VaultKeyringAccountStore>(relaxed = true) {
                every { accessPause(any()) } returns null
                every { isKeyringAccount(USER_ID) } returns true
                every { hasValidKindRecord(USER_ID) } returns false
            }
            val anomalyAccount = DEFAULT_ACCOUNT.copy(
                userId = USER_ID,
                email = "anomaly@krotri.app",
                environment = Environment.SelfHosted(
                    EnvironmentUrlDataJson(base = "https://vault.krotri.app"),
                ),
                isVaultUnlocked = false,
                hasMasterPassword = false,
                isBiometricsEnabled = false,
                hasKeyringWrap = true,
            )
            mutableUserStateFlow.value = UserState(
                activeUserId = USER_ID,
                accounts = listOf(anomalyAccount),
            )

            val viewModel = VaultUnlockViewModel(
                route = AuthGraph.VaultUnlockRoute(unlockType = UnlockType.STANDARD),
                savedStateHandle = SavedStateHandle(),
                authRepository = authRepository,
                vaultRepo = vaultRepository,
                bitwardenCredentialManager = bitwardenCredentialManager,
                specialCircumstanceManager = specialCircumstanceManager,
                appResumeManager = appResumeManager,
                vaultLockManager = vaultLockManager,
                vaultUserKeyStore = mockk(relaxed = true),
                vaultKeyringAccountStore = keyringAccountStore,
                vaultKeyringSignInCoordinator = coordinator,
                vaultAppLinksPreflightClient = preflight,
                dispatcherManager = FakeDispatcherManager(),
            )

            assertEquals(true, viewModel.stateFlow.value.hasKeyringAnomaly)
            assertEquals(true, viewModel.stateFlow.value.isKrotriUnlockAvailable)
            assertEquals(true, viewModel.stateFlow.value.hideInput)

            viewModel.eventFlow.test {
                viewModel.trySendAction(VaultUnlockAction.RecoverKeyringAnomalyClick)
                assertEquals(
                    VaultUnlockEvent.LaunchKrotriCustomTab(
                        browserPackage = chrome.packageName,
                        authorizeUrl = "https://id.krotri.app/oauth/authorize?state=recover",
                    ),
                    awaitItem(),
                )
            }
            coVerify(exactly = 1) {
                coordinator.recoverAnomalyAndStartSignIn(USER_ID, any())
            }
            assertEquals(KeyringSignInDialog.InProgress, viewModel.stateFlow.value.keyringDialog)

            viewModel.trySendAction(VaultUnlockAction.CancelKrotriSignInClick)
            verify(exactly = 1) { coordinator.cancelSignIn() }
            assertEquals(null, viewModel.stateFlow.value.keyringDialog)
        }

    @Test
    fun `refused keyring account offers no biometrics and does not ask the server again`() {
        val store = createKeyringStore()
        store.recordRefusal(USER_ID)

        val viewModel = createKeyringViewModel(store = store)

        assertEquals(
            VaultKeyringAccountStore.AccessPause.REFUSED,
            viewModel.stateFlow.value.accessPause,
        )
        assertEquals(false, viewModel.stateFlow.value.isBiometricsValid)
        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
        verify(exactly = 0) { authRepository.refreshAccessTokenSynchronously(any()) }
    }

    @Test
    fun `keyring account paused by an outage unlocks again once the server answers`() = runTest {
        var nowMs = 0L
        val store = createKeyringStore { nowMs }
        nowMs = VaultAccessClock.LIMIT_MS
        every { authRepository.refreshAccessTokenSynchronously(USER_ID) } returns
            IOException("offline").asFailure()

        val offlineState = createKeyringViewModel(store = store).stateFlow.value
        assertEquals(VaultKeyringAccountStore.AccessPause.OUTAGE, offlineState.accessPause)
        assertEquals(false, offlineState.isBiometricsValid)

        every { authRepository.refreshAccessTokenSynchronously(USER_ID) } answers {
            store.acceptNow(USER_ID)
            "token".asSuccess()
        }
        val onlineState = createKeyringViewModel(store = store).stateFlow.value
        assertEquals(null, onlineState.accessPause)
        assertEquals(true, onlineState.isBiometricsValid)
    }

    @Test
    fun `keyring account waits after a restart of the phone and opens once the server answers`() {
        var boot = 1
        createKeyringStore(boot = { boot })
        boot = 2
        // The app was started again too: only what is on the disk is left.
        val store = createKeyringStore(boot = { boot }, isSignedIn = false)
        every { authRepository.refreshAccessTokenSynchronously(USER_ID) } returns
            IOException("offline").asFailure()

        val viewModel = createKeyringViewModel(store = store)
        listOf(IOException("offline"), IllegalStateException("HTTP 503")).forEach { answer ->
            every { authRepository.refreshAccessTokenSynchronously(USER_ID) } returns
                answer.asFailure()
            viewModel.trySendAction(VaultUnlockAction.Resumed)
            val state = viewModel.stateFlow.value
            assertEquals(VaultKeyringAccountStore.AccessPause.RESTART, state.accessPause)
            assertEquals(false, state.isBiometricsValid)
        }

        every { authRepository.refreshAccessTokenSynchronously(USER_ID) } answers {
            store.acceptNow(USER_ID)
            "token".asSuccess()
        }
        viewModel.trySendAction(VaultUnlockAction.Resumed)
        assertEquals(null, viewModel.stateFlow.value.accessPause)
        assertEquals(true, viewModel.stateFlow.value.isBiometricsValid)
        verify(exactly = 0) { authRepository.logout(userId = any(), reason = any()) }
    }

    @Test
    fun `access that ends while the screen is open is shown and asked for again on return`() {
        var nowMs = 0L
        val store = createKeyringStore { nowMs }
        every { authRepository.refreshAccessTokenSynchronously(USER_ID) } returns
            IOException("offline").asFailure()
        val viewModel = createKeyringViewModel(store = store)
        viewModel.trySendAction(VaultUnlockAction.Resumed)
        assertEquals(null, viewModel.stateFlow.value.accessPause)
        verify(exactly = 0) { authRepository.refreshAccessTokenSynchronously(any()) }

        nowMs = VaultAccessClock.LIMIT_MS
        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
        assertEquals(
            VaultKeyringAccountStore.AccessPause.OUTAGE,
            viewModel.stateFlow.value.accessPause,
        )
        verify(exactly = 1) { authRepository.refreshAccessTokenSynchronously(USER_ID) }

        every { authRepository.refreshAccessTokenSynchronously(USER_ID) } answers {
            store.acceptNow(USER_ID)
            "token".asSuccess()
        }
        viewModel.trySendAction(VaultUnlockAction.Resumed)
        assertEquals(null, viewModel.stateFlow.value.accessPause)
        assertEquals(true, viewModel.stateFlow.value.isBiometricsValid)
    }

    @Test
    fun `keyring biometrics stay on offer while the Keystore is unavailable`() {
        val viewModel = createKeyringViewModel(
            store = createKeyringStore(),
            prepareResult = VaultUserKeyStore.PrepareResult.Unavailable,
        )

        viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)

        val state = viewModel.stateFlow.value
        assertEquals(true, state.isBiometricsValid)
        assertEquals(
            VaultUnlockState.VaultUnlockDialog.Error(
                title = BitwardenString.an_error_has_occurred.asText(),
                message = BitwardenString.generic_error_message.asText(),
            ),
            state.dialog,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `keyring account asks for the fingerprint or the device PIN on opening and on click`() =
        runTest {
            val viewModel = createKeyringViewModel(store = createKeyringStore())
            assertTrue(viewModel.stateFlow.value.isKeyringAccount)
            viewModel.eventFlow.test {
                val event = VaultUnlockEvent.PromptForBiometrics(
                    cipher = CIPHER,
                    isDeviceCredentialAllowed = true,
                )
                // Once for the screen and once for the first user state.
                assertEquals(event, awaitItem())
                assertEquals(event, awaitItem())
                viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
                assertEquals(event, awaitItem())
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `keyring account without a usable cached key is offered the sign-in and stays signed in`() =
        runTest {
            every { defaultPreflightClient.isHostedBrand } returns true
            every { defaultPreflightClient.isHostedKrotriEnvironment(any()) } returns true
            listOf(
                VaultUserKeyStore.PrepareResult.NoDeviceLock,
                VaultUserKeyStore.PrepareResult.Invalidated,
                VaultUserKeyStore.PrepareResult.DifferentAccount,
            ).forEach { result ->
                // On opening, also when the screen comes from a lock.
                listOf(false, true).forEach { isFromLockFlow ->
                    every { vaultLockManager.isFromLockFlow } returns isFromLockFlow
                    val viewModel = createKeyringViewModel(
                        store = createKeyringStore(),
                        prepareResult = result,
                    )
                    viewModel.eventFlow.test { expectNoEvents() }
                    assertKeyringSignInOnly(viewModel.stateFlow.value)
                }

                every { vaultLockManager.isFromLockFlow } returns false
                // On click, when the lock screen went away while the screen was open.
                var current: VaultUserKeyStore.PrepareResult =
                    VaultUserKeyStore.PrepareResult.Ready(CIPHER)
                val viewModel = createKeyringViewModel(
                    store = createKeyringStore(),
                    prepare = { current },
                )
                viewModel.eventFlow.test {
                    skipItems(2)
                    current = result
                    viewModel.trySendAction(VaultUnlockAction.BiometricsUnlockClick)
                    expectNoEvents()
                }
                assertKeyringSignInOnly(viewModel.stateFlow.value)
            }
            verify(exactly = 0) { authRepository.logout(userId = any(), reason = any()) }
        }

    @Test
    fun `keyring account does not prompt by itself after a lock`() = runTest {
        every { vaultLockManager.isFromLockFlow } returns true
        val viewModel = createKeyringViewModel(store = createKeyringStore())
        viewModel.eventFlow.test { expectNoEvents() }
        assertTrue(viewModel.stateFlow.value.showBiometricLogin)
    }

    private fun assertKeyringSignInOnly(state: VaultUnlockState) {
        assertFalse(state.showBiometricLogin)
        assertTrue(state.showBiometricInvalidatedMessage)
        assertTrue(state.isKrotriUnlockAvailable)
        assertFalse(state.requiresBiometricsLogin)
        assertNull(state.dialog)
    }

    private fun createKeyringStore(
        boot: () -> Int = { 1 },
        isSignedIn: Boolean = true,
        nowMs: () -> Long = { 0L },
    ): VaultKeyringAccountStore =
        VaultKeyringAccountStore(
            prefs = FakeSharedPreferences(),
            packageName = "org.kysecurity.vault",
            accessClock = VaultAccessClock(
                dir = tempDir,
                now = { VaultAccessClock.PhoneTime(nowMs(), boot()) },
            ),
        ).apply {
            registerOrVerifyAccount(
                VaultKeyringAccountStore.KeyringAccountMetadata(
                    vaultUserUuid = USER_ID,
                    issuer = "https://id.krotri.app",
                    orgId = "org-1",
                    kyUserId = "ky-1",
                    keyVersion = 1,
                    hasMasterPassword = false,
                ),
            )
            if (isSignedIn) completeSignIn(USER_ID)
        }

    private fun createKeyringViewModel(
        store: VaultKeyringAccountStore,
        prepareResult: VaultUserKeyStore.PrepareResult =
            VaultUserKeyStore.PrepareResult.Ready(CIPHER),
        prepare: () -> VaultUserKeyStore.PrepareResult = { prepareResult },
    ): VaultUnlockViewModel {
        mutableUserStateFlow.value = UserState(
            activeUserId = USER_ID,
            accounts = listOf(
                DEFAULT_ACCOUNT.copy(
                    isVaultUnlocked = false,
                    hasMasterPassword = false,
                    isBiometricsEnabled = true,
                    hasKeyringWrap = true,
                ),
            ),
        )
        return VaultUnlockViewModel(
            route = AuthGraph.VaultUnlockRoute(unlockType = UnlockType.STANDARD),
            savedStateHandle = SavedStateHandle(),
            authRepository = authRepository,
            vaultRepo = vaultRepository,
            bitwardenCredentialManager = bitwardenCredentialManager,
            specialCircumstanceManager = specialCircumstanceManager,
            appResumeManager = appResumeManager,
            vaultLockManager = vaultLockManager,
            vaultUserKeyStore = mockk {
                every { changesFlow } returns MutableStateFlow(0L)
                every { hasCachedKeyFor(any(), any()) } returns true
                every { prepareUnlock(any(), any()) } answers { prepare() }
            },
            vaultKeyringAccountStore = store,
            vaultKeyringSignInCoordinator = defaultKeyringCoordinator,
            vaultAppLinksPreflightClient = defaultPreflightClient,
            dispatcherManager = FakeDispatcherManager(),
        )
    }

    private fun createViewModel(
        state: VaultUnlockState? = null,
        unlockType: UnlockType = UnlockType.STANDARD,
        vaultRepo: VaultRepository = vaultRepository,
        lockManager: VaultLockManager = vaultLockManager,
    ): VaultUnlockViewModel = VaultUnlockViewModel(
        route = AuthGraph.VaultUnlockRoute(unlockType = unlockType),
        savedStateHandle = SavedStateHandle().apply {
            set("state", state)
        },
        authRepository = authRepository,
        vaultRepo = vaultRepo,
        bitwardenCredentialManager = bitwardenCredentialManager,
        specialCircumstanceManager = specialCircumstanceManager,
        appResumeManager = appResumeManager,
        vaultLockManager = lockManager,
        vaultUserKeyStore = mockk(relaxed = true),
        vaultKeyringAccountStore = mockk(relaxed = true) {
            every { accessPause(any()) } returns null
            every { hasKeyringWrap(any()) } returns false
            every { isKeyringAccount(any()) } returns false
        },
        vaultKeyringSignInCoordinator = defaultKeyringCoordinator,
        vaultAppLinksPreflightClient = defaultPreflightClient,
        dispatcherManager = FakeDispatcherManager(),
    )
}

private val CIPHER = mockk<Cipher>()
private const val USER_ID: String = "activeUserId"
private val DEFAULT_STATE: VaultUnlockState = VaultUnlockState(
    accountSummaries = persistentListOf(
        AccountSummary(
            userId = "activeUserId",
            name = "Active User",
            email = "active@bitwarden.com",
            avatarColorHex = "#aa00aa",
            environmentLabel = "bitwarden.com",
            isActive = true,
            isLoggedIn = true,
            isVaultUnlocked = true,
        ),
    ),
    avatarColorString = "#aa00aa",
    email = "active@bitwarden.com",
    hideInput = false,
    initials = "AU",
    dialog = null,
    environmentUrl = Environment.Prod.Us.label,
    input = "",
    isBiometricsValid = true,
    isBiometricEnabled = false,
    showAccountMenu = true,
    showBiometricInvalidatedMessage = false,
    userId = USER_ID,
    vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
    hasMasterPassword = true,
    isFromLockFlow = false,
)

private val TRUSTED_DEVICE: UserState.TrustedDevice = UserState.TrustedDevice(
    isDeviceTrusted = false,
    hasAdminApproval = false,
    hasLoginApprovingDevice = false,
    hasResetPasswordPermission = false,
)

private val DEFAULT_ACCOUNT = UserState.Account(
    userId = USER_ID,
    name = "Active User",
    email = "active@bitwarden.com",
    environment = Environment.Prod.Us,
    avatarColorHex = "#aa00aa",
    isPremium = true,
    isPremiumFromSelf = true,
    isLoggedIn = true,
    isVaultUnlocked = true,
    needsPasswordReset = false,
    isBiometricsEnabled = false,
    organizations = emptyList(),
    needsMasterPassword = false,
    trustedDevice = null,
    hasMasterPassword = true,
    isUsingKeyConnector = false,
    onboardingStatus = OnboardingStatus.COMPLETE,
    firstTimeState = FirstTimeState(showImportLoginsCard = true),
    isExportable = true,
    creationDate = null,
)

private val DEFAULT_USER_STATE = UserState(
    activeUserId = USER_ID,
    accounts = listOf(DEFAULT_ACCOUNT),
)
