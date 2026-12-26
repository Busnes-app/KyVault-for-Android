package com.x8bit.bitwarden.ui.auth.feature.landing

import androidx.lifecycle.SavedStateHandle
import app.cash.turbine.test
import com.bitwarden.core.data.manager.model.FlagKey
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.data.datasource.disk.model.ServerConfig
import com.bitwarden.data.repository.ServerConfigRepository
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.network.model.ConfigResponseJson
import com.bitwarden.ui.platform.base.BaseViewModelTest
import com.bitwarden.ui.platform.components.account.model.AccountSummary
import com.bitwarden.ui.platform.components.snackbar.model.BitwardenSnackbarData
import com.bitwarden.ui.platform.manager.snackbar.SnackbarRelayManager
import com.bitwarden.ui.platform.resource.BitwardenString
import com.bitwarden.ui.util.asText
import com.x8bit.bitwarden.data.auth.datasource.disk.model.OnboardingStatus
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.data.auth.repository.model.LogoutReason
import com.x8bit.bitwarden.data.auth.repository.model.UserState
import com.x8bit.bitwarden.data.auth.repository.model.VaultUnlockType
import com.x8bit.bitwarden.data.platform.manager.FeatureFlagManager
import com.x8bit.bitwarden.data.platform.manager.model.FirstTimeState
import com.x8bit.bitwarden.data.platform.repository.util.FakeEnvironmentRepository
import com.x8bit.bitwarden.data.vault.repository.VaultRepository
import com.x8bit.bitwarden.ky.keyring.VaultAppLinksPreflight
import com.x8bit.bitwarden.ky.keyring.VaultAppLinksPreflightClient
import com.x8bit.bitwarden.ky.keyring.VaultBrowserAllowList
import com.x8bit.bitwarden.ky.keyring.VaultBrowserSelection
import com.x8bit.bitwarden.ky.keyring.VaultInstallCandidate
import com.x8bit.bitwarden.ky.keyring.VaultKeyringErrorCode
import com.x8bit.bitwarden.ky.keyring.VaultKeyringFlowManager
import com.x8bit.bitwarden.ky.keyring.VaultKeyringSignInCoordinator
import com.x8bit.bitwarden.ui.auth.feature.keyring.KeyringBrowserChoice
import com.x8bit.bitwarden.ui.auth.feature.keyring.KeyringBrowserInstallChoice
import com.x8bit.bitwarden.ui.auth.feature.keyring.KeyringSignInDialog
import com.x8bit.bitwarden.ui.platform.model.SnackbarRelay
import com.x8bit.bitwarden.ui.vault.feature.vault.util.toAccountSummaries
import com.x8bit.bitwarden.ui.vault.feature.vault.util.toAccountSummary
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.verify
import kotlinx.collections.immutable.persistentListOf
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class LandingViewModelTest : BaseViewModelTest() {

    private val authRepository: AuthRepository = mockk(relaxed = true) {
        every { logout(any()) } just runs
    }
    private val vaultRepository: VaultRepository = mockk(relaxed = true) {
        every { lockVault(any(), any()) } just runs
    }
    private val fakeEnvironmentRepository = FakeEnvironmentRepository()
    private val mutableServerConfigFlow = MutableStateFlow<ServerConfig?>(null)
    private val serverConfigRepository: ServerConfigRepository = mockk {
        every { serverConfigStateFlow } returns mutableServerConfigFlow
    }
    private val mutableSnackbarSharedFlow = bufferedMutableSharedFlow<BitwardenSnackbarData>()
    private val snackbarRelayManager = mockk<SnackbarRelayManager<SnackbarRelay>> {
        every {
            getSnackbarDataFlow(SnackbarRelay.ENVIRONMENT_SAVED)
        } returns mutableSnackbarSharedFlow
    }
    private val mutableFedRampFlagStateFlow = MutableStateFlow(true)
    private val featureFlagManager: FeatureFlagManager = mockk {
        every { getFeatureFlagFlow(key = FlagKey.FedRamp) } returns mutableFedRampFlagStateFlow
        every {
            getFeatureFlag(key = FlagKey.FedRamp)
        } answers { mutableFedRampFlagStateFlow.value }
    }
    private val mutableKrotriSignInStateFlow =
        MutableStateFlow<VaultKeyringSignInCoordinator.SignInState>(
            VaultKeyringSignInCoordinator.SignInState.Idle,
        )
    private val vaultKeyringSignInCoordinator: VaultKeyringSignInCoordinator =
        mockk(relaxed = true) {
            every { stateFlow } returns mutableKrotriSignInStateFlow
        }
    private val defaultPreflightClient: VaultAppLinksPreflightClient = mockk(relaxed = true) {
        every { isHostedBrand } returns false
        every { hostedVaultOrigin } returns ""
        every { hostedVaultHost } returns ""
        every { isHostedKrotriEnvironment(any()) } returns false
    }

    @Test
    fun `initial state should be correct when there is no remembered email`() = runTest {
        val viewModel = createViewModel()
        viewModel.stateFlow.test {
            assertEquals(DEFAULT_STATE, awaitItem())
        }
    }

    @Test
    fun `initial state should be correct when there is a remembered email`() = runTest {
        val rememberedEmail = "remembered@gmail.com"
        val viewModel = createViewModel(rememberedEmail = rememberedEmail)
        viewModel.stateFlow.test {
            assertEquals(
                DEFAULT_STATE.copy(
                    emailInput = rememberedEmail,
                    isContinueButtonEnabled = true,
                    isRememberEmailEnabled = true,
                ),
                awaitItem(),
            )
        }
    }

    @Test
    fun `initial state should set the account summaries based on the UserState`() {
        val userState = UserState(
            activeUserId = "activeUserId",
            accounts = listOf(
                UserState.Account(
                    userId = "activeUserId",
                    name = "name",
                    email = "email",
                    avatarColorHex = "avatarColorHex",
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
        val viewModel = createViewModel(userState = userState)
        assertEquals(
            DEFAULT_STATE.copy(
                accountSummaries = userState.toAccountSummaries(),
            ),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `initial state should pull from saved state handle when present`() = runTest {
        val expectedState = DEFAULT_STATE.copy(
            emailInput = "test",
            isContinueButtonEnabled = false,
            isRememberEmailEnabled = true,
        )
        val handle = SavedStateHandle(mapOf("state" to expectedState))
        val viewModel = createViewModel(savedStateHandle = handle)
        viewModel.stateFlow.test {
            assertEquals(expectedState, awaitItem())
        }
    }

    @Test
    fun `initial state should be correct when user registration is disabled`() = runTest {
        mutableServerConfigFlow.value = createServerConfig(disableUserRegistration = true)
        val viewModel = createViewModel()
        viewModel.stateFlow.test {
            assertEquals(DEFAULT_STATE.copy(disableCreateAccount = true), awaitItem())
        }
    }

    @Test
    fun `server config changes should update state`() = runTest {
        val viewModel = createViewModel()

        viewModel.stateFlow.test {
            assertEquals(DEFAULT_STATE, awaitItem())
            mutableServerConfigFlow.value = createServerConfig(disableUserRegistration = true)
            assertEquals(DEFAULT_STATE.copy(disableCreateAccount = true), awaitItem())
            mutableServerConfigFlow.value = createServerConfig(disableUserRegistration = false)
            assertEquals(DEFAULT_STATE.copy(disableCreateAccount = false), awaitItem())
            mutableServerConfigFlow.value = createServerConfig(disableUserRegistration = true)
            assertEquals(DEFAULT_STATE.copy(disableCreateAccount = true), awaitItem())
            mutableServerConfigFlow.value = null
            assertEquals(DEFAULT_STATE.copy(disableCreateAccount = false), awaitItem())
        }
    }

    @Test
    fun `FedRAMP flag changes should update state`() = runTest {
        val viewModel = createViewModel()

        viewModel.stateFlow.test {
            assertEquals(DEFAULT_STATE, awaitItem())
            mutableFedRampFlagStateFlow.value = false
            assertEquals(DEFAULT_STATE.copy(isFedRampEnabled = false), awaitItem())
            mutableFedRampFlagStateFlow.value = true
            assertEquals(DEFAULT_STATE.copy(isFedRampEnabled = true), awaitItem())
        }
    }

    @Test
    fun `LockAccountClick should call lockVault for the given account`() {
        val accountUserId = "userId"
        val accountSummary = mockk<AccountSummary> {
            every { userId } returns accountUserId
        }
        val viewModel = createViewModel()

        viewModel.trySendAction(LandingAction.LockAccountClick(accountSummary))

        verify { vaultRepository.lockVault(userId = accountUserId, isUserInitiated = true) }
    }

    @Test
    fun `LogoutAccountClick should call logout for the given account`() {
        val accountUserId = "userId"
        val accountSummary = mockk<AccountSummary> {
            every { userId } returns accountUserId
        }
        val viewModel = createViewModel()

        viewModel.trySendAction(LandingAction.LogoutAccountClick(accountSummary))

        verify(exactly = 1) {
            authRepository.logout(
                userId = accountUserId,
                reason = LogoutReason.Click(source = "LandingViewModel"),
            )
        }
    }

    @Test
    fun `SwitchAccountClick should call switchAccount for the given account`() {
        val matchingAccountUserId = "matchingAccountUserId"
        val accountSummary = mockk<AccountSummary> {
            every { userId } returns matchingAccountUserId
        }
        val viewModel = createViewModel()

        viewModel.trySendAction(LandingAction.SwitchAccountClick(accountSummary))

        verify { authRepository.switchAccount(userId = matchingAccountUserId) }
    }

    @Test
    fun `ConfirmSwitchToMatchingAccountClick should call switchAccount for the given account`() {
        val matchingAccountUserId = "matchingAccountUserId"
        val accountSummary = mockk<AccountSummary> {
            every { userId } returns matchingAccountUserId
        }
        val viewModel = createViewModel()

        viewModel.trySendAction(LandingAction.ConfirmSwitchToMatchingAccountClick(accountSummary))

        verify { authRepository.switchAccount(userId = matchingAccountUserId) }
    }

    @Test
    fun `ContinueButtonClick with valid email should emit NavigateToLogin`() = runTest {
        val validEmail = "email@bitwarden.com"
        val viewModel = createViewModel()
        viewModel.trySendAction(LandingAction.EmailInputChanged(validEmail))
        viewModel.eventFlow.test {
            viewModel.trySendAction(LandingAction.ContinueButtonClick)
            assertEquals(
                LandingEvent.NavigateToLogin(validEmail),
                awaitItem(),
            )
        }
    }

    @Test
    fun `ContinueButtonClick with invalid email should display an error dialog`() = runTest {
        val invalidEmail = "bitwarden.com"
        val viewModel = createViewModel()
        viewModel.trySendAction(LandingAction.EmailInputChanged(invalidEmail))
        val initialState = DEFAULT_STATE.copy(
            emailInput = invalidEmail,
            isContinueButtonEnabled = true,
        )
        viewModel.stateFlow.test {
            assertEquals(initialState, awaitItem())

            viewModel.trySendAction(LandingAction.ContinueButtonClick)
            assertEquals(
                initialState.copy(
                    dialog = LandingState.DialogState.Error(
                        message = BitwardenString.invalid_email.asText(),
                    ),
                ),
                awaitItem(),
            )
        }
    }

    @Test
    fun `AppSettingsClick should emit NavigateToLogin`() = runTest {
        val viewModel = createViewModel()
        viewModel.eventFlow.test {
            viewModel.trySendAction(LandingAction.AppSettingsClick)
            assertEquals(LandingEvent.NavigateToSettings, awaitItem())
        }
    }

    @Suppress("MaxLineLength")
    @Test
    fun `ContinueButtonClick with an email input matching an existing account on same environment that is logged in should show the account already added dialog`() {
        val rememberedEmail = "active@bitwarden.com"
        val activeAccount = UserState.Account(
            userId = "activeUserId",
            name = "name",
            email = rememberedEmail,
            avatarColorHex = "avatarColorHex",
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
        )
        val userState = UserState(
            activeUserId = "activeUserId",
            accounts = listOf(activeAccount),
        )
        val viewModel = createViewModel(
            rememberedEmail = rememberedEmail,
            userState = userState,
        )
        val activeAccountSummary = activeAccount.toAccountSummary(isActive = true)
        val accountSummaries = userState.toAccountSummaries()
        val initialState = DEFAULT_STATE.copy(
            emailInput = rememberedEmail,
            isContinueButtonEnabled = true,
            isRememberEmailEnabled = true,
            accountSummaries = accountSummaries,
        )
        assertEquals(
            initialState,
            viewModel.stateFlow.value,
        )

        viewModel.trySendAction(LandingAction.ContinueButtonClick)

        assertEquals(
            initialState.copy(
                dialog = LandingState.DialogState.AccountAlreadyAdded(
                    accountSummary = activeAccountSummary,
                ),
            ),
            viewModel.stateFlow.value,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `ContinueButtonClick with an email input matching an existing account on different environment that is logged in should emit NavigateToLogin`() =
        runTest {
            val rememberedEmail = "active@bitwarden.com"
            val activeAccount = UserState.Account(
                userId = "activeUserId",
                name = "name",
                email = rememberedEmail,
                avatarColorHex = "avatarColorHex",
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
            )
            val userState = UserState(
                activeUserId = "activeUserId",
                accounts = listOf(activeAccount),
            )
            val viewModel = createViewModel(
                rememberedEmail = rememberedEmail,
                userState = userState,
            )
            val accountSummaries = userState.toAccountSummaries()
            val initialState = DEFAULT_STATE.copy(
                emailInput = rememberedEmail,
                isContinueButtonEnabled = true,
                isRememberEmailEnabled = true,
                accountSummaries = accountSummaries,
            )
            assertEquals(
                initialState,
                viewModel.stateFlow.value,
            )

            viewModel.eventFlow.test {
                viewModel.trySendAction(
                    LandingAction.EnvironmentTypeSelect(Environment.Prod.Eu.type),
                )
                assertEquals(
                    initialState.copy(
                        selectedEnvironmentLabel = Environment.Prod.Eu.label,
                        selectedEnvironmentType = Environment.Prod.Eu.type,
                    ),
                    viewModel.stateFlow.value,
                )
                viewModel.trySendAction(LandingAction.ContinueButtonClick)
                assertEquals(
                    LandingEvent.NavigateToLogin(rememberedEmail),
                    awaitItem(),
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `ContinueButtonClick with an email input matching an existing account that is logged out should emit NavigateToLogin`() =
        runTest {
            val rememberedEmail = "active@bitwarden.com"
            val activeAccount = UserState.Account(
                userId = "activeUserId",
                name = "name",
                email = rememberedEmail,
                avatarColorHex = "avatarColorHex",
                environment = Environment.Prod.Us,
                isPremium = true,
                isPremiumFromSelf = true,
                isLoggedIn = false,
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
            val userState = UserState(
                activeUserId = "activeUserId",
                accounts = listOf(activeAccount),
            )
            val viewModel = createViewModel(
                rememberedEmail = rememberedEmail,
                userState = userState,
            )
            val accountSummaries = userState.toAccountSummaries()
            val initialState = DEFAULT_STATE.copy(
                emailInput = rememberedEmail,
                isContinueButtonEnabled = true,
                isRememberEmailEnabled = true,
                accountSummaries = accountSummaries,
            )
            assertEquals(
                initialState,
                viewModel.stateFlow.value,
            )

            viewModel.eventFlow.test {
                viewModel.trySendAction(LandingAction.ContinueButtonClick)
                assertEquals(
                    LandingEvent.NavigateToLogin(rememberedEmail),
                    awaitItem(),
                )
                assertEquals(
                    initialState,
                    viewModel.stateFlow.value,
                )
            }
        }

    @Test
    fun `CreateAccountClick should emit NavigateToStartRegistration`() = runTest {
        val viewModel = createViewModel()
        viewModel.eventFlow.test {
            viewModel.trySendAction(LandingAction.CreateAccountClick)
            assertEquals(
                LandingEvent.NavigateToStartRegistration,
                awaitItem(),
            )
        }
    }

    @Test
    fun `DialogDismiss should clear the active dialog`() {
        val initialState = DEFAULT_STATE.copy(
            dialog = LandingState.DialogState.Error(
                message = "Error".asText(),
            ),
        )
        val viewModel = createViewModel(initialState = initialState)
        assertEquals(
            initialState,
            viewModel.stateFlow.value,
        )

        viewModel.trySendAction(LandingAction.DialogDismiss)

        assertEquals(
            initialState.copy(dialog = null),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `RememberMeToggle should update value of isRememberMeToggled`() = runTest {
        val viewModel = createViewModel()
        viewModel.eventFlow.test {
            viewModel.trySendAction(LandingAction.RememberMeToggle(true))
            assertEquals(
                viewModel.stateFlow.value,
                DEFAULT_STATE.copy(isRememberEmailEnabled = true),
            )
        }
    }

    @Test
    fun `EmailInputUpdated should update value of email input and continue button state`() =
        runTest {
            val viewModel = createViewModel()
            viewModel.stateFlow.test {
                // Ignore initial state
                awaitItem()

                val nonEmptyInput = "input"
                viewModel.trySendAction(LandingAction.EmailInputChanged(nonEmptyInput))
                assertEquals(
                    DEFAULT_STATE.copy(
                        emailInput = nonEmptyInput,
                        isContinueButtonEnabled = true,
                    ),
                    awaitItem(),
                )

                val emptyInput = ""
                viewModel.trySendAction(LandingAction.EmailInputChanged(emptyInput))
                assertEquals(
                    DEFAULT_STATE.copy(
                        emailInput = emptyInput,
                        isContinueButtonEnabled = false,
                    ),
                    awaitItem(),
                )
            }
        }

    @Test
    fun `EnvironmentTypeSelect should update value of selected region for US or EU`() = runTest {
        val inputEnvironmentType = Environment.Type.EU
        val viewModel = createViewModel()
        viewModel.stateFlow.test {
            awaitItem()
            viewModel.trySendAction(LandingAction.EnvironmentTypeSelect(inputEnvironmentType))
            assertEquals(
                DEFAULT_STATE.copy(
                    selectedEnvironmentType = Environment.Type.EU,
                    selectedEnvironmentLabel = Environment.Prod.Eu.label,
                ),
                awaitItem(),
            )
        }
    }

    @Test
    fun `EnvironmentTypeSelect should emit NavigateToEnvironment for self-hosted`() = runTest {
        val inputEnvironmentType = Environment.Type.SELF_HOSTED
        val viewModel = createViewModel()
        viewModel.eventFlow.test {
            viewModel.trySendAction(LandingAction.EnvironmentTypeSelect(inputEnvironmentType))
            assertEquals(
                LandingEvent.NavigateToEnvironment,
                awaitItem(),
            )
        }
    }

    @Test
    fun `Active Logged Out user causes email field to prepopulate`() = runTest {
        val expectedEmail = "frodo@hobbit.on"
        val userId = "1"

        val userAccount: UserState.Account = UserState.Account(
            userId = userId,
            name = null,
            email = expectedEmail,
            avatarColorHex = "lorem",
            environment = Environment.Prod.Us,
            isPremium = false,
            isPremiumFromSelf = false,
            isLoggedIn = false,
            isVaultUnlocked = false,
            needsPasswordReset = false,
            needsMasterPassword = false,
            trustedDevice = null,
            organizations = listOf(),
            isBiometricsEnabled = false,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
            hasMasterPassword = true,
            isUsingKeyConnector = false,
            onboardingStatus = OnboardingStatus.COMPLETE,
            firstTimeState = FirstTimeState(showImportLoginsCard = true),
            isExportable = true,
            creationDate = null,
        )

        val userState = UserState(
            activeUserId = userId,
            accounts = listOf(userAccount),
        )

        val viewModel = createViewModel(userState = userState)

        assertEquals(expectedEmail, viewModel.stateFlow.value.emailInput)
    }

    @Test
    fun `Email input will not change based on active user when adding new account`() = runTest {
        val expectedEmail = "frodo@hobbit.on"
        val userId = "1"

        val userAccount: UserState.Account = UserState.Account(
            userId = userId,
            name = null,
            email = expectedEmail,
            avatarColorHex = "lorem",
            environment = Environment.Prod.Us,
            isPremium = false,
            isPremiumFromSelf = false,
            isLoggedIn = false,
            isVaultUnlocked = false,
            needsPasswordReset = false,
            needsMasterPassword = false,
            trustedDevice = null,
            organizations = listOf(),
            isBiometricsEnabled = false,
            vaultUnlockType = VaultUnlockType.MASTER_PASSWORD,
            hasMasterPassword = true,
            isUsingKeyConnector = false,
            onboardingStatus = OnboardingStatus.COMPLETE,
            firstTimeState = FirstTimeState(showImportLoginsCard = true),
            isExportable = true,
            creationDate = null,
        )

        val userState = UserState(
            activeUserId = userId,
            accounts = listOf(userAccount),
        )

        every { authRepository.hasPendingAccountAddition } returns true

        val viewModel = createViewModel(userState = userState)

        assertTrue(viewModel.stateFlow.value.emailInput.isEmpty())
    }

    @Test
    fun `SnackbarDataReceive should update emit ShowSnackbar`() = runTest {
        val viewModel = createViewModel()
        val snackbarData = BitwardenSnackbarData(message = "Test".asText())
        viewModel.eventFlow.test {
            mutableSnackbarSharedFlow.tryEmit(snackbarData)
            assertEquals(LandingEvent.ShowSnackbar(data = snackbarData), awaitItem())
        }
    }

    @Test
    fun `krotri sign in CTA is shown only on hosted brand with hosted krotri environment`() =
        runTest {
            val hostedPreflight = createHostedPreflightClient(isHostedBrand = true)
            fakeEnvironmentRepository.environment = Environment.SelfHosted(
                EnvironmentUrlDataJson(base = "https://vault.krotri.app"),
            )
            val viewModel = createViewModel(preflightClient = hostedPreflight)
            assertTrue(viewModel.stateFlow.value.isKrotriSignInAvailable)

            // Switching to a custom self-hosted Vaultwarden hides Krotri sign-in CTA.
            fakeEnvironmentRepository.environment = Environment.SelfHosted(
                EnvironmentUrlDataJson(base = "https://vault.example.com"),
            )
            assertFalse(viewModel.stateFlow.value.isKrotriSignInAvailable)

            // Non-hosted ky brand never shows Krotri sign-in CTA even on vault.krotri.app.
            fakeEnvironmentRepository.environment = Environment.SelfHosted(
                EnvironmentUrlDataJson(base = "https://vault.krotri.app"),
            )
            val kyViewModel = createViewModel(
                preflightClient = createHostedPreflightClient(isHostedBrand = false),
            )
            assertFalse(kyViewModel.stateFlow.value.isKrotriSignInAvailable)
        }

    @Test
    fun `krotri sign in blocks startNativeFlow when App Links are disabled or unverified`() =
        runTest {
            val preflight = createHostedPreflightClient(
                isHostedBrand = true,
                appLinkStatus = VaultAppLinksPreflight.AppLinkStatus.LinkHandlingDisabled,
            )
            fakeEnvironmentRepository.environment = Environment.SelfHosted(
                EnvironmentUrlDataJson(base = "https://vault.krotri.app"),
            )
            val viewModel = createViewModel(preflightClient = preflight)

            viewModel.trySendAction(LandingAction.KrotriSignInClick)
            assertEquals(
                KeyringSignInDialog.AppLinksDisabled,
                viewModel.stateFlow.value.keyringDialog,
            )
            coVerify(exactly = 0) { vaultKeyringSignInCoordinator.startSignIn(any()) }

            viewModel.eventFlow.test {
                viewModel.trySendAction(LandingAction.OpenAppLinksSettingsClick)
                assertEquals(LandingEvent.OpenAppLinksSettings, awaitItem())
            }

            // DomainUnverified also blocks startSignIn and opens settings on confirm.
            every { preflight.checkAppLinks() } returns
                VaultAppLinksPreflight.AppLinkStatus.DomainUnverified("vault.krotri.app")
            viewModel.trySendAction(LandingAction.KrotriSignInClick)
            assertEquals(
                KeyringSignInDialog.DomainUnverified("vault.krotri.app"),
                viewModel.stateFlow.value.keyringDialog,
            )
            coVerify(exactly = 0) { vaultKeyringSignInCoordinator.startSignIn(any()) }
        }

    @Test
    fun `krotri sign in handles Direct, Picker, InstallRequired, and Cancel cleanly`() = runTest {
        val chrome = VaultBrowserAllowList.ENTRIES.first()
        val firefox = VaultBrowserAllowList.ENTRIES.last()
        val preflight = createHostedPreflightClient(
            isHostedBrand = true,
            appLinkStatus = VaultAppLinksPreflight.AppLinkStatus.Verified,
            browserSelection = VaultBrowserSelection.Direct(chrome),
        )
        coEvery { vaultKeyringSignInCoordinator.startSignIn(any()) } returns
            VaultKeyringSignInCoordinator.StartSignInResult.AuthorizeUrl(
                "https://id.krotri.app/oauth/authorize?state=abc",
            )
        fakeEnvironmentRepository.environment = Environment.SelfHosted(
            EnvironmentUrlDataJson(base = "https://vault.krotri.app"),
        )
        val viewModel = createViewModel(preflightClient = preflight)

        // Direct browser launches Custom Tab and shows cancellable InProgress dialog.
        viewModel.eventFlow.test {
            viewModel.trySendAction(LandingAction.KrotriSignInClick)
            assertEquals(
                LandingEvent.LaunchKrotriCustomTab(
                    browserPackage = chrome.packageName,
                    authorizeUrl = "https://id.krotri.app/oauth/authorize?state=abc",
                ),
                awaitItem(),
            )
        }
        assertEquals(KeyringSignInDialog.InProgress, viewModel.stateFlow.value.keyringDialog)

        // Cancelling invokes coordinator.cancelSignIn() and dismisses InProgress dialog.
        viewModel.trySendAction(LandingAction.CancelKrotriSignInClick)
        verify(exactly = 1) { vaultKeyringSignInCoordinator.cancelSignIn() }
        assertEquals(null, viewModel.stateFlow.value.keyringDialog)

        // Picker displays Chrome & Firefox choices and launches selected browser.
        every { preflight.resolvePinnedBrowserSelection() } returns
            VaultBrowserSelection.Picker(listOf(chrome, firefox))
        viewModel.trySendAction(LandingAction.KrotriSignInClick)
        assertEquals(
            KeyringSignInDialog.BrowserPicker(
                choices = persistentListOf(
                    KeyringBrowserChoice(chrome.packageName, chrome.displayName),
                    KeyringBrowserChoice(firefox.packageName, firefox.displayName),
                ),
            ),
            viewModel.stateFlow.value.keyringDialog,
        )
        viewModel.eventFlow.test {
            viewModel.trySendAction(LandingAction.KrotriBrowserSelected(firefox.packageName))
            assertEquals(
                LandingEvent.LaunchKrotriCustomTab(
                    browserPackage = firefox.packageName,
                    authorizeUrl = "https://id.krotri.app/oauth/authorize?state=abc",
                ),
                awaitItem(),
            )
        }

        // InstallRequired shows install dialog without calling startSignIn.
        val candidates = listOf(
            VaultInstallCandidate(chrome.packageName, chrome.displayName, chrome.playStoreUrl),
        )
        every { preflight.resolvePinnedBrowserSelection() } returns
            VaultBrowserSelection.InstallRequired(candidates)
        viewModel.trySendAction(LandingAction.KrotriSignInClick)
        assertEquals(
            KeyringSignInDialog.BrowserInstallRequired(
                candidates = persistentListOf(
                    KeyringBrowserInstallChoice(
                        chrome.packageName,
                        chrome.displayName,
                        chrome.playStoreUrl,
                    ),
                ),
            ),
            viewModel.stateFlow.value.keyringDialog,
        )
    }

    @Test
    fun `coordinator error surfaces exact existing ordinary account refusal message`() = runTest {
        val viewModel = createViewModel()
        mutableKrotriSignInStateFlow.value = VaultKeyringSignInCoordinator.SignInState.Error(
            code = VaultKeyringErrorCode.EXISTING_ORDINARY_ACCOUNT,
            message = VaultKeyringFlowManager.EXISTING_ORDINARY_ACCOUNT_MESSAGE,
        )
        assertEquals(
            LandingState.DialogState.Error(
                message = VaultKeyringFlowManager.EXISTING_ORDINARY_ACCOUNT_MESSAGE.asText(),
            ),
            viewModel.stateFlow.value.dialog,
        )
    }

    @Test
    fun `coordinator error of another account is not shown`() = runTest {
        every { authRepository.activeUserId } returns "accountB"
        val viewModel = createViewModel()
        mutableKrotriSignInStateFlow.value = VaultKeyringSignInCoordinator.SignInState.Error(
            code = VaultKeyringErrorCode.UNAVAILABLE,
            message = "message",
            accountId = "accountA",
        )
        assertNull(viewModel.stateFlow.value.dialog)
        assertNull(viewModel.stateFlow.value.keyringDialog)
    }

    //region Helper methods

    private fun createHostedPreflightClient(
        isHostedBrand: Boolean,
        appLinkStatus: VaultAppLinksPreflight.AppLinkStatus =
            VaultAppLinksPreflight.AppLinkStatus.Verified,
        browserSelection: VaultBrowserSelection =
            VaultBrowserSelection.Direct(VaultBrowserAllowList.ENTRIES.first()),
    ): VaultAppLinksPreflightClient = mockk(relaxed = true) {
        every { this@mockk.isHostedBrand } returns isHostedBrand
        every { hostedVaultOrigin } returns if (isHostedBrand) "https://vault.krotri.app" else ""
        every { hostedVaultHost } returns if (isHostedBrand) "vault.krotri.app" else ""
        every { isHostedKrotriEnvironment(any()) } answers {
            val env = firstArg<Environment>()
            isHostedBrand &&
                env is Environment.SelfHosted &&
                env.environmentUrlData.base.trimEnd('/').equals("https://vault.krotri.app", true)
        }
        every { checkAppLinks() } returns appLinkStatus
        every { resolvePinnedBrowserSelection() } returns browserSelection
    }

    private fun createViewModel(
        initialState: LandingState? = null,
        rememberedEmail: String? = null,
        userState: UserState? = null,
        preflightClient: VaultAppLinksPreflightClient = defaultPreflightClient,
        savedStateHandle: SavedStateHandle = SavedStateHandle(
            initialState = mapOf("state" to initialState),
        ),
    ): LandingViewModel = LandingViewModel(
        authRepository = authRepository.apply {
            every { rememberedEmailAddress } returns rememberedEmail
            every { userStateFlow } returns MutableStateFlow(userState)
        },
        vaultRepository = vaultRepository,
        environmentRepository = fakeEnvironmentRepository,
        serverConfigRepository = serverConfigRepository,
        snackbarRelayManager = snackbarRelayManager,
        featureFlagManager = featureFlagManager,
        vaultKeyringSignInCoordinator = vaultKeyringSignInCoordinator,
        vaultAppLinksPreflightClient = preflightClient,
        savedStateHandle = savedStateHandle,
    )

    @Test
    fun `ContinueButtonClick and CreateAccountClick show clear error when saved self-hosted settings are incomplete`() =
        runTest {
            fakeEnvironmentRepository.environment = Environment.SelfHosted(
                environmentUrlData = EnvironmentUrlDataJson(
                    base = "",
                    api = "https://api.example.com",
                ),
            )
            val viewModel = createViewModel()
            viewModel.trySendAction(LandingAction.EmailInputChanged("alice@example.com"))

            viewModel.trySendAction(LandingAction.ContinueButtonClick)
            assertEquals(
                LandingState.DialogState.Error(
                    message = BitwardenString.environment_page_incomplete_urls_error.asText(),
                ),
                viewModel.stateFlow.value.dialog,
            )

            viewModel.trySendAction(LandingAction.DialogDismiss)
            viewModel.trySendAction(LandingAction.CreateAccountClick)
            assertEquals(
                LandingState.DialogState.Error(
                    message = BitwardenString.environment_page_incomplete_urls_error.asText(),
                ),
                viewModel.stateFlow.value.dialog,
            )

            viewModel.eventFlow.test {
                viewModel.trySendAction(
                    LandingAction.EnvironmentTypeSelect(Environment.Type.SELF_HOSTED),
                )
                assertEquals(LandingEvent.NavigateToEnvironment, awaitItem())
            }
        }

    //endregion Helper methods
}

private val DEFAULT_STATE = LandingState(
    emailInput = "",
    isContinueButtonEnabled = false,
    isRememberEmailEnabled = false,
    selectedEnvironmentType = Environment.Type.US,
    selectedEnvironmentLabel = Environment.Prod.Us.label,
    isSelectedEnvironmentFedRamp = false,
    dialog = null,
    accountSummaries = persistentListOf(),
    isFedRampEnabled = true,
    disableCreateAccount = false,
)

private fun createServerConfig(
    disableUserRegistration: Boolean,
): ServerConfig = ServerConfig(
    lastSync = 0L,
    serverData = ConfigResponseJson(
        type = null,
        version = null,
        gitHash = null,
        server = null,
        environment = null,
        featureStates = null,
        communication = null,
        settings = ConfigResponseJson.SettingJson(
            disableUserRegistration = disableUserRegistration,
        ),
    ),
)
