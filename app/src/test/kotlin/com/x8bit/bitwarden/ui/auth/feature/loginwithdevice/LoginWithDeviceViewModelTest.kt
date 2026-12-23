package com.x8bit.bitwarden.ui.auth.feature.loginwithdevice

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.viewModelScope
import app.cash.turbine.test
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.ui.platform.base.BaseViewModelTest
import com.bitwarden.ui.platform.components.snackbar.model.BitwardenSnackbarData
import com.bitwarden.ui.platform.manager.snackbar.SnackbarRelayManager
import com.bitwarden.ui.platform.resource.BitwardenString
import com.bitwarden.ui.util.asText
import com.x8bit.bitwarden.data.auth.manager.model.AuthRequest
import com.x8bit.bitwarden.data.auth.manager.model.AuthRequestType
import com.x8bit.bitwarden.data.auth.manager.model.CreateAuthRequestResult
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.data.auth.repository.model.LoginResult
import com.x8bit.bitwarden.data.platform.repository.util.FakeEnvironmentRepository
import com.x8bit.bitwarden.ky.signin.recreate
import com.x8bit.bitwarden.ui.auth.feature.auth.AuthGraph
import com.x8bit.bitwarden.ui.auth.feature.loginwithdevice.model.LoginWithDeviceType
import com.x8bit.bitwarden.ui.platform.model.SnackbarRelay
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.verify
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.time.Instant

@Suppress("LargeClass")
class LoginWithDeviceViewModelTest : BaseViewModelTest() {

    private val mutableCreateAuthRequestWithUpdatesFlow =
        bufferedMutableSharedFlow<CreateAuthRequestResult>()
    private val authRepository = mockk<AuthRepository> {
        coEvery {
            createAuthRequestWithUpdates(
                email = EMAIL,
                authRequestType = any(),
                environment = Environment.Prod.Us,
            )
        } returns mutableCreateAuthRequestWithUpdatesFlow
    }
    private val fakeEnvironmentRepository = FakeEnvironmentRepository()
    private val snackbarRelayManager: SnackbarRelayManager<SnackbarRelay> = mockk {
        every { sendSnackbarData(data = any(), relay = any()) } just runs
    }

    @Test
    fun `initial state should be correct`() {
        val viewModel = createViewModel(state = null)
        assertEquals(
            DEFAULT_STATE.copy(viewState = LoginWithDeviceState.ViewState.Loading),
            viewModel.stateFlow.value,
        )
        coVerify(exactly = 1) {
            authRepository.createAuthRequestWithUpdates(
                email = EMAIL,
                authRequestType = AuthRequestType.OTHER_DEVICE,
                environment = Environment.Prod.Us,
            )
        }
    }

    @Test
    fun `initial state should be correct when set`() {
        val newEmail = "newEmail@gmail.com"
        val state = DEFAULT_STATE.copy(emailAddress = newEmail)
        coEvery {
            authRepository.createAuthRequestWithUpdates(
                email = newEmail,
                authRequestType = AuthRequestType.OTHER_DEVICE,
                environment = Environment.Prod.Us,
            )
        } returns mutableCreateAuthRequestWithUpdatesFlow
        val viewModel = createViewModel(state = state)
        assertEquals(state, viewModel.stateFlow.value)
        coVerify(exactly = 1) {
            authRepository.createAuthRequestWithUpdates(
                email = newEmail,
                authRequestType = AuthRequestType.OTHER_DEVICE,
                environment = Environment.Prod.Us,
            )
        }
    }

    @Test
    fun `CloseButtonClick should emit NavigateBack`() = runTest {
        val viewModel = createViewModel()
        viewModel.eventFlow.test {
            viewModel.trySendAction(LoginWithDeviceAction.CloseButtonClick)
            assertEquals(
                LoginWithDeviceEvent.NavigateBack,
                awaitItem(),
            )
        }
    }

    @Test
    fun `DismissDialog should clear the dialog state`() {
        val initialState = DEFAULT_STATE.copy(
            dialogState = LoginWithDeviceState.DialogState.Error(
                title = BitwardenString.an_error_has_occurred.asText(),
                message = BitwardenString.generic_error_message.asText(),
            ),
        )
        val viewModel = createViewModel(initialState)
        viewModel.trySendAction(LoginWithDeviceAction.DismissDialog)
        assertEquals(initialState.copy(dialogState = null), viewModel.stateFlow.value)
    }

    @Test
    fun `ResendNotificationClick should create new auth request and update state`() {
        val viewModel = createViewModel()
        viewModel.trySendAction(LoginWithDeviceAction.ResendNotificationClick)
        assertEquals(
            DEFAULT_STATE.copy(
                dialogState = LoginWithDeviceState.DialogState.Loading(
                    message = BitwardenString.resending.asText(),
                ),
            ),
            viewModel.stateFlow.value,
        )
        verify(exactly = 2) {
            authRepository.createAuthRequestWithUpdates(
                email = EMAIL,
                authRequestType = AuthRequestType.OTHER_DEVICE,
                environment = Environment.Prod.Us,
            )
        }
    }

    @Test
    fun `ViewAllLogInOptionsClick should emit NavigateBack`() = runTest {
        val viewModel = createViewModel()
        viewModel.eventFlow.test {
            viewModel.trySendAction(LoginWithDeviceAction.ViewAllLogInOptionsClick)
            assertEquals(DEFAULT_STATE, viewModel.stateFlow.value)
            assertEquals(
                LoginWithDeviceEvent.NavigateBack,
                awaitItem(),
            )
        }
    }

    @Test
    fun `on createAuthRequestWithUpdates Update received should show content`() {
        val viewModel = createViewModel()
        assertEquals(DEFAULT_STATE, viewModel.stateFlow.value)
        mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
            CreateAuthRequestResult.Update(AUTH_REQUEST),
        )
        assertEquals(
            DEFAULT_STATE.copy(
                viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                    fingerprintPhrase = FINGERPRINT,
                ),
            ),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `on createAuthRequestWithUpdates Success and login success should update the state`() =
        runTest {
            coEvery {
                authRepository.login(
                    email = EMAIL,
                    requestId = DEFAULT_LOGIN_DATA.requestId,
                    accessCode = DEFAULT_LOGIN_DATA.accessCode,
                    asymmetricalKey = DEFAULT_LOGIN_DATA.asymmetricalKey,
                    requestPrivateKey = DEFAULT_LOGIN_DATA.privateKey,
                    masterPasswordHash = DEFAULT_LOGIN_DATA.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            } returns LoginResult.Success
            val viewModel = createViewModel()
            viewModel.stateFlow.test {
                assertEquals(DEFAULT_STATE, awaitItem())
                mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
                    CreateAuthRequestResult.Success(
                        authRequest = AUTH_REQUEST,
                        privateKey = AUTH_REQUEST_PRIVATE_KEY,
                        accessCode = AUTH_REQUEST_ACCESS_CODE,
                    ),
                )
                assertEquals(
                    DEFAULT_STATE.copy(
                        viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                            fingerprintPhrase = FINGERPRINT,
                        ),
                        loginData = DEFAULT_LOGIN_DATA,
                        dialogState = LoginWithDeviceState.DialogState.Loading(
                            message = BitwardenString.logging_in.asText(),
                        ),
                    ),
                    awaitItem(),
                )
                assertEquals(
                    DEFAULT_STATE.copy(
                        viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                            fingerprintPhrase = FINGERPRINT,
                        ),
                        dialogState = null,
                        loginData = DEFAULT_LOGIN_DATA,
                    ),
                    awaitItem(),
                )
            }

            verify(exactly = 1) {
                snackbarRelayManager.sendSnackbarData(
                    data = BitwardenSnackbarData(
                        message = BitwardenString.access_approved.asText(),
                    ),
                    relay = SnackbarRelay.LOGIN_SUCCESS,
                )
            }
            coVerify(exactly = 1) {
                authRepository.login(
                    email = EMAIL,
                    requestId = AUTH_REQUEST.id,
                    accessCode = AUTH_REQUEST_ACCESS_CODE,
                    asymmetricalKey = requireNotNull(AUTH_REQUEST.key),
                    requestPrivateKey = AUTH_REQUEST_PRIVATE_KEY,
                    masterPasswordHash = AUTH_REQUEST.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            }
        }

    @Test
    fun `on createAuthRequestWithUpdates Success with SSO_ADMIN_APPROVAL should emit toast`() =
        runTest {
            coEvery {
                authRepository.completeTdeLogin(
                    asymmetricalKey = DEFAULT_LOGIN_DATA.asymmetricalKey,
                    requestPrivateKey = DEFAULT_LOGIN_DATA.privateKey,
                )
            } returns LoginResult.Success

            val initialViewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                loginWithDeviceType = LoginWithDeviceType.SSO_ADMIN_APPROVAL,
            )
            val initialState = DEFAULT_STATE.copy(
                viewState = initialViewState,
                loginWithDeviceType = LoginWithDeviceType.SSO_ADMIN_APPROVAL,
            )
            val viewModel = createViewModel(initialState)

            viewModel.stateFlow.test {
                assertEquals(initialState, awaitItem())
                mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
                    CreateAuthRequestResult.Success(
                        authRequest = AUTH_REQUEST,
                        privateKey = AUTH_REQUEST_PRIVATE_KEY,
                        accessCode = AUTH_REQUEST_ACCESS_CODE,
                    ),
                )
                assertEquals(
                    initialState.copy(
                        viewState = initialViewState.copy(
                            fingerprintPhrase = FINGERPRINT,
                        ),
                        dialogState = LoginWithDeviceState.DialogState.Loading(
                            message = BitwardenString.logging_in.asText(),
                        ),
                        loginData = DEFAULT_LOGIN_DATA,
                    ),
                    awaitItem(),
                )
                assertEquals(
                    initialState.copy(
                        viewState = initialViewState.copy(
                            fingerprintPhrase = FINGERPRINT,
                        ),
                        dialogState = null,
                        loginData = DEFAULT_LOGIN_DATA,
                    ),
                    awaitItem(),
                )
            }

            verify(exactly = 1) {
                snackbarRelayManager.sendSnackbarData(
                    data = BitwardenSnackbarData(
                        message = BitwardenString.access_approved.asText(),
                    ),
                    relay = SnackbarRelay.LOGIN_SUCCESS,
                )
            }
            coVerify(exactly = 1) {
                authRepository.completeTdeLogin(
                    asymmetricalKey = DEFAULT_LOGIN_DATA.asymmetricalKey,
                    requestPrivateKey = DEFAULT_LOGIN_DATA.privateKey,
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `on createAuthRequestWithUpdates Success and login two factor required should emit NavigateToTwoFactorLogin`() =
        runTest {
            coEvery {
                authRepository.login(
                    email = EMAIL,
                    requestId = DEFAULT_LOGIN_DATA.requestId,
                    accessCode = DEFAULT_LOGIN_DATA.accessCode,
                    asymmetricalKey = DEFAULT_LOGIN_DATA.asymmetricalKey,
                    requestPrivateKey = DEFAULT_LOGIN_DATA.privateKey,
                    masterPasswordHash = DEFAULT_LOGIN_DATA.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            } returns LoginResult.TwoFactorRequired
            val viewModel = createViewModel()
            viewModel.eventFlow.test {
                mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
                    CreateAuthRequestResult.Success(
                        authRequest = AUTH_REQUEST,
                        privateKey = AUTH_REQUEST_PRIVATE_KEY,
                        accessCode = AUTH_REQUEST_ACCESS_CODE,
                    ),
                )
                assertEquals(
                    LoginWithDeviceEvent.NavigateToTwoFactorLogin(emailAddress = EMAIL),
                    awaitItem(),
                )
            }

            coVerify(exactly = 1) {
                authRepository.login(
                    email = EMAIL,
                    requestId = AUTH_REQUEST.id,
                    accessCode = AUTH_REQUEST_ACCESS_CODE,
                    asymmetricalKey = requireNotNull(AUTH_REQUEST.key),
                    requestPrivateKey = AUTH_REQUEST_PRIVATE_KEY,
                    masterPasswordHash = AUTH_REQUEST.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            }
        }

    @Test
    fun `on createAuthRequestWithUpdates Success and login error should should update the state`() =
        runTest {
            val error = Throwable("Fail!")
            coEvery {
                authRepository.login(
                    email = EMAIL,
                    requestId = DEFAULT_LOGIN_DATA.requestId,
                    accessCode = DEFAULT_LOGIN_DATA.accessCode,
                    asymmetricalKey = DEFAULT_LOGIN_DATA.asymmetricalKey,
                    requestPrivateKey = DEFAULT_LOGIN_DATA.privateKey,
                    masterPasswordHash = DEFAULT_LOGIN_DATA.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            } returns LoginResult.Error(error = error)
            val viewModel = createViewModel()
            viewModel.eventFlow.test {
                viewModel.stateFlow.test {
                    assertEquals(DEFAULT_STATE, awaitItem())
                    mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
                        CreateAuthRequestResult.Success(
                            authRequest = AUTH_REQUEST,
                            privateKey = AUTH_REQUEST_PRIVATE_KEY,
                            accessCode = AUTH_REQUEST_ACCESS_CODE,
                        ),
                    )
                    assertEquals(
                        DEFAULT_STATE.copy(
                            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                                fingerprintPhrase = FINGERPRINT,
                            ),
                            loginData = DEFAULT_LOGIN_DATA,
                            dialogState = LoginWithDeviceState.DialogState.Loading(
                                message = BitwardenString.logging_in.asText(),
                            ),
                        ),
                        awaitItem(),
                    )
                    assertEquals(
                        DEFAULT_STATE.copy(
                            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                                fingerprintPhrase = FINGERPRINT,
                            ),
                            dialogState = LoginWithDeviceState.DialogState.Error(
                                title = BitwardenString.an_error_has_occurred.asText(),
                                message = BitwardenString.generic_error_message.asText(),
                                error = error,
                            ),
                            loginData = DEFAULT_LOGIN_DATA,
                        ),
                        awaitItem(),
                    )
                }
            }

            coVerify(exactly = 1) {
                authRepository.login(
                    email = EMAIL,
                    requestId = AUTH_REQUEST.id,
                    accessCode = AUTH_REQUEST_ACCESS_CODE,
                    asymmetricalKey = requireNotNull(AUTH_REQUEST.key),
                    requestPrivateKey = AUTH_REQUEST_PRIVATE_KEY,
                    masterPasswordHash = AUTH_REQUEST.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `on createAuthRequestWithUpdates Success and login UnofficialServerError should should update the state`() =
        runTest {
            coEvery {
                authRepository.login(
                    email = EMAIL,
                    requestId = DEFAULT_LOGIN_DATA.requestId,
                    accessCode = DEFAULT_LOGIN_DATA.accessCode,
                    asymmetricalKey = DEFAULT_LOGIN_DATA.asymmetricalKey,
                    requestPrivateKey = DEFAULT_LOGIN_DATA.privateKey,
                    masterPasswordHash = DEFAULT_LOGIN_DATA.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            } returns LoginResult.UnofficialServerError
            val viewModel = createViewModel()
            viewModel.eventFlow.test {
                viewModel.stateFlow.test {
                    assertEquals(DEFAULT_STATE, awaitItem())
                    mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
                        CreateAuthRequestResult.Success(
                            authRequest = AUTH_REQUEST,
                            privateKey = AUTH_REQUEST_PRIVATE_KEY,
                            accessCode = AUTH_REQUEST_ACCESS_CODE,
                        ),
                    )
                    assertEquals(
                        DEFAULT_STATE.copy(
                            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                                fingerprintPhrase = FINGERPRINT,
                            ),
                            loginData = DEFAULT_LOGIN_DATA,
                            dialogState = LoginWithDeviceState.DialogState.Loading(
                                message = BitwardenString.logging_in.asText(),
                            ),
                        ),
                        awaitItem(),
                    )
                    assertEquals(
                        DEFAULT_STATE.copy(
                            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                                fingerprintPhrase = FINGERPRINT,
                            ),
                            dialogState = LoginWithDeviceState.DialogState.Error(
                                title = BitwardenString.an_error_has_occurred.asText(),
                                message = BitwardenString.this_is_not_a_recognized_bitwarden_server_you_may_need_to_check_with_your_provider_or_update_your_server.asText(),
                            ),
                            loginData = DEFAULT_LOGIN_DATA,
                        ),
                        awaitItem(),
                    )
                }
            }

            coVerify(exactly = 1) {
                authRepository.login(
                    email = EMAIL,
                    requestId = AUTH_REQUEST.id,
                    accessCode = AUTH_REQUEST_ACCESS_CODE,
                    asymmetricalKey = requireNotNull(AUTH_REQUEST.key),
                    requestPrivateKey = AUTH_REQUEST_PRIVATE_KEY,
                    masterPasswordHash = AUTH_REQUEST.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            }
        }

    @Suppress("MaxLineLength")
    @Test
    fun `on createAuthRequestWithUpdates Success and login CertificateError should should update the state`() =
        runTest {
            coEvery {
                authRepository.login(
                    email = EMAIL,
                    requestId = DEFAULT_LOGIN_DATA.requestId,
                    accessCode = DEFAULT_LOGIN_DATA.accessCode,
                    asymmetricalKey = DEFAULT_LOGIN_DATA.asymmetricalKey,
                    requestPrivateKey = DEFAULT_LOGIN_DATA.privateKey,
                    masterPasswordHash = DEFAULT_LOGIN_DATA.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            } returns LoginResult.CertificateError
            val viewModel = createViewModel()
            viewModel.eventFlow.test {
                viewModel.stateFlow.test {
                    assertEquals(DEFAULT_STATE, awaitItem())
                    mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
                        CreateAuthRequestResult.Success(
                            authRequest = AUTH_REQUEST,
                            privateKey = AUTH_REQUEST_PRIVATE_KEY,
                            accessCode = AUTH_REQUEST_ACCESS_CODE,
                        ),
                    )
                    assertEquals(
                        DEFAULT_STATE.copy(
                            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                                fingerprintPhrase = FINGERPRINT,
                            ),
                            loginData = DEFAULT_LOGIN_DATA,
                            dialogState = LoginWithDeviceState.DialogState.Loading(
                                message = BitwardenString.logging_in.asText(),
                            ),
                        ),
                        awaitItem(),
                    )
                    assertEquals(
                        DEFAULT_STATE.copy(
                            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                                fingerprintPhrase = FINGERPRINT,
                            ),
                            dialogState = LoginWithDeviceState.DialogState.Error(
                                title = BitwardenString.an_error_has_occurred.asText(),
                                message = BitwardenString.we_couldnt_verify_the_servers_certificate.asText(),
                            ),
                            loginData = DEFAULT_LOGIN_DATA,
                        ),
                        awaitItem(),
                    )
                }
            }

            coVerify(exactly = 1) {
                authRepository.login(
                    email = EMAIL,
                    requestId = AUTH_REQUEST.id,
                    accessCode = AUTH_REQUEST_ACCESS_CODE,
                    asymmetricalKey = requireNotNull(AUTH_REQUEST.key),
                    requestPrivateKey = AUTH_REQUEST_PRIVATE_KEY,
                    masterPasswordHash = AUTH_REQUEST.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            }
        }

    @Test
    @Suppress("MaxLineLength")
    fun `on createAuthRequestWithUpdates Success and NewDeviceVerification with message should update dialogState`() =
        runTest {
            coEvery {
                authRepository.login(
                    email = EMAIL,
                    requestId = DEFAULT_LOGIN_DATA.requestId,
                    accessCode = DEFAULT_LOGIN_DATA.accessCode,
                    asymmetricalKey = DEFAULT_LOGIN_DATA.asymmetricalKey,
                    requestPrivateKey = DEFAULT_LOGIN_DATA.privateKey,
                    masterPasswordHash = DEFAULT_LOGIN_DATA.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            } returns LoginResult.NewDeviceVerification(errorMessage = "new device verification required")
            val viewModel = createViewModel()
            viewModel.eventFlow.test {
                viewModel.stateFlow.test {
                    assertEquals(DEFAULT_STATE, awaitItem())
                    mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
                        CreateAuthRequestResult.Success(
                            authRequest = AUTH_REQUEST,
                            privateKey = AUTH_REQUEST_PRIVATE_KEY,
                            accessCode = AUTH_REQUEST_ACCESS_CODE,
                        ),
                    )
                    assertEquals(
                        DEFAULT_STATE.copy(
                            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                                fingerprintPhrase = FINGERPRINT,
                            ),
                            loginData = DEFAULT_LOGIN_DATA,
                            dialogState = LoginWithDeviceState.DialogState.Loading(
                                message = BitwardenString.logging_in.asText(),
                            ),
                        ),
                        awaitItem(),
                    )
                    assertEquals(
                        DEFAULT_STATE.copy(
                            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                                fingerprintPhrase = FINGERPRINT,
                            ),
                            dialogState = LoginWithDeviceState.DialogState.Error(
                                title = BitwardenString.an_error_has_occurred.asText(),
                                message = "new device verification required".asText(),
                            ),
                            loginData = DEFAULT_LOGIN_DATA,
                        ),
                        awaitItem(),
                    )
                }
            }

            coVerify(exactly = 1) {
                authRepository.login(
                    email = EMAIL,
                    requestId = AUTH_REQUEST.id,
                    accessCode = AUTH_REQUEST_ACCESS_CODE,
                    asymmetricalKey = requireNotNull(AUTH_REQUEST.key),
                    requestPrivateKey = AUTH_REQUEST_PRIVATE_KEY,
                    masterPasswordHash = AUTH_REQUEST.masterPasswordHash,
                    environment = Environment.Prod.Us,
                )
            }
        }

    @Test
    fun `on createAuthRequestWithUpdates Error received should show content with error dialog`() {
        val error = Throwable("Fail!")
        val viewModel = createViewModel()
        assertEquals(DEFAULT_STATE, viewModel.stateFlow.value)
        mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
            value = CreateAuthRequestResult.Error(error = error),
        )
        assertEquals(
            DEFAULT_STATE.copy(
                viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                    fingerprintPhrase = FINGERPRINT,
                ),
                dialogState = LoginWithDeviceState.DialogState.Error(
                    title = BitwardenString.an_error_has_occurred.asText(),
                    message = BitwardenString.generic_error_message.asText(),
                    error = error,
                ),
            ),
            viewModel.stateFlow.value,
        )
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on createAuthRequestWithUpdates with OTHER_DEVICE, Declined received should show unchanged content`() {
        val initialState = DEFAULT_STATE.copy(
            loginWithDeviceType = LoginWithDeviceType.OTHER_DEVICE,
            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                loginWithDeviceType = LoginWithDeviceType.OTHER_DEVICE,
            ),
        )
        val viewModel = createViewModel(state = initialState)
        assertEquals(initialState, viewModel.stateFlow.value)
        mutableCreateAuthRequestWithUpdatesFlow.tryEmit(CreateAuthRequestResult.Declined)
        assertEquals(initialState, viewModel.stateFlow.value)
    }

    @Suppress("MaxLineLength")
    @Test
    fun `on createAuthRequestWithUpdates with SSO_ADMIN_APPROVAL, Declined received should show unchanged content`() {
        val initialState = DEFAULT_STATE.copy(
            loginWithDeviceType = LoginWithDeviceType.SSO_ADMIN_APPROVAL,
            viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                loginWithDeviceType = LoginWithDeviceType.SSO_ADMIN_APPROVAL,
            ),
        )
        val viewModel = createViewModel(initialState)
        assertEquals(initialState, viewModel.stateFlow.value)
        mutableCreateAuthRequestWithUpdatesFlow.tryEmit(CreateAuthRequestResult.Declined)
        assertEquals(initialState, viewModel.stateFlow.value)
    }

    @Test
    fun `on createAuthRequestWithUpdates Expired received should show content with error dialog`() {
        val viewModel = createViewModel()
        assertEquals(DEFAULT_STATE, viewModel.stateFlow.value)
        mutableCreateAuthRequestWithUpdatesFlow.tryEmit(CreateAuthRequestResult.Expired)
        assertEquals(
            DEFAULT_STATE.copy(
                viewState = DEFAULT_CONTENT_VIEW_STATE.copy(
                    fingerprintPhrase = FINGERPRINT,
                ),
                dialogState = LoginWithDeviceState.DialogState.Error(
                    title = null,
                    message = BitwardenString.access_request_has_already_expired.asText(),
                ),
            ),
            viewModel.stateFlow.value,
        )
    }

    @Test
    fun `the request should go to the server of the login screen when another one is selected`() {
        fakeEnvironmentRepository.environment = Environment.Prod.Eu
        every {
            authRepository.createAuthRequestWithUpdates(any(), any(), any())
        } returns mutableCreateAuthRequestWithUpdatesFlow

        createViewModel(environmentUrlData = STARTED_ENVIRONMENT.environmentUrlData)

        verify(exactly = 1) {
            authRepository.createAuthRequestWithUpdates(
                email = EMAIL,
                authRequestType = AuthRequestType.OTHER_DEVICE,
                environment = STARTED_ENVIRONMENT,
            )
        }
        verify(exactly = 0) {
            authRepository.createAuthRequestWithUpdates(any(), any(), Environment.Prod.Eu)
        }
    }

    @Test
    fun `all requests should stay on the server the sign-in started on, also after recreation`() {
        fakeEnvironmentRepository.environment = STARTED_ENVIRONMENT
        every {
            authRepository.createAuthRequestWithUpdates(any(), any(), any())
        } returns mutableCreateAuthRequestWithUpdatesFlow
        coEvery {
            authRepository.login(any(), any(), any(), any(), any(), any(), any())
        } returns LoginResult.Success
        val savedStateHandle = SavedStateHandle()
        val viewModel = createViewModel(savedStateHandle = savedStateHandle)

        fakeEnvironmentRepository.environment = Environment.Prod.Eu
        viewModel.trySendAction(LoginWithDeviceAction.ResendNotificationClick)
        viewModel.viewModelScope.cancel()
        createViewModel(savedStateHandle = savedStateHandle.recreate())
        mutableCreateAuthRequestWithUpdatesFlow.tryEmit(
            CreateAuthRequestResult.Success(
                authRequest = AUTH_REQUEST,
                privateKey = AUTH_REQUEST_PRIVATE_KEY,
                accessCode = AUTH_REQUEST_ACCESS_CODE,
            ),
        )

        verify(exactly = 3) {
            authRepository.createAuthRequestWithUpdates(
                email = EMAIL,
                authRequestType = AuthRequestType.OTHER_DEVICE,
                environment = STARTED_ENVIRONMENT,
            )
        }
        coVerify(exactly = 1) {
            authRepository.login(
                email = EMAIL,
                requestId = AUTH_REQUEST.id,
                accessCode = AUTH_REQUEST_ACCESS_CODE,
                asymmetricalKey = requireNotNull(AUTH_REQUEST.key),
                requestPrivateKey = AUTH_REQUEST_PRIVATE_KEY,
                masterPasswordHash = AUTH_REQUEST.masterPasswordHash,
                environment = STARTED_ENVIRONMENT,
            )
        }
    }

    private fun createViewModel(
        state: LoginWithDeviceState? = DEFAULT_STATE,
        savedStateHandle: SavedStateHandle = SavedStateHandle().apply {
            set("state", state)
        },
        environmentUrlData: EnvironmentUrlDataJson? = null,
    ): LoginWithDeviceViewModel =
        LoginWithDeviceViewModel(
            route = AuthGraph.LoginWithDeviceRoute(
                emailAddress = state?.emailAddress ?: EMAIL,
                loginType = state?.loginWithDeviceType ?: LoginWithDeviceType.OTHER_DEVICE,
                environmentUrlData = environmentUrlData,
            ),
            authRepository = authRepository,
            environmentRepository = fakeEnvironmentRepository,
            snackbarRelayManager = snackbarRelayManager,
            savedStateHandle = savedStateHandle,
        )
}

private const val EMAIL = "test@gmail.com"
private const val FINGERPRINT = "fingerprint"

private val DEFAULT_CONTENT_VIEW_STATE = LoginWithDeviceState.ViewState.Content(
    fingerprintPhrase = FINGERPRINT,
    loginWithDeviceType = LoginWithDeviceType.OTHER_DEVICE,
)

private val DEFAULT_STATE = LoginWithDeviceState(
    emailAddress = EMAIL,
    viewState = DEFAULT_CONTENT_VIEW_STATE,
    dialogState = null,
    loginData = null,
    loginWithDeviceType = LoginWithDeviceType.OTHER_DEVICE,
)

private val AUTH_REQUEST = AuthRequest(
    id = "1",
    publicKey = "2",
    platform = "Android",
    ipAddress = "192.168.0.1",
    key = "public",
    masterPasswordHash = "verySecureHash",
    creationDate = Instant.parse("2024-09-13T00:00:00Z"),
    responseDate = null,
    requestApproved = true,
    originUrl = "www.bitwarden.com",
    fingerprint = FINGERPRINT,
)

private const val AUTH_REQUEST_ACCESS_CODE = "accessCode"
private const val AUTH_REQUEST_PRIVATE_KEY = "private_key"

private val DEFAULT_LOGIN_DATA = LoginWithDeviceState.LoginData(
    accessCode = "accessCode",
    requestId = "1",
    masterPasswordHash = "verySecureHash",
    asymmetricalKey = "public",
    privateKey = "private_key",
)

private val STARTED_ENVIRONMENT = Environment.SelfHosted(
    environmentUrlData = EnvironmentUrlDataJson(
        base = "https://started.example",
        keyUri = "cert://ANDROID_KEY_STORE/alias",
    ),
)
