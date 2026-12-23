package com.bitwarden.network.interceptor

import com.bitwarden.core.data.util.asSuccess
import com.bitwarden.network.api.UnauthenticatedIdentityApi
import com.bitwarden.network.core.NetworkResultCallAdapterFactory
import com.bitwarden.network.exception.MissingBaseUrlException
import com.bitwarden.network.model.AuthRequestTypeJson
import com.bitwarden.network.model.AuthTokenData
import com.bitwarden.network.model.IdentityTokenAuthModel
import com.bitwarden.network.model.PushTokenRequest
import com.bitwarden.network.model.SendVerificationEmailRequestJson
import com.bitwarden.network.model.VerifyEmailTokenRequestJson
import com.bitwarden.network.provider.RefreshTokenProvider
import com.bitwarden.network.service.AccountsServiceImpl
import com.bitwarden.network.service.AuthRequestsServiceImpl
import com.bitwarden.network.service.DevicesServiceImpl
import com.bitwarden.network.service.IdentityServiceImpl
import com.bitwarden.network.service.NewAuthRequestServiceImpl
import com.bitwarden.network.service.OrganizationServiceImpl
import com.bitwarden.network.service.PushServiceImpl
import com.bitwarden.network.util.DeviceModelProvider
import io.mockk.every
import io.mockk.mockk
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory
import retrofit2.create

/**
 * End-to-end HTTP routing tests confirming that token-bearing requests go to the token owner's
 * configured server while tokenless requests use the pre-sign-in server.
 */
class AccountRoutingEndToEndTest {

    private lateinit var accountAServer: MockWebServer
    private lateinit var preAuthServerB: MockWebServer

    @BeforeEach
    fun setUp() {
        accountAServer = MockWebServer().apply { start() }
        preAuthServerB = MockWebServer().apply { start() }
    }

    @AfterEach
    fun tearDown() {
        accountAServer.shutdown()
        preAuthServerB.shutdown()
    }

    @Test
    fun `token-bearing API and refresh requests route to account A while pre-login routes to server B`() =
        runTest {
            val serverAOrigin = accountAServer.url("/").toString().trimEnd('/')
            val serverBOrigin = preAuthServerB.url("/").toString().trimEnd('/')
            val baseUrlsProvider = object : BaseUrlsProvider {
                override fun getBaseApiUrl(): String = "$serverBOrigin/api"
                override fun getBaseApiUrl(userId: String): String? =
                    if (userId == "user-a") "$serverAOrigin/api" else null

                override fun getBaseIdentityUrl(): String = "$serverBOrigin/identity"
                override fun getBaseIdentityUrl(userId: String): String? =
                    if (userId == "user-a") "$serverAOrigin/identity" else null

                override fun getBaseEventsUrl(): String = "$serverBOrigin/events"
                override fun getBaseEventsUrl(userId: String): String? =
                    if (userId == "user-a") "$serverAOrigin/events" else null

                override fun getBaseFillAssistUrl(): String? = null
            }
            val interceptors = BaseUrlInterceptors(baseUrlsProvider)
            val authTokenManager = AuthTokenManager(
                clock = Clock.fixed(Instant.parse("2026-12-22T12:00:00Z"), ZoneOffset.UTC),
                authTokenProvider = object : AuthTokenProvider {
                    override fun getAuthTokenDataOrNull(userId: String): AuthTokenData? =
                        if (userId == "user-a") {
                            AuthTokenData(
                                userId = "user-a",
                                accessToken = "access-a",
                                expiresAtSec = Instant.parse("2026-12-22T13:00:00Z").epochSecond,
                            )
                        } else {
                            null
                        }

                    override fun getAuthTokenDataOrNull(): AuthTokenData? =
                        getAuthTokenDataOrNull("user-a")
                },
            ).apply {
                refreshTokenProvider = object : RefreshTokenProvider {
                    override fun refreshAccessTokenSynchronously(userId: String): Result<String> =
                        "refreshed-$userId".asSuccess()
                }
            }

            // 1. Authenticated API request goes to account A's server, not pre-sign-in server B.
            accountAServer.enqueue(MockResponse().setResponseCode(200).setBody("{}"))
            val apiClient = OkHttpClient.Builder()
                .addInterceptor(authTokenManager)
                .addInterceptor(interceptors.apiInterceptor)
                .build()
            apiClient.newCall(
                Request.Builder().url("https://api.bitwarden.com/sync").build(),
            ).execute().use { response ->
                assertEquals(200, response.code)
            }
            assertEquals(1, accountAServer.requestCount)
            assertEquals(0, preAuthServerB.requestCount)
            val apiReq = accountAServer.takeRequest()
            assertEquals("/api/sync", apiReq.path)
            assertEquals("Bearer access-a", apiReq.getHeader("Authorization"))

            // 2. Refresh token request for account A goes to account A's identity server.
            accountAServer.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"access_token":"new-a","expires_in":3600,"token_type":"Bearer","refresh_token":"new-ref-a"}""",
                ),
            )
            val json = Json { ignoreUnknownKeys = true }
            val identityRetrofit = Retrofit.Builder()
                .baseUrl("https://api.bitwarden.com")
                .addConverterFactory(json.asConverterFactory("application/json".toMediaType()))
                .addCallAdapterFactory(NetworkResultCallAdapterFactory())
                .client(
                    OkHttpClient.Builder()
                        .addInterceptor(interceptors.identityInterceptor)
                        .build(),
                )
                .build()
            val identityService = IdentityServiceImpl(
                unauthenticatedIdentityApi = identityRetrofit.create<UnauthenticatedIdentityApi>(),
                json = json,
                deviceModelProvider = mockk<DeviceModelProvider> {
                    every { deviceModel } returns "Pixel-Test"
                },
            )
            val refreshResult = identityService.refreshTokenSynchronously(
                userId = "user-a",
                refreshToken = "refresh-a",
            )
            assertTrue(refreshResult.isSuccess)
            assertEquals(2, accountAServer.requestCount)
            assertEquals(0, preAuthServerB.requestCount)
            val refreshReq = accountAServer.takeRequest()
            assertEquals("/identity/connect/token", refreshReq.path)

            // 3. A pre-login request goes to the server its sign-in started on.
            preAuthServerB.enqueue(
                MockResponse().setResponseCode(200).setBody("""{"kdf":0,"kdfIterations":600000}"""),
            )
            val preLoginResult = identityService.preLogin(
                email = "b@server-b.example",
                baseIdentityUrl = "$serverBOrigin/identity",
            )
            assertTrue(preLoginResult.isSuccess)
            assertEquals(2, accountAServer.requestCount)
            assertEquals(1, preAuthServerB.requestCount)
            val preLoginReq = preAuthServerB.takeRequest()
            assertEquals("/identity/accounts/prelogin", preLoginReq.path)

            // 4. A sign-in started on server A stays there although server B is now selected.
            accountAServer.enqueue(MockResponse().setResponseCode(400).setBody("{}"))
            identityService.getToken(
                uniqueAppId = "app",
                deeplinkScheme = "https",
                email = "a@server-a.example",
                authModel = IdentityTokenAuthModel.MasterPassword(
                    username = "a@server-a.example",
                    password = "hash",
                ),
                baseIdentityUrl = "$serverAOrigin/identity",
            )
            assertEquals(3, accountAServer.requestCount)
            assertEquals(1, preAuthServerB.requestCount)
            assertEquals("/identity/connect/token", accountAServer.takeRequest().path)

            // 5. Without a URL for that server the sign-in fails; it never falls back to server B.
            val missingUrlResult = identityService.preLogin(
                email = "a@server-a.example",
                baseIdentityUrl = null,
            )
            assertTrue(missingUrlResult.isFailure)
            assertEquals(3, accountAServer.requestCount)
            assertEquals(1, preAuthServerB.requestCount)
        }

    @Test
    fun `tokenless sign-in requests go to the server the sign-in started on`() = runTest {
        val startedOrigin = accountAServer.url("/").toString().trimEnd('/')
        val selectedOrigin = preAuthServerB.url("/").toString().trimEnd('/')
        val interceptors = BaseUrlInterceptors(
            mockk<BaseUrlsProvider> {
                every { getBaseApiUrl() } returns "$selectedOrigin/api"
                every { getBaseIdentityUrl() } returns "$selectedOrigin/identity"
            },
        )
        val json = Json { ignoreUnknownKeys = true }
        fun retrofit(interceptor: BaseUrlInterceptor): Retrofit = Retrofit.Builder()
            .baseUrl("https://placeholder.invalid")
            .addConverterFactory(json.asConverterFactory("application/json".toMediaType()))
            .addCallAdapterFactory(NetworkResultCallAdapterFactory())
            .client(OkHttpClient.Builder().addInterceptor(interceptor).build())
            .build()
        val apiRetrofit = retrofit(interceptors.apiInterceptor)
        val identityService = IdentityServiceImpl(
            unauthenticatedIdentityApi = retrofit(interceptors.identityInterceptor).create(),
            json = json,
            deviceModelProvider = mockk { every { deviceModel } returns "Pixel-Test" },
        )
        val organizationService = OrganizationServiceImpl(
            authenticatedOrganizationApi = mockk(),
            unauthenticatedOrganizationApi = apiRetrofit.create(),
        )
        val newAuthRequestService = NewAuthRequestServiceImpl(
            authenticatedAuthRequestsApi = mockk(),
            unauthenticatedAuthRequestsApi = apiRetrofit.create(),
        )
        val devicesService = DevicesServiceImpl(
            authenticatedDevicesApi = mockk(),
            unauthenticatedDevicesApi = apiRetrofit.create(),
        )
        val accountsService = AccountsServiceImpl(
            unauthenticatedAccountsApi = apiRetrofit.create(),
            authenticatedAccountsApi = mockk(),
            unauthenticatedKeyConnectorApi = mockk(),
            authenticatedKeyConnectorApi = mockk(),
            json = json,
        )
        val sendAll: suspend (String?) -> List<Result<*>> = { origin ->
            val apiUrl = origin?.let { "$it/api" }
            val identityUrl = origin?.let { "$it/identity" }
            listOf(
                organizationService.getVerifiedOrganizationDomainSsoDetails("email", apiUrl),
                identityService.prevalidateSso("organization", identityUrl),
                identityService.getToken(
                    uniqueAppId = "app",
                    deeplinkScheme = "https",
                    email = "email",
                    authModel = IdentityTokenAuthModel.SingleSignOn(
                        ssoCode = "code",
                        ssoCodeVerifier = "verifier",
                        ssoRedirectUri = "uri",
                    ),
                    baseIdentityUrl = identityUrl,
                ),
                devicesService.getIsKnownDevice("email", "app", apiUrl),
                newAuthRequestService.createAuthRequest(
                    email = "email",
                    publicKey = "key",
                    deviceId = "app",
                    accessCode = "access",
                    fingerprint = "fingerprint",
                    authRequestType = AuthRequestTypeJson.LOGIN_WITH_DEVICE,
                    baseApiUrl = apiUrl,
                    userId = null,
                ),
                newAuthRequestService.getAuthRequestUpdate("1", "access", false, apiUrl, null),
                accountsService.requestPasswordHint("email", apiUrl),
                identityService.sendVerificationEmail(
                    body = SendVerificationEmailRequestJson("email", null, false),
                    baseIdentityUrl = identityUrl,
                ),
                identityService.verifyEmailRegistrationToken(
                    body = VerifyEmailTokenRequestJson(email = "email", token = "token"),
                    baseIdentityUrl = identityUrl,
                ),
            )
        }

        repeat(9) { accountAServer.enqueue(MockResponse().setResponseCode(500)) }
        sendAll(startedOrigin)
        assertEquals(
            listOf(
                "/api/organizations/domain/sso/verified",
                "/identity/sso/prevalidate?domainHint=organization",
                "/identity/connect/token",
                "/api/devices/knowndevice",
                "/api/auth-requests",
                "/api/auth-requests/1/response?code=access",
                "/api/accounts/password-hint",
                "/identity/accounts/register/send-verification-email",
                "/identity/accounts/register/verification-email-clicked",
            ),
            List(accountAServer.requestCount) { accountAServer.takeRequest().path },
        )

        // Without a URL for that server they fail instead of going to the selected server.
        sendAll(null).forEach {
            assertTrue(it.exceptionOrNull() is MissingBaseUrlException)
        }
        assertEquals(9, accountAServer.requestCount)
        assertEquals(0, preAuthServerB.requestCount)
    }

    @Test
    fun `a request of one account keeps its token and server after another becomes active`() =
        runTest {
            val requestOrigin = accountAServer.url("/").toString().trimEnd('/')
            val activeOrigin = preAuthServerB.url("/").toString().trimEnd('/')
            fun tokens(id: String) = AuthTokenData(
                userId = id,
                accessToken = "access-$id",
                expiresAtSec = Instant.parse("2026-12-22T13:00:00Z").epochSecond,
            )
            val authTokenManager = AuthTokenManager(
                clock = Clock.fixed(Instant.parse("2026-12-22T12:00:00Z"), ZoneOffset.UTC),
                authTokenProvider = mockk {
                    every { getAuthTokenDataOrNull() } returns tokens("active")
                    every { getAuthTokenDataOrNull("active") } returns tokens("active")
                    every { getAuthTokenDataOrNull("requester") } returns tokens("requester")
                    every { getAuthTokenDataOrNull("signed-out") } returns null
                },
            )
            val interceptors = BaseUrlInterceptors(
                mockk<BaseUrlsProvider> {
                    every { getBaseApiUrl() } returns "$activeOrigin/api"
                    every { getBaseApiUrl("active") } returns "$activeOrigin/api"
                    every { getBaseApiUrl("requester") } returns "$requestOrigin/api"
                    every { getBaseApiUrl("signed-out") } returns "$requestOrigin/api"
                },
            )
            val json = Json { ignoreUnknownKeys = true }
            val retrofit = Retrofit.Builder()
                .baseUrl("https://placeholder.invalid")
                .addConverterFactory(json.asConverterFactory("application/json".toMediaType()))
                .addCallAdapterFactory(NetworkResultCallAdapterFactory())
                .client(
                    OkHttpClient.Builder()
                        .addInterceptor(authTokenManager)
                        .addInterceptor(interceptors.apiInterceptor)
                        .build(),
                )
                .build()
            val newAuthRequestService = NewAuthRequestServiceImpl(
                authenticatedAuthRequestsApi = retrofit.create(),
                unauthenticatedAuthRequestsApi = mockk(),
            )
            val authRequestsService = AuthRequestsServiceImpl(
                authenticatedAuthRequestsApi = retrofit.create(),
            )
            val pushService = PushServiceImpl(pushApi = retrofit.create(), appId = "app")
            val sendAll: suspend (String) -> List<Result<*>> = { userId ->
                listOf(
                    newAuthRequestService.createAuthRequest(
                        email = "email",
                        publicKey = "key",
                        deviceId = "app",
                        accessCode = "access",
                        fingerprint = "fingerprint",
                        authRequestType = AuthRequestTypeJson.ADMIN_APPROVAL,
                        baseApiUrl = null,
                        userId = userId,
                    ),
                    newAuthRequestService.getAuthRequestUpdate("1", "access", true, null, userId),
                    authRequestsService.getAuthRequest(requestId = "2", userId = userId),
                    authRequestsService.updateAuthRequest(
                        userId = userId,
                        requestId = "3",
                        key = "key",
                        masterPasswordHash = null,
                        deviceId = "app",
                        isApproved = true,
                    ),
                    pushService.putDeviceToken(userId = userId, body = PushTokenRequest("push")),
                )
            }

            repeat(5) { accountAServer.enqueue(MockResponse().setResponseCode(500)) }
            sendAll("requester")
            val requests = List(accountAServer.requestCount) { accountAServer.takeRequest() }
            assertEquals(
                listOf(
                    "/api/auth-requests/admin-request",
                    "/api/auth-requests/1",
                    "/api/auth-requests/2",
                    "/api/auth-requests/3",
                    "/api/devices/identifier/app/token",
                ),
                requests.map { it.path },
            )
            assertEquals(
                setOf("Bearer access-requester"),
                requests.map { it.getHeader("Authorization") }.toSet(),
            )

            // An account that signed out meanwhile sends nothing, and never as somebody else.
            assertTrue(sendAll("signed-out").all { it.isFailure })
            assertEquals(5, accountAServer.requestCount)
            assertEquals(0, preAuthServerB.requestCount)
        }
}
