package com.bitwarden.network.interceptor

import com.bitwarden.network.exception.MissingBaseUrlException
import okhttp3.Request
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.Base64

class BaseUrlInterceptorTest {
    private var baseUrl: String? = null
    private val baseUrlInterceptor = BaseUrlInterceptor { baseUrl }

    @Test
    fun `intercept with a null base URL should proceed with the original request`() {
        val request = Request.Builder().url("http://www.fake.com/").build()
        val chain = FakeInterceptorChain(request)

        val response = baseUrlInterceptor.intercept(chain)

        assertEquals(request, response.request)
        assertEquals("http", response.request.url.scheme)
        assertEquals("www.fake.com", response.request.url.host)
    }

    @Test
    fun `intercept with a non-null base URL should update the base URL used by the request`() {
        baseUrl = "https://api.bitwarden.com"

        val request = Request.Builder().url("http://www.fake.com/").build()
        val chain = FakeInterceptorChain(request)

        val response = baseUrlInterceptor.intercept(chain)

        assertNotEquals(request, response.request)
        assertEquals("https", response.request.url.scheme)
        assertEquals("api.bitwarden.com", response.request.url.host)
    }

    @Test
    fun `intercept with requireBaseUrl throws MissingBaseUrlException when base URL is null or blank`() {
        val requiredInterceptor = BaseUrlInterceptor(requireBaseUrl = true) { baseUrl }
        val request = Request.Builder().url("https://api.bitwarden.com/sync").build()

        baseUrl = null
        assertThrows(MissingBaseUrlException::class.java) {
            requiredInterceptor.intercept(FakeInterceptorChain(request))
        }

        baseUrl = ""
        assertThrows(MissingBaseUrlException::class.java) {
            requiredInterceptor.intercept(FakeInterceptorChain(request))
        }
    }

    @Test
    fun `BaseUrlInterceptors routes token-tagged requests to account server instead of pre-sign-in server`() {
        val provider = FakeRoutingBaseUrlsProvider(
            preAuthApi = "https://server-b.example/api",
            preAuthIdentity = "https://server-b.example/identity",
            preAuthEvents = "https://server-b.example/events",
            accountApi = mapOf("user-a" to "https://server-a.example/api"),
            accountIdentity = mapOf("user-a" to "https://server-a.example/identity"),
            accountEvents = mapOf("user-a" to "https://server-a.example/events"),
        )
        val interceptors = BaseUrlInterceptors(provider)

        val apiRequest = Request.Builder()
            .url("https://api.bitwarden.com/sync")
            .header("Authorization", "Bearer token-a")
            .tag(AuthenticatedUserIdTag::class.java, AuthenticatedUserIdTag("user-a"))
            .build()
        val apiResponse = interceptors.apiInterceptor.intercept(FakeInterceptorChain(apiRequest))
        assertEquals("https://server-a.example/api/sync", apiResponse.request.url.toString())

        val identityRequest = Request.Builder()
            .url("https://api.bitwarden.com/connect/token")
            .tag(AuthenticatedUserIdTag::class.java, AuthenticatedUserIdTag("user-a"))
            .build()
        val identityResponse = interceptors.identityInterceptor
            .intercept(FakeInterceptorChain(identityRequest))
        assertEquals(
            "https://server-a.example/identity/connect/token",
            identityResponse.request.url.toString(),
        )

        val eventsRequest = Request.Builder()
            .url("https://api.bitwarden.com/collect")
            .header("Authorization", "Bearer token-a")
            .tag(AuthenticatedUserIdTag::class.java, AuthenticatedUserIdTag("user-a"))
            .build()
        val eventsResponse = interceptors.eventsInterceptor
            .intercept(FakeInterceptorChain(eventsRequest))
        assertEquals("https://server-a.example/events/collect", eventsResponse.request.url.toString())
    }

    @Test
    fun `BaseUrlInterceptors routes unauthenticated requests to pre-sign-in server`() {
        val provider = FakeRoutingBaseUrlsProvider(
            preAuthApi = "https://server-b.example/api",
            preAuthIdentity = "https://server-b.example/identity",
            preAuthEvents = "https://server-b.example/events",
            accountApi = mapOf("user-a" to "https://server-a.example/api"),
            accountIdentity = mapOf("user-a" to "https://server-a.example/identity"),
            accountEvents = mapOf("user-a" to "https://server-a.example/events"),
        )
        val interceptors = BaseUrlInterceptors(provider)

        val preLoginRequest = Request.Builder()
            .url("https://api.bitwarden.com/accounts/prelogin")
            .build()
        val response = interceptors.identityInterceptor
            .intercept(FakeInterceptorChain(preLoginRequest))
        assertEquals(
            "https://server-b.example/identity/accounts/prelogin",
            response.request.url.toString(),
        )
    }

    @Test
    fun `BaseUrlInterceptors fails closed when tagged account has no configured server`() {
        val provider = FakeRoutingBaseUrlsProvider(
            preAuthApi = "https://server-b.example/api",
            preAuthIdentity = "https://server-b.example/identity",
            preAuthEvents = "https://server-b.example/events",
            accountApi = emptyMap(),
            accountIdentity = emptyMap(),
            accountEvents = emptyMap(),
        )
        val interceptors = BaseUrlInterceptors(provider)

        val request = Request.Builder()
            .url("https://api.bitwarden.com/sync")
            .header("Authorization", "Bearer token-a")
            .tag(AuthenticatedUserIdTag::class.java, AuthenticatedUserIdTag("missing-user"))
            .build()
        assertThrows(MissingBaseUrlException::class.java) {
            interceptors.apiInterceptor.intercept(FakeInterceptorChain(request))
        }
    }

    @Test
    fun `BaseUrlInterceptors routes bearer JWT requests without user tag to JWT account server`() {
        val provider = FakeRoutingBaseUrlsProvider(
            preAuthApi = "https://server-b.example/api",
            preAuthIdentity = "https://server-b.example/identity",
            preAuthEvents = "https://server-b.example/events",
            accountApi = mapOf("user-a" to "https://server-a.example/api"),
            accountIdentity = emptyMap(),
            accountEvents = emptyMap(),
        )
        val interceptors = BaseUrlInterceptors(provider)
        val payload = """{"sub":"user-a","email":"a@example.com","email_verified":true,""" +
            """"name":"A","exp":2000000000,"premium":false,"amr":["Application"]}"""
        val jwt = "eyJhbGciOiJub25lIn0." +
            Base64.getUrlEncoder().withoutPadding().encodeToString(payload.toByteArray()) +
            ".sig"

        val request = Request.Builder()
            .url("https://api.bitwarden.com/accounts/profile")
            .header("Authorization", "Bearer $jwt")
            .build()
        val response = interceptors.apiInterceptor.intercept(FakeInterceptorChain(request))
        assertEquals("https://server-a.example/api/accounts/profile", response.request.url.toString())
    }

    @Test
    fun `BaseUrlInterceptors uses ExplicitBaseUrlTag when present`() {
        val provider = FakeRoutingBaseUrlsProvider(
            preAuthApi = "https://server-b.example/api",
            preAuthIdentity = "https://server-b.example/identity",
            preAuthEvents = "https://server-b.example/events",
            accountApi = emptyMap(),
            accountIdentity = emptyMap(),
            accountEvents = emptyMap(),
        )
        val interceptors = BaseUrlInterceptors(provider)
        val request = Request.Builder()
            .url("https://api.bitwarden.com/accounts/set-key-connector-key")
            .header("Authorization", "Bearer onboarding-token")
            .tag(ExplicitBaseUrlTag::class.java, ExplicitBaseUrlTag("https://server-a.example/api"))
            .build()
        val response = interceptors.apiInterceptor.intercept(FakeInterceptorChain(request))
        assertEquals(
            "https://server-a.example/api/accounts/set-key-connector-key",
            response.request.url.toString(),
        )
    }
}

private class FakeRoutingBaseUrlsProvider(
    private val preAuthApi: String?,
    private val preAuthIdentity: String?,
    private val preAuthEvents: String?,
    private val accountApi: Map<String, String?>,
    private val accountIdentity: Map<String, String?>,
    private val accountEvents: Map<String, String?>,
) : BaseUrlsProvider {
    override fun getBaseApiUrl(): String? = preAuthApi
    override fun getBaseApiUrl(userId: String): String? = accountApi[userId]
    override fun getBaseIdentityUrl(): String? = preAuthIdentity
    override fun getBaseIdentityUrl(userId: String): String? = accountIdentity[userId]
    override fun getBaseEventsUrl(): String? = preAuthEvents
    override fun getBaseEventsUrl(userId: String): String? = accountEvents[userId]
    override fun getBaseFillAssistUrl(): String? = null
}
