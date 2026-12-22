package com.x8bit.bitwarden.data.platform.manager.provider

import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.baseApiUrl
import com.bitwarden.data.repository.util.baseEventsUrl
import com.bitwarden.data.repository.util.baseIdentityUrl
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.platform.datasource.disk.FakeEnvironmentDiskSource
import com.x8bit.bitwarden.data.platform.provider.BaseUrlsProviderImpl
import com.x8bit.bitwarden.ky.branding.KyBrandConfig
import io.mockk.mockk
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class BaseUrlsProviderTest {

    private val fakeEnvironmentDiskSource = FakeEnvironmentDiskSource()
    private val fakeAuthDiskSource = FakeAuthDiskSource()
    private val baseUrlsManager = BaseUrlsProviderImpl(
        environmentDiskSource = fakeEnvironmentDiskSource,
        authDiskSource = fakeAuthDiskSource,
    )

    @Test
    fun `getBaseApiUrl should return correct api URL when preAuthEnvironmentUrlData is set`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = Environment.Prod.Eu.environmentUrlData
        assertEquals(
            "https://api.bitwarden.eu",
            baseUrlsManager.getBaseApiUrl(),
        )
    }

    @Test
    fun `getBaseApiUrl should return default value when preAuthEnvironmentUrlData is null`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = null
        assertEquals(
            KyBrandConfig.defaultEnvironment().baseApiUrl,
            baseUrlsManager.getBaseApiUrl(),
        )
    }

    @Test
    fun `getBaseIdentityUrl should return correct api URL when preAuthEnvironmentUrlData is set`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = Environment.Prod.Eu.environmentUrlData
        assertEquals(
            "https://identity.bitwarden.eu",
            baseUrlsManager.getBaseIdentityUrl(),
        )
    }

    @Test
    fun `getBaseIdentityUrl should return default value when preAuthEnvironmentUrlData is null`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = null
        assertEquals(
            KyBrandConfig.defaultEnvironment().baseIdentityUrl,
            baseUrlsManager.getBaseIdentityUrl(),
        )
    }

    @Test
    fun `getBaseEventsUrl should return correct api URL when preAuthEnvironmentUrlData is set`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = Environment.Prod.Eu.environmentUrlData
        assertEquals(
            "https://events.bitwarden.eu",
            baseUrlsManager.getBaseEventsUrl(),
        )
    }

    @Test
    fun `getBaseEventsUrl should return default value when preAuthEnvironmentUrlData is null`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = null
        assertEquals(
            KyBrandConfig.defaultEnvironment().baseEventsUrl,
            baseUrlsManager.getBaseEventsUrl(),
        )
    }

    @Test
    fun `getBaseFillAssistUrl should return url from disk source when present`() {
        fakeEnvironmentDiskSource.fillAssistRulesUrl = "https://example.com/"
        assertEquals("https://example.com/", baseUrlsManager.getBaseFillAssistUrl())
    }

    @Test
    fun `getBaseFillAssistUrl should return null when not set`() {
        fakeEnvironmentDiskSource.fillAssistRulesUrl = null
        assertNull(baseUrlsManager.getBaseFillAssistUrl())
    }

    @Test
    fun `stored account with null environmentUrlData resolves to legacy US urls`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = null
        fakeAuthDiskSource.userState = UserStateJson(
            activeUserId = "legacyUser",
            accounts = mapOf(
                "legacyUser" to AccountJson(
                    profile = mockk(),
                    tokens = mockk(),
                    settings = AccountJson.Settings(environmentUrlData = null),
                ),
            ),
        )
        assertEquals("https://identity.bitwarden.com", baseUrlsManager.getBaseIdentityUrl())
        assertEquals("https://api.bitwarden.com", baseUrlsManager.getBaseApiUrl())
        assertEquals("https://events.bitwarden.com", baseUrlsManager.getBaseEventsUrl())
    }

    @Test
    fun `account-scoped URLs resolve to account server even when pre-sign-in server differs`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = EnvironmentUrlDataJson(
            base = "https://other.example",
        )
        fakeAuthDiskSource.userState = UserStateJson(
            activeUserId = "userA",
            accounts = mapOf(
                "userA" to AccountJson(
                    profile = mockk(),
                    tokens = mockk(),
                    settings = AccountJson.Settings(
                        environmentUrlData = EnvironmentUrlDataJson(base = "https://server-a.example"),
                    ),
                ),
            ),
        )

        assertEquals("https://server-a.example/api", baseUrlsManager.getBaseApiUrl(userId = "userA"))
        assertEquals(
            "https://server-a.example/identity",
            baseUrlsManager.getBaseIdentityUrl(userId = "userA"),
        )
        assertEquals(
            "https://server-a.example/events",
            baseUrlsManager.getBaseEventsUrl(userId = "userA"),
        )
        assertEquals("https://other.example/api", baseUrlsManager.getBaseApiUrl())
    }

    @Test
    fun `account-scoped URLs return null when account is absent or self-hosted config is incomplete`() {
        fakeEnvironmentDiskSource.preAuthEnvironmentUrlData = EnvironmentUrlDataJson(
            base = "https://other.example",
        )
        fakeAuthDiskSource.userState = UserStateJson(
            activeUserId = "incompleteUser",
            accounts = mapOf(
                "incompleteUser" to AccountJson(
                    profile = mockk(),
                    tokens = mockk(),
                    settings = AccountJson.Settings(
                        environmentUrlData = EnvironmentUrlDataJson(
                            base = "",
                            api = "https://partial.example/api",
                        ),
                    ),
                ),
            ),
        )

        assertNull(baseUrlsManager.getBaseApiUrl(userId = "missingUser"))
        assertNull(baseUrlsManager.getBaseIdentityUrl(userId = "missingUser"))
        assertNull(baseUrlsManager.getBaseEventsUrl(userId = "missingUser"))

        assertEquals(
            "https://partial.example/api",
            baseUrlsManager.getBaseApiUrl(userId = "incompleteUser"),
        )
        assertNull(baseUrlsManager.getBaseIdentityUrl(userId = "incompleteUser"))
        assertNull(baseUrlsManager.getBaseEventsUrl(userId = "incompleteUser"))
    }
}
