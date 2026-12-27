package com.x8bit.bitwarden.ky

import androidx.lifecycle.SavedStateHandle
import com.bitwarden.core.data.manager.dispatcher.FakeDispatcherManager
import com.bitwarden.core.data.manager.model.FlagKey
import com.bitwarden.core.data.repository.util.bufferedMutableSharedFlow
import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.datasource.disk.model.ServerConfig
import com.bitwarden.data.repository.ServerConfigRepository
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.baseApiUrl
import com.bitwarden.data.repository.util.baseEventsUrl
import com.bitwarden.data.repository.util.baseIconUrl
import com.bitwarden.data.repository.util.baseIdentityUrl
import com.bitwarden.data.repository.util.baseWebSendUrl
import com.bitwarden.data.repository.util.baseWebVaultUrlOrDefault
import com.bitwarden.ui.platform.components.snackbar.model.BitwardenSnackbarData
import com.bitwarden.ui.platform.manager.snackbar.SnackbarRelayManager
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.auth.datasource.disk.model.AccountJson
import com.x8bit.bitwarden.data.auth.datasource.disk.model.UserStateJson
import com.x8bit.bitwarden.data.auth.datasource.disk.util.FakeAuthDiskSource
import com.x8bit.bitwarden.data.auth.repository.AuthRepository
import com.x8bit.bitwarden.data.platform.datasource.disk.FakeEnvironmentDiskSource
import com.x8bit.bitwarden.data.platform.manager.FeatureFlagManager
import com.x8bit.bitwarden.data.platform.provider.BaseUrlsProviderImpl
import com.x8bit.bitwarden.data.platform.repository.EnvironmentRepositoryImpl
import com.x8bit.bitwarden.data.vault.repository.VaultRepository
import com.x8bit.bitwarden.ky.branding.KyBrandConfig
import com.x8bit.bitwarden.ky.branding.toAppEnvironmentOrDefault
import com.x8bit.bitwarden.ui.auth.feature.landing.LandingState
import com.x8bit.bitwarden.ui.auth.feature.landing.LandingViewModel
import com.x8bit.bitwarden.ui.auth.feature.startregistration.StartRegistrationState
import com.x8bit.bitwarden.ui.platform.model.SnackbarRelay
import io.mockk.every
import io.mockk.mockk
import kotlinx.collections.immutable.persistentListOf
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.net.URI
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Verifies Krotri flavor rebranding, default server configuration, flavor isolation (`krotri` vs
 * `ky`), default string coverage, and GPL-3.0 open-source attribution compliance.
 */
class KrotriBrandingTest {

    @Test
    fun `krotri builds offer only Krotri's server`() {
        val landing = LandingState(
            emailInput = "",
            isContinueButtonEnabled = false,
            isRememberEmailEnabled = false,
            selectedEnvironmentType = Environment.Type.US,
            selectedEnvironmentLabel = KyBrandConfig.defaultRegionLabel(),
            isSelectedEnvironmentFedRamp = false,
            dialog = null,
            accountSummaries = persistentListOf(),
            isFedRampEnabled = false,
            disableCreateAccount = false,
        )
        val registration = StartRegistrationState(
            emailInput = "",
            nameInput = "",
            isReceiveMarketingEmailsToggled = false,
            isContinueButtonEnabled = false,
            selectedEnvironmentType = Environment.Type.US,
            dialog = null,
        )
        for (options in listOf(landing.environmentTypeOptions, registration.environmentTypeOptions)) {
            if (KyBrandConfig.isKrotriBrand) {
                assertEquals(listOf(Environment.Type.US), options)
            } else {
                assertTrue(Environment.Type.SELF_HOSTED in options)
            }
        }
    }

    @Test
    fun `only an account on the hosted server is deleted on the Krotri account page`() {
        fun url(base: String, isHostedBrand: Boolean = true) =
            KyBrandConfig.hostedAccountDeletionUrl(
                environment = Environment.SelfHosted(EnvironmentUrlDataJson(base = base)),
                isHostedBrand = isHostedBrand,
                hostedOrigin = "https://vault.krotri.app",
                issuerOrigin = "https://id.krotri.app",
            )
        assertEquals("https://id.krotri.app/#/settings/account", url("https://vault.krotri.app"))
        assertEquals(null, url("https://vault.example.com"))
        assertEquals(null, url("https://vault.krotri.app", isHostedBrand = false))
    }

    @Test
    fun `krotri flavor default environment points to vault krotri app`() {
        val env = KyBrandConfig.defaultEnvironment(
            isHostedBrand = true,
            hostedOrigin = "https://vault.krotri.app",
        )
        assertEquals("vault.krotri.app", env.label)
        assertEquals("https://vault.krotri.app", env.environmentUrlData.base)
        assertEquals("https://vault.krotri.app/api", env.baseApiUrl)
        assertEquals("https://vault.krotri.app/identity", env.baseIdentityUrl)
        assertEquals("https://vault.krotri.app/events", env.baseEventsUrl)
        assertEquals("https://vault.krotri.app/icons", env.baseIconUrl)
        assertEquals("https://vault.krotri.app", env.baseWebVaultUrlOrDefault)
        assertEquals("https://vault.krotri.app/#/send/", env.baseWebSendUrl)
        assertFalse(env.baseApiUrl.contains("bitwarden.com"))
        assertTrue(
            KyBrandConfig.isDefaultHostedEnvironment(
                environment = env,
                isHostedBrand = true,
                hostedOrigin = "https://vault.krotri.app",
            ),
        )
        assertEquals(
            Environment.Type.US,
            KyBrandConfig.selectorTypeFor(
                environment = env,
                isHostedBrand = true,
                hostedOrigin = "https://vault.krotri.app",
            ),
        )
    }

    @Test
    fun `krotri flavor preserves custom self hosted servers cleanly`() {
        val custom = Environment.SelfHosted(
            EnvironmentUrlDataJson(base = "https://vault.selfhosted.example"),
        )
        assertFalse(
            KyBrandConfig.isDefaultHostedEnvironment(
                environment = custom,
                isHostedBrand = true,
                hostedOrigin = "https://vault.krotri.app",
            ),
        )
        assertEquals(
            Environment.Type.SELF_HOSTED,
            KyBrandConfig.selectorTypeFor(
                environment = custom,
                isHostedBrand = true,
                hostedOrigin = "https://vault.krotri.app",
            ),
        )
        assertEquals("vault.selfhosted.example", custom.label)
        assertEquals("https://vault.selfhosted.example/api", custom.baseApiUrl)
    }

    @Test
    fun `an account is on the hosted server whichever URL names it`() {
        fun isOnHostedServer(data: EnvironmentUrlDataJson, isHostedBrand: Boolean = true) =
            KyBrandConfig.isOnHostedServer(
                environment = Environment.SelfHosted(data),
                isHostedBrand = isHostedBrand,
                hostedOrigin = "https://vault.krotri.app",
            )

        val hosted = "https://vault.krotri.app"
        val other = "https://vault.example.com"
        listOf(
            EnvironmentUrlDataJson(base = hosted),
            EnvironmentUrlDataJson(base = "$hosted/"),
            EnvironmentUrlDataJson(base = "HTTPS://Vault.Krotri.App:443/"),
            EnvironmentUrlDataJson(base = hosted, api = "$hosted/api"),
            EnvironmentUrlDataJson(base = hosted, icon = "$other/icons"),
            EnvironmentUrlDataJson(base = "", api = "$hosted/api"),
            EnvironmentUrlDataJson(base = other, api = "$hosted/api"),
            EnvironmentUrlDataJson(base = other, identity = "$hosted/identity"),
        ).forEach {
            assertTrue(isOnHostedServer(it), "$it")
            assertFalse(isOnHostedServer(it, isHostedBrand = false), "$it")
        }
        listOf(
            EnvironmentUrlDataJson(base = ""),
            EnvironmentUrlDataJson(base = other),
            EnvironmentUrlDataJson(base = "$other/vault.krotri.app"),
            EnvironmentUrlDataJson(base = "https://vault.krotri.app.example.com"),
        ).forEach { assertFalse(isOnHostedServer(it), "$it") }
    }

    @Test
    fun `ky flavor does not receive krotri branding or krotri default server`() {
        val kyEnv = KyBrandConfig.defaultEnvironment(
            isHostedBrand = false,
            hostedOrigin = "",
        )
        assertEquals(Environment.Prod.Us, kyEnv)
        assertEquals("bitwarden.com", kyEnv.label)
        assertEquals(
            "bitwarden.com",
            KyBrandConfig.defaultRegionLabel(isHostedBrand = false, hostedHost = ""),
        )
        assertEquals(
            "https://bitwarden.com/privacy",
            KyBrandConfig.privacyPolicyUrl(isHostedBrand = false),
        )
        assertEquals(
            "https://bitwarden.com/terms/",
            KyBrandConfig.termsUrl(isHostedBrand = false),
        )
        assertEquals(
            "https://bitwarden.com/help",
            KyBrandConfig.helpUrl("https://bitwarden.com/help", isHostedBrand = false),
        )
        assertEquals(
            "bitwarden.com",
            KyBrandConfig.externalSiteDomainLabel(isHostedBrand = false),
        )
        assertFalse(
            KyBrandConfig
                .copyrightInfo(year = 2026, isHostedBrand = false)
                .contains("Krotri", ignoreCase = true),
        )
        assertFalse(
            KyBrandConfig
                .exportFilePrefix(isHostedBrand = false)
                .contains("krotri", ignoreCase = true),
        )
    }

    @Test
    fun `active build flavor default environment matches build config`() {
        val env = (null as EnvironmentUrlDataJson?).toAppEnvironmentOrDefault()
        if (BuildConfig.IS_HOSTED_BRAND) {
            assertEquals(BuildConfig.HOSTED_VAULT_HOST, env.label)
            assertEquals(BuildConfig.HOSTED_VAULT_ORIGIN, env.environmentUrlData.base)
            assertTrue(env.baseApiUrl.startsWith(BuildConfig.HOSTED_VAULT_ORIGIN))
            assertFalse(env.baseApiUrl.contains("bitwarden.com"))
        } else {
            assertEquals(Environment.Prod.Us, env)
        }
    }

    @Test
    fun `krotri urls and gpl attribution are properly configured`() {
        assertEquals(
            "https://krotri.com",
            KyBrandConfig.helpUrl("https://bitwarden.com/help", isHostedBrand = true),
        )
        assertEquals(
            "https://krotri.com/privacy.html",
            KyBrandConfig.privacyPolicyUrl(isHostedBrand = true),
        )
        assertEquals(
            "https://krotri.com/terms.html",
            KyBrandConfig.termsUrl(isHostedBrand = true),
        )
        assertEquals("krotri.com", KyBrandConfig.externalSiteDomainLabel(isHostedBrand = true))
        assertEquals(
            "https://github.com/Busnes-app/KyVault-for-Android",
            KyBrandConfig.SOURCE_CODE_URL,
        )

        val copyright = KyBrandConfig.copyrightInfo(year = 2026, isHostedBrand = true)
        assertTrue(copyright.contains("Based on Bitwarden's open-source Android app"))
        assertTrue(copyright.contains("GPL-3.0-only"))
        assertTrue(copyright.contains("Bitwarden Inc."))
        assertTrue(copyright.contains("support@krotri.com"))
    }

    @Test
    fun `stored null-env account keeps US host and resets cleanly on last-account logout`() {
        val authDiskSource = FakeAuthDiskSource()
        val environmentDiskSource = FakeEnvironmentDiskSource()
        val environmentRepository = EnvironmentRepositoryImpl(
            environmentDiskSource = environmentDiskSource,
            authDiskSource = authDiskSource,
            dispatcherManager = FakeDispatcherManager(),
        )
        val baseUrlsProvider = BaseUrlsProviderImpl(
            environmentDiskSource = environmentDiskSource,
            authDiskSource = authDiskSource,
        )

        // Fresh install without stored accounts uses the active flavor's default server.
        if (BuildConfig.IS_HOSTED_BRAND) {
            assertEquals(
                BuildConfig.HOSTED_VAULT_ORIGIN,
                environmentRepository.environment.environmentUrlData.base,
            )
            assertEquals(
                "${BuildConfig.HOSTED_VAULT_ORIGIN}/identity",
                baseUrlsProvider.getBaseIdentityUrl(),
            )
        } else {
            assertEquals(Environment.Prod.Us, environmentRepository.environment)
        }

        // Cold start with an existing stored legacy account whose environmentUrlData is null:
        // must resolve to Bitwarden US before and after initialize().
        val legacyAccountId = "legacy-us-user"
        val krotriAccountId = "krotri-user"
        val legacyAccount = AccountJson(
            profile = mockk(),
            tokens = mockk(),
            settings = AccountJson.Settings(environmentUrlData = null),
        )
        val krotriAccount = AccountJson(
            profile = mockk(),
            tokens = mockk(),
            settings = AccountJson.Settings(
                environmentUrlData = EnvironmentUrlDataJson(base = "https://vault.krotri.app"),
            ),
        )
        authDiskSource.userState = UserStateJson(
            activeUserId = legacyAccountId,
            accounts = mapOf(
                legacyAccountId to legacyAccount,
                krotriAccountId to krotriAccount,
            ),
        )
        assertEquals(Environment.Prod.Us, environmentRepository.environment)
        assertEquals("https://identity.bitwarden.com", baseUrlsProvider.getBaseIdentityUrl())
        assertEquals("https://api.bitwarden.com", baseUrlsProvider.getBaseApiUrl())

        // Initialize environment tracking, switch to Krotri account, then select the legacy
        // null-environment account and verify base URL resolution targets identity.bitwarden.com.
        environmentRepository.initialize()
        authDiskSource.userState = authDiskSource.userState!!.copy(activeUserId = krotriAccountId)
        assertEquals("https://vault.krotri.app/identity", baseUrlsProvider.getBaseIdentityUrl())

        authDiskSource.userState = authDiskSource.userState!!.copy(activeUserId = legacyAccountId)
        assertEquals(Environment.Prod.Us, environmentRepository.environment)
        assertEquals("https://identity.bitwarden.com", baseUrlsProvider.getBaseIdentityUrl())
        assertEquals("https://api.bitwarden.com", baseUrlsProvider.getBaseApiUrl())
        assertEquals("https://events.bitwarden.com", baseUrlsProvider.getBaseEventsUrl())
        assertEquals(
            "identity.bitwarden.com",
            URI.create(baseUrlsProvider.getBaseIdentityUrl()).host,
        )
        assertFalse(requireNotNull(baseUrlsProvider.getBaseIdentityUrl()).contains("krotri"))

        // Log out the last account (legacy US): pre-auth environment must reset to the flavor
        // default so LandingViewModel's displayed host matches the actual API & identity host.
        authDiskSource.userState = null
        val authRepository = mockk<AuthRepository>(relaxed = true) {
            every { rememberedEmailAddress } returns null
            every { userStateFlow } returns MutableStateFlow(null)
        }
        val vaultRepository = mockk<VaultRepository>(relaxed = true)
        val serverConfigRepository = mockk<ServerConfigRepository> {
            every { serverConfigStateFlow } returns MutableStateFlow<ServerConfig?>(null)
        }
        val snackbarRelayManager = mockk<SnackbarRelayManager<SnackbarRelay>> {
            every {
                getSnackbarDataFlow(SnackbarRelay.ENVIRONMENT_SAVED)
            } returns bufferedMutableSharedFlow<BitwardenSnackbarData>()
        }
        val featureFlagManager = mockk<FeatureFlagManager> {
            every { getFeatureFlag(FlagKey.FedRamp) } returns false
            every { getFeatureFlagFlow(FlagKey.FedRamp) } returns MutableStateFlow(false)
        }
        val landingViewModel = LandingViewModel(
            authRepository = authRepository,
            vaultRepository = vaultRepository,
            environmentRepository = environmentRepository,
            serverConfigRepository = serverConfigRepository,
            snackbarRelayManager = snackbarRelayManager,
            savedStateHandle = SavedStateHandle(),
            featureFlagManager = featureFlagManager,
            vaultKeyringSignInCoordinator = mockk(relaxed = true),
            vaultAppLinksPreflightClient = mockk(relaxed = true),
        )

        val expectedEnv = KyBrandConfig.defaultEnvironment()
        assertEquals(expectedEnv, environmentRepository.environment)
        assertEquals(expectedEnv.label, landingViewModel.stateFlow.value.selectedEnvironmentLabel)
        assertEquals(expectedEnv.baseApiUrl, baseUrlsProvider.getBaseApiUrl())
        assertEquals(expectedEnv.baseIdentityUrl, baseUrlsProvider.getBaseIdentityUrl())
        if (BuildConfig.IS_HOSTED_BRAND) {
            assertEquals(
                BuildConfig.HOSTED_VAULT_HOST,
                landingViewModel.stateFlow.value.selectedEnvironmentLabel,
            )
            assertEquals(
                BuildConfig.HOSTED_VAULT_HOST,
                URI.create(baseUrlsProvider.getBaseIdentityUrl()).host,
            )
            assertEquals(
                BuildConfig.HOSTED_VAULT_HOST,
                URI.create(baseUrlsProvider.getBaseApiUrl()).host,
            )
            assertFalse(
                requireNotNull(baseUrlsProvider.getBaseIdentityUrl()).contains("bitwarden.com"),
            )
        }
    }

    @Test
    fun `default krotri strings override all upstream bitwarden strings cleanly`() {
        val repoRoot = locateRepoRoot()
        val uiDefaultStrings = File(repoRoot, "ui/src/main/res/values/strings.xml")
        val krotriDefaultStrings = File(repoRoot, "app/src/krotri/res/values/strings.xml")
        val krotriNonLocalized = File(
            repoRoot,
            "app/src/krotri/res/values/strings_non_localized.xml",
        )
        val detectBrandRegex = Regex(
            pattern = "bitwarden",
            option = RegexOption.IGNORE_CASE,
        )
        val allowedAttributionKeys = setOf("open_source_licenses_description_long")

        val uiEntries = parseStringResources(uiDefaultStrings)
        val bitwardenKeys = uiEntries
            .filterValues { detectBrandRegex.containsMatchIn(it) }
            .keys
        assertTrue(bitwardenKeys.isNotEmpty(), "Expected upstream Bitwarden string keys")

        val krotriEntries = parseStringResources(krotriDefaultStrings)
        val missingOverrides = bitwardenKeys.filterNot { it in krotriEntries }
        assertTrue(
            missingOverrides.isEmpty(),
            "Missing Krotri default string overrides: ${missingOverrides.take(10)}",
        )

        val leakingKrotriStrings = (krotriEntries + parseStringResources(krotriNonLocalized))
            .filter { (key, value) ->
                key !in allowedAttributionKeys && detectBrandRegex.containsMatchIn(value)
            }
        assertTrue(
            leakingKrotriStrings.isEmpty(),
            "Found Bitwarden text in Krotri strings outside attribution: $leakingKrotriStrings",
        )

        // Verify explicit attribution string exists in Krotri default values
        val attribution = krotriEntries["open_source_licenses_description_long"].orEmpty()
        assertTrue(
            attribution.contains("Based on Bitwarden", ignoreCase = true) &&
                attribution.contains("GPL-3.0"),
            "Missing explicit GPL-3.0 Bitwarden attribution string in krotri values/strings.xml",
        )
    }

    @Test
    fun `ky flavor and main resources stay clean and release preserves app_name`() {
        val repoRoot = locateRepoRoot()
        val kyStrings = File(repoRoot, "app/src/ky/res/values/strings_non_localized.xml").readText()
        assertFalse(
            kyStrings.contains("Krotri", ignoreCase = true),
            "ky flavor must not contain Krotri branding",
        )
        assertTrue(kyStrings.contains("Ky Vault"), "ky flavor must preserve Ky Vault app_name")

        val mainStrings = File(
            repoRoot,
            "app/src/main/res/values/strings_non_localized.xml",
        ).readText()
        assertFalse(
            mainStrings.contains("Krotri", ignoreCase = true),
            "main resources must not leak Krotri branding",
        )

        val releaseStringsFile = File(
            repoRoot,
            "app/src/release/res/values/strings_non_localized.xml",
        )
        assertFalse(
            releaseStringsFile.exists() && releaseStringsFile.readText().contains("app_name"),
            "release buildType must not override flavor app_name",
        )

        // Verify GPL-3.0 LICENSE file remains intact
        val licenseFile = File(repoRoot, "LICENSE")
        assertTrue(
            licenseFile.exists() &&
                licenseFile.readText().contains("GNU GENERAL PUBLIC LICENSE"),
        )
    }

    @Test
    fun `krotri vector drawables replace blue bitwarden brand assets`() {
        val repoRoot = locateRepoRoot()
        val requiredDrawables = listOf(
            "app/src/krotri/res/drawable/logo_bitwarden.xml",
            "app/src/krotri/res/drawable/logo_bitwarden_icon.xml",
            "app/src/krotri/res/drawable/logo_shield_icon.xml",
            "app/src/krotri/res/drawable-night/logo_shield_icon.xml",
            "app/src/krotri/res/drawable/ic_notification.xml",
        )
        for (relPath in requiredDrawables) {
            val file = File(repoRoot, relPath)
            assertTrue(file.exists(), "Missing Krotri branded drawable: $relPath")
            val xml = file.readText()
            assertFalse(
                xml.contains("#175DDC", ignoreCase = true),
                "$relPath must not use Bitwarden blue",
            )
        }
        val wordmarkXml = File(repoRoot, "app/src/krotri/res/drawable/logo_bitwarden.xml")
            .readText()
        assertTrue(
            wordmarkXml.contains("android:name=\"logo\"") &&
                wordmarkXml.contains("android:name=\"logoTile\"") &&
                wordmarkXml.contains("android:name=\"logoOnTile\""),
            "logo_bitwarden.xml should use theme-aware Krotri logo tint slots",
        )
        assertFalse(
            File(repoRoot, "app/src/krotri/res/drawable-night/logo_bitwarden.xml").exists(),
            "logo_bitwarden.xml must not be split into drawable-night so in-app theme works",
        )
    }

    private fun parseStringResources(file: File): Map<String, String> {
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
        val result = mutableMapOf<String, String>()
        val children = doc.documentElement.childNodes
        for (i in 0 until children.length) {
            val node = children.item(i)
            if (node.nodeName == "string" || node.nodeName == "plurals") {
                val name = node.attributes?.getNamedItem("name")?.nodeValue ?: continue
                result[name] = node.textContent.orEmpty()
            }
        }
        return result
    }

    private fun locateRepoRoot(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").canonicalFile
        while (dir != null) {
            if (File(dir, "settings.gradle.kts").exists()) return dir
            dir = dir.parentFile
        }
        error("Could not locate repo root from ${System.getProperty("user.dir")}")
    }
}
