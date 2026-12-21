package com.x8bit.bitwarden.ky

import com.bitwarden.data.datasource.disk.model.EnvironmentUrlDataJson
import com.bitwarden.data.repository.model.Environment
import com.bitwarden.data.repository.util.baseApiUrl
import com.bitwarden.data.repository.util.baseEventsUrl
import com.bitwarden.data.repository.util.baseIconUrl
import com.bitwarden.data.repository.util.baseIdentityUrl
import com.bitwarden.data.repository.util.baseWebSendUrl
import com.bitwarden.data.repository.util.baseWebVaultUrlOrDefault
import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.ky.branding.KyBrandConfig
import com.x8bit.bitwarden.ky.branding.toAppEnvironmentOrDefault
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Verifies Krotri flavor rebranding, default server configuration, flavor isolation (`krotri` vs
 * `ky`), multi-locale string coverage, and GPL-3.0 open-source attribution compliance.
 */
class KrotriBrandingTest {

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
    fun `ky flavor does not receive krotri branding or krotri default server`() {
        val kyEnv = KyBrandConfig.defaultEnvironment(
            isHostedBrand = false,
            hostedOrigin = "",
        )
        assertEquals(Environment.Prod.Us, kyEnv)
        assertEquals("bitwarden.com", kyEnv.label)
        assertEquals("bitwarden.com", KyBrandConfig.defaultRegionLabel(isHostedBrand = false, hostedHost = ""))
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
        assertFalse(KyBrandConfig.copyrightInfo(year = 2026, isHostedBrand = false).contains("Krotri", ignoreCase = true))
        assertFalse(KyBrandConfig.exportFilePrefix(isHostedBrand = false).contains("krotri", ignoreCase = true))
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
        assertEquals("https://krotri.com", KyBrandConfig.helpUrl("https://bitwarden.com/help", isHostedBrand = true))
        assertEquals("https://krotri.com/privacy.html", KyBrandConfig.privacyPolicyUrl(isHostedBrand = true))
        assertEquals("https://krotri.com/terms.html", KyBrandConfig.termsUrl(isHostedBrand = true))
        assertEquals("krotri.com", KyBrandConfig.externalSiteDomainLabel(isHostedBrand = true))
        assertEquals("https://github.com/Busnes-app/KyVault-for-Android", KyBrandConfig.SOURCE_CODE_URL)

        val copyright = KyBrandConfig.copyrightInfo(year = 2026, isHostedBrand = true)
        assertTrue(copyright.contains("Based on Bitwarden's open-source Android app"))
        assertTrue(copyright.contains("GPL-3.0-only"))
        assertTrue(copyright.contains("Bitwarden Inc."))
        assertTrue(copyright.contains("support@krotri.com"))
    }

    @Test
    fun `every locale bitwarden string in ui module is overridden cleanly in krotri flavor`() {
        val repoRoot = locateRepoRoot()
        val uiResDir = File(repoRoot, "ui/src/main/res")
        val krotriResDir = File(repoRoot, "app/src/krotri/res")
        val detectBrandRegex = Regex(
            pattern = "bitwarden|битуорден|битварден|বিটওয়ার্ডেন|বিটওয়ার্ডেন|बिटवार्डन|ಬಿಟ್ವಾರ್ಡೆನ್",
            option = RegexOption.IGNORE_CASE,
        )
        val allowedAttributionKeys = setOf("open_source_licenses_description_long")

        val uiStringFiles = uiResDir.listFiles()
            .orEmpty()
            .filter { it.isDirectory && it.name.startsWith("values") }
            .map { File(it, "strings.xml") }
            .filter { it.exists() }
            .sortedBy { it.parentFile?.name.orEmpty() }

        assertTrue(uiStringFiles.size >= 60, "Expected localized ui strings.xml files, found ${uiStringFiles.size}")

        val missingOverrides = mutableListOf<String>()
        val leakingKrotriStrings = mutableListOf<String>()

        for (uiFile in uiStringFiles) {
            val dirName = uiFile.parentFile?.name.orEmpty()
            val uiEntries = parseStringResources(uiFile)
            val bitwardenKeys = uiEntries
                .filterValues { detectBrandRegex.containsMatchIn(it) }
                .keys

            val krotriFile = File(krotriResDir, "$dirName/strings.xml")
            val krotriEntries = if (krotriFile.exists()) parseStringResources(krotriFile) else emptyMap()

            for (key in bitwardenKeys) {
                if (key !in krotriEntries) {
                    missingOverrides += "$dirName:$key"
                }
            }

            for ((key, value) in krotriEntries) {
                if (key !in allowedAttributionKeys && detectBrandRegex.containsMatchIn(value)) {
                    leakingKrotriStrings += "$dirName:$key=$value"
                }
            }
        }

        assertTrue(
            missingOverrides.isEmpty(),
            "Missing Krotri locale overrides for Bitwarden strings: ${missingOverrides.take(10)}",
        )
        assertTrue(
            leakingKrotriStrings.isEmpty(),
            "Found Bitwarden brand text in Krotri strings outside attribution: ${leakingKrotriStrings.take(10)}",
        )

        // Verify explicit attribution string exists in Krotri default values
        val defaultKrotriStrings = parseStringResources(File(krotriResDir, "values/strings.xml"))
        val attribution = defaultKrotriStrings["open_source_licenses_description_long"].orEmpty()
        assertTrue(
            attribution.contains("Based on Bitwarden", ignoreCase = true) &&
                attribution.contains("GPL-3.0"),
            "Missing explicit GPL-3.0 Bitwarden attribution string in krotri values/strings.xml",
        )
    }

    @Test
    fun `ky flavor and main resources do not contain krotri branding and release does not override app_name`() {
        val repoRoot = locateRepoRoot()
        val kyStrings = File(repoRoot, "app/src/ky/res/values/strings_non_localized.xml").readText()
        assertFalse(kyStrings.contains("Krotri", ignoreCase = true), "ky flavor must not contain Krotri branding")
        assertTrue(kyStrings.contains("Ky Vault"), "ky flavor must preserve Ky Vault app_name")

        val mainStrings = File(repoRoot, "app/src/main/res/values/strings_non_localized.xml").readText()
        assertFalse(mainStrings.contains("Krotri", ignoreCase = true), "main resources must not leak Krotri branding")

        val releaseStringsFile = File(repoRoot, "app/src/release/res/values/strings_non_localized.xml")
        assertFalse(
            releaseStringsFile.exists() && releaseStringsFile.readText().contains("app_name"),
            "release buildType must not override flavor app_name",
        )

        // Verify GPL-3.0 LICENSE file remains intact
        val licenseFile = File(repoRoot, "LICENSE")
        assertTrue(licenseFile.exists() && licenseFile.readText().contains("GNU GENERAL PUBLIC LICENSE"))
    }

    @Test
    fun `krotri vector drawables replace blue bitwarden brand assets`() {
        val repoRoot = locateRepoRoot()
        val requiredDrawables = listOf(
            "app/src/krotri/res/drawable/logo_bitwarden.xml",
            "app/src/krotri/res/drawable-night/logo_bitwarden.xml",
            "app/src/krotri/res/drawable/logo_bitwarden_icon.xml",
            "app/src/krotri/res/drawable/logo_shield_icon.xml",
            "app/src/krotri/res/drawable/ic_notification.xml",
        )
        for (relPath in requiredDrawables) {
            val file = File(repoRoot, relPath)
            assertTrue(file.exists(), "Missing Krotri branded drawable: $relPath")
            val xml = file.readText()
            assertFalse(xml.contains("#175DDC", ignoreCase = true), "$relPath must not use Bitwarden blue")
            assertFalse(xml.contains("android:name=\"logo\""), "$relPath must not be recolored to Bitwarden logo tint")
        }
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
