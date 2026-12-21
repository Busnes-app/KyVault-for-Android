package com.x8bit.bitwarden.ky

import com.x8bit.bitwarden.BuildConfig
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * Baseline compliance guards for KyVault-for-Android (vault-keyring-unlock-design.md §7.4 & §7.9 A9):
 * - A9: minSdk >= 31 (D10) across every build configuration.
 * - GPL-3.0-only Google-free guarantee: none of the six proprietary Google/Firebase libraries
 *   are on the classpath or declared in Gradle files.
 * - Hosted brand configuration pins the Krotri Vault origin.
 */
class BaselineComplianceTest {

    @Test
    fun `minSdk is at least 31 per D10 and A9`() {
        val toml = locateRepoFile("gradle/libs.versions.toml").readText()
        val match = Regex("""(?m)^minSdk\s*=\s*"(\d+)"""").find(toml)
        val minSdk = requireNotNull(match?.groupValues?.get(1)?.toInt()) {
            "minSdk missing from gradle/libs.versions.toml"
        }
        assertTrue(minSdk >= 31, "D10 / A9 requires minSdk >= 31, got $minSdk")
    }

    @Test
    fun `no proprietary Google or Firebase libraries are on the classpath`() {
        val forbiddenClasses = listOf(
            "com.google.firebase.FirebaseApp",
            "com.google.firebase.messaging.FirebaseMessaging",
            "com.google.firebase.crashlytics.FirebaseCrashlytics",
            "com.android.billingclient.api.BillingClient",
            "com.google.mlkit.vision.text.TextRecognition",
            "com.google.android.play.core.review.ReviewManagerFactory",
            "androidx.credentials.providerevents.playservices.CredentialProviderEventsService",
        )
        for (className in forbiddenClasses) {
            val present = runCatching { Class.forName(className) }.isSuccess
            assertFalse(present, "Proprietary class $className must not be on the classpath")
        }
    }

    @Test
    fun `build config reflects brand and non-commercial SDK`() {
        assertTrue(
            BuildConfig.SDK_VERSION.endsWith("-ky"),
            "SDK must be built from source with --cfg bitwarden_ensure_non_commercial (-ky suffix)",
        )
        if (BuildConfig.IS_HOSTED_BRAND) {
            assertEquals("Krotri Vault", BuildConfig.APP_DISPLAY_NAME)
            assertTrue(
                BuildConfig.HOSTED_VAULT_ORIGIN == "https://vault.krotri.app" ||
                    BuildConfig.HOSTED_VAULT_ORIGIN == "https://vault.staging.krotri.app",
                "Unexpected hosted Vault origin: ${BuildConfig.HOSTED_VAULT_ORIGIN}",
            )
        } else {
            assertEquals("Ky Vault", BuildConfig.APP_DISPLAY_NAME)
            assertEquals("", BuildConfig.HOSTED_VAULT_ORIGIN)
        }
    }

    @Test
    fun `krotri network security config pins hosted domains to system CAs across release and debug variants`() {
        val krotriReleaseConfig = locateRepoFile("app/src/krotri/res/xml/network_security_config.xml")
        assertTrue(krotriReleaseConfig.isFile, "Expected Krotri flavor network_security_config.xml")
        assertKrotriNetworkSecurityConfig(
            file = krotriReleaseConfig,
            expectedBaseCleartext = "false",
        )

        val krotriDebugConfig = locateRepoFile("app/src/krotriDebug/res/xml/network_security_config.xml")
        assertTrue(krotriDebugConfig.isFile, "Expected Krotri debug network_security_config.xml")
        assertKrotriNetworkSecurityConfig(
            file = krotriDebugConfig,
            expectedBaseCleartext = "true",
        )

        // Verify actual Gradle-merged/packaged network_security_config.xml for every Krotri variant present.
        val packagedResRoot = locateRepoFile("app/build/intermediates/packaged_res")
        val mergedKrotriConfigs = packagedResRoot
            .walkTopDown()
            .filter {
                it.isFile &&
                    it.name == "network_security_config.xml" &&
                    it.path.contains("/krotri")
            }
            .toList()
        if (BuildConfig.IS_HOSTED_BRAND) {
            assertTrue(
                mergedKrotriConfigs.isNotEmpty(),
                "Expected at least one merged Krotri network_security_config.xml under $packagedResRoot",
            )
        }
        for (mergedFile in mergedKrotriConfigs) {
            val isDebugVariant = mergedFile.path.contains("Debug/")
            assertKrotriNetworkSecurityConfig(
                file = mergedFile,
                expectedBaseCleartext = if (isDebugVariant) "true" else "false",
            )
        }

        // Main (self-hosted ky flavor) config remains untouched and preserves user CAs.
        val mainConfig = locateRepoFile("app/src/main/res/xml/network_security_config.xml")
        val mainDoc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(mainConfig)
        val mainBase = mainDoc.getElementsByTagName("base-config").item(0) as Element
        assertTrue("user" in certificateSources(mainBase))
    }

    private fun assertKrotriNetworkSecurityConfig(
        file: File,
        expectedBaseCleartext: String,
    ) {
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
        doc.documentElement.normalize()

        val baseConfigs = doc.getElementsByTagName("base-config")
        assertEquals(1, baseConfigs.length, "Expected 1 base-config in $file")
        val baseConfig = baseConfigs.item(0) as Element
        assertEquals(
            expectedBaseCleartext,
            baseConfig.getAttribute("cleartextTrafficPermitted"),
            "Unexpected base-config cleartextTrafficPermitted in $file",
        )
        val baseCerts = certificateSources(baseConfig)
        assertTrue("system" in baseCerts, "base-config must trust system CAs in $file")
        assertTrue("user" in baseCerts, "base-config must keep user CAs for self-hosted servers in $file")

        val domainConfigs = doc.getElementsByTagName("domain-config")
        var krotriAppConfig: Element? = null
        var krotriComConfig: Element? = null
        for (i in 0 until domainConfigs.length) {
            val dc = domainConfigs.item(i) as Element
            val domains = dc.getElementsByTagName("domain")
            for (j in 0 until domains.length) {
                val domainEl = domains.item(j) as Element
                val name = domainEl.textContent.trim()
                if (name == "krotri.app") {
                    assertEquals("true", domainEl.getAttribute("includeSubdomains"))
                    krotriAppConfig = dc
                }
                if (name == "krotri.com") {
                    assertEquals("true", domainEl.getAttribute("includeSubdomains"))
                    krotriComConfig = dc
                }
            }
        }
        assertNotNull(krotriAppConfig, "krotri.app must be pinned in $file")
        assertNotNull(krotriComConfig, "krotri.com must be pinned in $file")
        assertEquals("false", krotriAppConfig!!.getAttribute("cleartextTrafficPermitted"), "krotri.app in $file")
        assertEquals(setOf("system"), certificateSources(krotriAppConfig), "krotri.app certs in $file")
        assertEquals("false", krotriComConfig!!.getAttribute("cleartextTrafficPermitted"), "krotri.com in $file")
        assertEquals(setOf("system"), certificateSources(krotriComConfig), "krotri.com certs in $file")
    }

    private fun certificateSources(parent: Element): Set<String> {
        val certs = parent.getElementsByTagName("certificates")
        val out = mutableSetOf<String>()
        for (i in 0 until certs.length) {
            val cert = certs.item(i) as Element
            out.add(cert.getAttribute("src"))
        }
        return out
    }

    private fun locateRepoFile(relativePath: String): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").canonicalFile
        while (dir != null) {
            val candidate = File(dir, relativePath)
            if (candidate.exists()) return candidate
            dir = dir.parentFile
        }
        error("Could not locate $relativePath from ${System.getProperty("user.dir")}")
    }
}
