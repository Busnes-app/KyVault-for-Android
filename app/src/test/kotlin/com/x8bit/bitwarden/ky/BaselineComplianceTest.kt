package com.x8bit.bitwarden.ky

import com.x8bit.bitwarden.BuildConfig
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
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
    fun `krotri network security configs pin hosted domains to system CAs`() {
        val krotriReleaseSource = locateRepoFile(
            "app/src/krotri/res/xml/network_security_config.xml",
        )
        val krotriDebugSource = locateRepoFile(
            "app/src/krotriDebug/res/xml/network_security_config.xml",
        )
        val mainSource = locateRepoFile("app/src/main/res/xml/network_security_config.xml")

        assertHostedNetworkSecurityConfig(krotriReleaseSource)
        assertHostedNetworkSecurityConfig(krotriDebugSource)
        assertBaseConfigAllowsUserAndSystemCas(mainSource)

        if (BuildConfig.IS_HOSTED_BRAND) {
            val krotriVariants = listOf(
                Triple("krotriPlayDebug", "packageKrotriPlayDebugResources", krotriDebugSource),
                Triple(
                    "krotriPlayRelease",
                    "packageKrotriPlayReleaseResources",
                    krotriReleaseSource,
                ),
                Triple("krotriGithubDebug", "packageKrotriGithubDebugResources", krotriDebugSource),
                Triple(
                    "krotriGithubRelease",
                    "packageKrotriGithubReleaseResources",
                    krotriReleaseSource,
                ),
                Triple("krotriFdroidDebug", "packageKrotriFdroidDebugResources", krotriDebugSource),
                Triple(
                    "krotriFdroidRelease",
                    "packageKrotriFdroidReleaseResources",
                    krotriReleaseSource,
                ),
            )
            val repoRoot = locateRepoFile("gradle/libs.versions.toml").parentFile!!.parentFile!!
            for ((variant, taskName, sourceFile) in krotriVariants) {
                val relativeMergedPath =
                    "app/build/intermediates/packaged_res/$variant/$taskName/" +
                        "xml/network_security_config.xml"
                val merged = File(repoRoot, relativeMergedPath)
                assertTrue(
                    merged.isFile,
                    "Merged network_security_config.xml missing for $variant at ${merged.path}",
                )
                assertTrue(
                    merged.lastModified() >= sourceFile.lastModified(),
                    "Merged network_security_config.xml for $variant is stale",
                )
                assertHostedNetworkSecurityConfig(merged)
            }
        }
    }

    private fun assertHostedNetworkSecurityConfig(xmlFile: File) {
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(xmlFile)
        doc.documentElement.normalize()

        assertBaseConfigAllowsUserAndSystemCas(xmlFile)

        val domainConfigs = doc.getElementsByTagName("domain-config")
        val pinnedDomains = mutableSetOf<String>()
        for (i in 0 until domainConfigs.length) {
            val config = domainConfigs.item(i) as Element
            collectKrotriPinnedDomains(config, xmlFile, pinnedDomains)
        }
        assertEquals(
            setOf("krotri.app", "krotri.com"),
            pinnedDomains,
            "Expected krotri.app and krotri.com system-CA pinning in ${xmlFile.path}",
        )
    }

    private fun collectKrotriPinnedDomains(
        config: Element,
        xmlFile: File,
        pinnedDomains: MutableSet<String>,
    ) {
        val domains = mutableListOf<Pair<String, String>>()
        val domainNodes = config.getElementsByTagName("domain")
        for (j in 0 until domainNodes.length) {
            val domainEl = domainNodes.item(j) as Element
            domains.add(
                domainEl.textContent.trim() to domainEl.getAttribute("includeSubdomains"),
            )
        }
        val domainNames = domains.map { it.first }.toSet()
        if ("krotri.app" !in domainNames && "krotri.com" !in domainNames) return
        assertEquals(
            "false",
            config.getAttribute("cleartextTrafficPermitted"),
            "Krotri hosted domain-config in ${xmlFile.path} must forbid cleartext traffic",
        )
        assertEquals(
            setOf("system"),
            extractCertificateSources(config),
            "Krotri hosted domain-config in ${xmlFile.path} must trust only system CAs",
        )
        for ((name, includeSubdomains) in domains) {
            if (name == "krotri.app" || name == "krotri.com") {
                assertEquals(
                    "true",
                    includeSubdomains,
                    "Domain $name in ${xmlFile.path} must set includeSubdomains=true",
                )
                pinnedDomains.add(name)
            }
        }
    }

    private fun assertBaseConfigAllowsUserAndSystemCas(xmlFile: File) {
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(xmlFile)
        doc.documentElement.normalize()
        val baseConfigs = doc.getElementsByTagName("base-config")
        assertTrue(baseConfigs.length >= 1, "Missing base-config in ${xmlFile.path}")
        val baseConfig = baseConfigs.item(0) as Element
        val certSrcs = extractCertificateSources(baseConfig)
        assertTrue(
            "system" in certSrcs && "user" in certSrcs,
            "base-config in ${xmlFile.path} must keep system and user CAs for self-hosted servers",
        )
    }

    private fun extractCertificateSources(container: Element): Set<String> {
        val certs = container.getElementsByTagName("certificates")
        val srcs = mutableSetOf<String>()
        for (i in 0 until certs.length) {
            srcs.add((certs.item(i) as Element).getAttribute("src"))
        }
        return srcs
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
