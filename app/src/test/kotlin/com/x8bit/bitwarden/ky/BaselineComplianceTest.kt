package com.x8bit.bitwarden.ky

import com.x8bit.bitwarden.BuildConfig
import com.x8bit.bitwarden.data.platform.datasource.network.util.HEADER_VALUE_CLIENT_VERSION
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
    fun `servers are told the Bitwarden release and not the app's own version`() {
        // Our server leaves SSH keys out for a client older than 2024.12.0.
        val (year, month) = HEADER_VALUE_CLIENT_VERSION.split('.').map { it.toInt() }
        assertTrue(year * 12 + month >= 2024 * 12 + 12, HEADER_VALUE_CLIENT_VERSION)
        assertTrue(
            locateRepoFile("AGENTS.md").readText()
                .contains("`bitwarden/android` tag `v$HEADER_VALUE_CLIENT_VERSION-bwpm`"),
            "HEADER_VALUE_CLIENT_VERSION isn't the upstream release named in AGENTS.md",
        )
    }

    @Test
    fun `the manifest that declares the sign-in callback asks for the permission it needs`() {
        // Window.setHideOverlayWindows() throws without it, and only on a real device.
        val callback = "app/src/main/kotlin/com/x8bit/bitwarden/ky/keyring/" +
            "VaultKeyringCallbackActivity.kt"
        assertTrue(locateRepoFile(callback).readText().contains("setHideOverlayWindows(true)"))
        val manifest = locateRepoFile("app/src/krotri/AndroidManifest.xml").readText()
        assertTrue(manifest.contains("VaultKeyringCallbackActivity"))
        assertTrue(
            manifest.contains(
                """<uses-permission android:name="android.permission.HIDE_OVERLAY_WINDOWS" />""",
            ),
        )
    }

    @Test
    fun `build config reflects brand and non-commercial SDK`() {
        assertTrue(
            Regex(""".*-ky\.\d+""").matches(BuildConfig.SDK_VERSION),
            "SDK must be built from source with --cfg bitwarden_ensure_non_commercial (-ky.N)",
        )
        if (BuildConfig.IS_HOSTED_BRAND) {
            assertEquals("Krotri Vault", BuildConfig.APP_DISPLAY_NAME)
            val expectedStaging = BuildConfig.BUILD_TYPE == "staging"
            assertEquals(expectedStaging, BuildConfig.IS_STAGING)
            if (expectedStaging) {
                assertEquals("vault.staging.krotri.app", BuildConfig.HOSTED_VAULT_HOST)
                assertEquals("https://vault.staging.krotri.app", BuildConfig.HOSTED_VAULT_ORIGIN)
                assertEquals("https://id.staging.krotri.app", BuildConfig.HOSTED_ISSUER_ORIGIN)
            } else {
                assertEquals("vault.krotri.app", BuildConfig.HOSTED_VAULT_HOST)
                assertEquals("https://vault.krotri.app", BuildConfig.HOSTED_VAULT_ORIGIN)
                assertEquals("https://id.krotri.app", BuildConfig.HOSTED_ISSUER_ORIGIN)
            }
        } else {
            assertEquals("Ky Vault", BuildConfig.APP_DISPLAY_NAME)
            assertFalse(BuildConfig.IS_STAGING)
            assertEquals("", BuildConfig.HOSTED_VAULT_HOST)
            assertEquals("", BuildConfig.HOSTED_VAULT_ORIGIN)
            assertEquals("", BuildConfig.HOSTED_ISSUER_ORIGIN)
        }
    }

    /**
     * The keyring lifecycle gate only protects anything when every class shares one instance. A
     * default constructor argument would hand a class its own private gate, without any error.
     */
    @Test
    fun `keyring lifecycle gate is created only by its singleton provider`() {
        val appSources = locateRepoFile("app/build.gradle.kts").parentFile!!.resolve("src")
        val creation = Regex("""\bVaultKeyringLifecycleGate\s*\(""")
        val creators = appSources
            .walkTopDown()
            .onEnter { it.name != "test" && it.name != "androidTest" }
            .filter { it.extension == "kt" }
            .flatMap { file -> creation.findAll(file.readText()).map { file.name } }
            .toList()
        assertEquals(listOf("VaultKeyringModule.kt"), creators)

        val module = appSources
            .resolve("main/kotlin/com/x8bit/bitwarden/ky/keyring/VaultKeyringModule.kt")
            .readText()
        assertTrue(
            Regex(
                """@Provides\s+@Singleton\s+fun provideVaultKeyringLifecycleGate\(\)""",
            ).containsMatchIn(module),
            "The keyring lifecycle gate provider must stay a singleton",
        )
    }

    @Test
    fun `release build configurations never reference staging domains or flags`() {
        val appGradle = locateRepoFile("app/build.gradle.kts").readText()
        assertFalse(
            appGradle.contains("kyStaging") || appGradle.contains("KY_STAGING"),
            "app/build.gradle.kts must not use property or environment staging flags",
        )
        assertTrue(
            appGradle.contains("""create("staging")"""),
            "app/build.gradle.kts must define a dedicated staging buildType",
        )

        if (BuildConfig.IS_HOSTED_BRAND && BuildConfig.BUILD_TYPE == "debug") {
            val repoRoot = locateRepoFile("gradle/libs.versions.toml").parentFile!!.parentFile!!
            val releaseVariants = listOf(
                "krotriPlay" to "krotriPlayRelease",
                "krotriGithub" to "krotriGithubRelease",
                "krotriFdroid" to "krotriFdroidRelease",
            )
            for ((flavor, variant) in releaseVariants) {
                val buildConfigFile = File(
                    repoRoot,
                    "app/build/generated/source/buildConfig/$flavor/release/" +
                        "com/x8bit/bitwarden/BuildConfig.java",
                )
                assertTrue(
                    buildConfigFile.isFile,
                    "Generated release BuildConfig missing for $variant at ${buildConfigFile.path}",
                )
                val buildConfigText = buildConfigFile.readText()
                assertFalse(
                    buildConfigText.contains("staging.krotri.app"),
                    "Release BuildConfig for $variant must never reference staging.krotri.app",
                )
                assertTrue(
                    buildConfigText.contains("IS_STAGING = false"),
                    "Release BuildConfig for $variant must pin IS_STAGING = false",
                )
                assertTrue(
                    buildConfigText.contains(""""https://vault.krotri.app""""),
                    "Release BuildConfig for $variant must pin production vault origin",
                )
                assertTrue(
                    buildConfigText.contains(""""https://id.krotri.app""""),
                    "Release BuildConfig for $variant must pin production issuer origin",
                )

                val manifestFile = File(
                    repoRoot,
                    "app/build/intermediates/merged_manifest/$variant/" +
                        "process${variant.replaceFirstChar { it.uppercase() }}MainManifest/" +
                        "AndroidManifest.xml",
                )
                assertTrue(
                    manifestFile.isFile,
                    "Merged release manifest missing for $variant at ${manifestFile.path}",
                )
                val manifestText = manifestFile.readText()
                assertFalse(
                    manifestText.contains("staging.krotri.app"),
                    "Release manifest for $variant must never reference staging.krotri.app",
                )
                assertTrue(
                    manifestText.contains("vault.krotri.app"),
                    "Release manifest for $variant must pin vault.krotri.app App Link host",
                )
            }

            // Verify dedicated krotriPlayStaging variant targets staging cleanly and is debuggable.
            val stagingBuildConfig = File(
                repoRoot,
                "app/build/generated/source/buildConfig/krotriPlay/staging/" +
                    "com/x8bit/bitwarden/BuildConfig.java",
            )
            assertTrue(
                stagingBuildConfig.isFile,
                "Generated staging BuildConfig missing at ${stagingBuildConfig.path}",
            )
            val stagingBuildConfigText = stagingBuildConfig.readText()
            assertTrue(stagingBuildConfigText.contains("IS_STAGING = true"))
            assertTrue(stagingBuildConfigText.contains("DEBUG = Boolean.parseBoolean(\"true\")"))
            assertTrue(stagingBuildConfigText.contains("\"org.kysecurity.vault.staging\""))
            assertTrue(stagingBuildConfigText.contains("\"vault.staging.krotri.app\""))
            assertTrue(stagingBuildConfigText.contains("\"https://vault.staging.krotri.app\""))
            assertTrue(stagingBuildConfigText.contains("\"https://id.staging.krotri.app\""))

            val stagingManifest = File(
                repoRoot,
                "app/build/intermediates/merged_manifest/krotriPlayStaging/" +
                    "processKrotriPlayStagingMainManifest/AndroidManifest.xml",
            )
            assertTrue(
                stagingManifest.isFile,
                "Merged staging manifest missing at ${stagingManifest.path}",
            )
            assertTrue(stagingManifest.readText().contains("vault.staging.krotri.app"))
        }
    }

    @Test
    fun `krotri network security configs pin hosted domains to system CAs`() {
        val repoRoot = locateRepoFile("gradle/libs.versions.toml").parentFile!!.parentFile!!
        val appSrcDir = File(repoRoot, "app/src")
        val discoveredConfigs = appSrcDir
            .walkTopDown()
            .filter { it.isFile && it.name == "network_security_config.xml" }
            .map { it.relativeTo(repoRoot).invariantSeparatorsPath }
            .toSet()
        assertEquals(
            setOf(
                "app/src/main/res/xml/network_security_config.xml",
                "app/src/debug/res/xml/network_security_config.xml",
                "app/src/krotri/res/xml/network_security_config.xml",
                "app/src/krotriDebug/res/xml/network_security_config.xml",
            ),
            discoveredConfigs,
            "Unexpected network_security_config.xml overrides under app/src/",
        )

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
            val currentVariant =
                BuildConfig.FLAVOR + BuildConfig.BUILD_TYPE.replaceFirstChar { it.uppercase() }
            val currentTaskName =
                "package${currentVariant.replaceFirstChar { it.uppercase() }}Resources"
            val currentMerged = File(
                repoRoot,
                "app/build/intermediates/packaged_res/$currentVariant/$currentTaskName/" +
                    "xml/network_security_config.xml",
            )
            if (currentMerged.isFile) {
                assertHostedNetworkSecurityConfig(currentMerged)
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
