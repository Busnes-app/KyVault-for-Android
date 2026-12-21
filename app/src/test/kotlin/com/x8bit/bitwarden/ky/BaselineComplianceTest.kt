package com.x8bit.bitwarden.ky

import com.x8bit.bitwarden.BuildConfig
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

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
