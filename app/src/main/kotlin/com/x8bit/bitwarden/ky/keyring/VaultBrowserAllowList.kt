package com.x8bit.bitwarden.ky.keyring

/**
 * Cert-pinned allow-list of vetted Custom Tabs browsers
 * (`2026-12-10-vault-keyring-unlock-design.md` §7.1, Android spec §2.2).
 *
 * Security invariants:
 * - Browsers are pinned by `(packageName, certSha256s)` — NEVER by package name alone.
 * - `hasMultipleSigners()` fails closed unless EVERY signer matches an approved digest.
 * - Never fall back to a generic `ACTION_VIEW` on an unlisted browser.
 */
data class VaultAllowedBrowser(
    val packageName: String,
    val displayName: String,
    val certSha256s: Set<String>,
    val playStoreUrl: String,
    val fdroidOrWebUrl: String,
)

sealed class VaultBrowserSelection {
    data class Direct(val browser: VaultAllowedBrowser) : VaultBrowserSelection()
    data class Picker(val browsers: List<VaultAllowedBrowser>) : VaultBrowserSelection()
    data class InstallRequired(val candidates: List<VaultInstallCandidate>) : VaultBrowserSelection()
}

data class VaultInstallCandidate(
    val packageName: String,
    val displayName: String,
    val installUrl: String,
)

object VaultBrowserAllowList {
    // Verified from Moto G Play 2024 release APKs via apksigner --print-certs (uppercase hex, no colons).
    const val CHROME_CERT_SHA256 = "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"
    const val FIREFOX_CERT_SHA256 = "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04"

    val ENTRIES: List<VaultAllowedBrowser> = listOf(
        VaultAllowedBrowser(
            packageName = "com.android.chrome",
            displayName = "Google Chrome",
            certSha256s = setOf(CHROME_CERT_SHA256),
            playStoreUrl = "https://play.google.com/store/apps/details?id=com.android.chrome",
            fdroidOrWebUrl = "https://www.google.com/chrome/",
        ),
        VaultAllowedBrowser(
            packageName = "org.mozilla.firefox",
            displayName = "Mozilla Firefox",
            certSha256s = setOf(FIREFOX_CERT_SHA256),
            playStoreUrl = "https://play.google.com/store/apps/details?id=org.mozilla.firefox",
            fdroidOrWebUrl = "https://www.mozilla.org/firefox/browsers/mobile/android/",
        ),
    )

    fun normalizeSha256(raw: String): String =
        raw.trim().replace(":", "").uppercase()

    fun findByPackage(
        packageName: String,
        entries: List<VaultAllowedBrowser> = ENTRIES,
    ): VaultAllowedBrowser? = entries.firstOrNull { it.packageName == packageName }

    fun verifySigners(
        signerSha256s: List<String>,
        hasMultipleSigners: Boolean,
        entry: VaultAllowedBrowser,
    ): Boolean {
        if (signerSha256s.isEmpty()) return false
        val normalized = signerSha256s.map(::normalizeSha256)
        if (hasMultipleSigners) {
            return normalized.all { it in entry.certSha256s }
        }
        return normalized.size == 1 && normalized[0] in entry.certSha256s
    }

    fun currentSignerDigests(
        apkContentsSigners: List<String>,
        signingCertificateHistory: List<String>,
    ): List<String> = apkContentsSigners.ifEmpty { listOfNotNull(signingCertificateHistory.lastOrNull()) }

    fun selectBrowser(
        defaultBrowserPackage: String?,
        installedAllowListed: List<VaultAllowedBrowser>,
        isPlayChannel: Boolean,
        allEntries: List<VaultAllowedBrowser> = ENTRIES,
    ): VaultBrowserSelection {
        if (!defaultBrowserPackage.isNullOrBlank()) {
            installedAllowListed.firstOrNull { it.packageName == defaultBrowserPackage }?.let {
                return VaultBrowserSelection.Direct(it)
            }
        }
        if (installedAllowListed.isNotEmpty()) {
            return VaultBrowserSelection.Picker(installedAllowListed)
        }
        val candidates = allEntries.map { entry ->
            VaultInstallCandidate(
                packageName = entry.packageName,
                displayName = entry.displayName,
                installUrl = if (isPlayChannel) entry.playStoreUrl else entry.fdroidOrWebUrl,
            )
        }
        return VaultBrowserSelection.InstallRequired(candidates)
    }
}
