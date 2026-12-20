# Purpose

`Busnes-app/KyVault-for-Android` is the GPL-3.0-only Android fork of `bitwarden/android` for
Krotri Vault (hosted `org.kysecurity.vault`) and Ky Vault (self-hosted `org.kysecurity.kyvault`).

# Ownership

- `app/`, `core/`, `cxf/`, `data/`, `network/`, `ui/`, `annotation/`, `authenticatorbridge/`, `detekt-rules/` own the Android app and library modules (imported from `bitwarden/android` tag `v2026.12.0-bwpm`, commit `ea356b94ff090bde8329fd0a73589deeff7b8d0e`).
- `scripts/build-sdk.sh` owns the source-built GPL-3.0-only `bitwarden-uniffi` Android SDK (`--cfg bitwarden_ensure_non_commercial`).
- `.github/workflows/` owns CI and tag-triggered release builds.
- `docs/play-store/` owns Google Play store listing, Data Safety, and release qualification records.

# Local Contracts

- **GPL-3.0-only & Google-free across every flavor:** Never reintroduce the six proprietary Google/Firebase libraries (`com.google.firebase:*`, `com.android.billingclient:billing`, `com.google.mlkit:text-recognition`, `com.google.android.play:review`, `androidx.credentials.providerevents:providerevents-play-services`) or the `google-services`/`crashlytics` Gradle plugins. Never fetch prebuilt Bitwarden SDK binaries from GitHub Packages; always build `bitwarden-uniffi` from source with `RUSTFLAGS="--cfg bitwarden_ensure_non_commercial"`.
- **`minSdk = 31` (D10 / Test A9):** Android 12+ is mandatory for `DomainVerificationManager` App Links verification and per-use `BiometricPrompt` `CryptoObject` keys. Never lower `minSdk` below 31.
- **Flavors (`brand` × `channel`):**
  - `krotriPlay` (`org.kysecurity.vault`) — Google Play release, Google-free.
  - `krotriGithub` (`org.kysecurity.vault`, or `org.kysecurity.vault.github.staging` with `-PkyStaging=true`) — GitHub Releases & staging UAT.
  - `krotriFdroid` (`org.kysecurity.vault`) — Krotri's own F-Droid repository.
  - `kyFdroid` (`org.kysecurity.kyvault`) — Self-hosted Ky Vault (upstream master-password behavior, F-Droid).
- **Release signing:** Release signing config reads `KY_RELEASE_STORE_FILE`, `KY_RELEASE_STORE_PASSWORD`, `KY_RELEASE_KEY_ALIAS`, and `KY_RELEASE_KEY_PASSWORD` from the environment. Never commit keystores or signing secrets.

# Work Guidance

- Keep upstream deltas small and isolated under `app/src/main/kotlin/com/x8bit/bitwarden/ky/` where possible to simplify quarterly upstream merges from `bitwarden/android`.
- Wave 3 keyring unlock (`com.x8bit.bitwarden.ky.keyring`):
  - `VaultXWing` (BouncyCastle 1.87 HPKE KEM `0x647A`), `VaultCanonicalTranscript`, `VaultBrowserAllowList` (cert-pinned Chrome/Firefox Custom Tabs), `VaultKeyringProtocol` (dual PKCE, 18-min TTL, constant-time `state` guard), `VaultKeyringApiClient` (redirects disabled), `VaultAppLinksPreflight` (API 31+ `DomainVerificationManager`), `VaultKeyringCallbackActivity` (declared in `app/src/krotri/AndroidManifest.xml` only; scrubs `Intent` before any early return), `VaultKeyringFlowManager` (in-memory seed only, 409 first-open race recovery), `VaultKeyringAccountStore` (non-secret scope metadata only), `KeyringUserKeyEnvelope` (97-byte `ky-ui` `keyring/1`), `VaultUserKeyStore` (per-use StrongBox/TEE `CryptoObject` alias `org.kysecurity.vault.user_key.v1`), and `VaultRefreshTierClassifier` (wired into `AuthRepositoryImpl.refreshAccessTokenSynchronously` + `UserLogoutManager.wipeTokensAndKeyringForTier2`).
  - Keyring-wrapped accounts skip *Set master password* (`UserStateJsonExtensions`), hide App PIN (`AccountSecurityScreen`, `SetupUnlockViewModel`), and disallow *Never* timeout (`AccountSecurityScreen`, `AccountSecurityViewModel`), following `KyIdentity-server/docs/superpowers/specs/2026-12-10-vault-keyring-unlock-design.md` §7.

# Verification

- Build the non-commercial SDK first:
  - Local JVM/unit tests (no NDK required): `./scripts/build-sdk.sh --host-only`
  - Full Android ABIs (requires Android NDK + `cargo-ndk`): `./scripts/build-sdk.sh --all-abis`
- Run unit tests (including `BaselineComplianceTest` / Test A9):
  - `./gradlew :app:testKrotriPlayDebugUnitTest :app:testKyFdroidDebugUnitTest :cxf:testDebugUnitTest`
- Verify merged manifest `minSdkVersion >= 31` and zero proprietary Google dependencies on the compile/runtime classpaths.
