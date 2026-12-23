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
  - `krotriGithub` (`org.kysecurity.vault`) — GitHub Releases.
  - `krotriPlayStaging` / `krotriGithubStaging` / `krotriFdroidStaging` (`org.kysecurity.vault.staging`, `isDebuggable = true`, dedicated `staging` buildType) — Staging UAT against `vault.staging.krotri.app` / `id.staging.krotri.app`; never built or signed by `.github/workflows/release.yml`.
  - `krotriFdroid` (`org.kysecurity.vault`) — Krotri's own F-Droid repository.
  - `kyFdroid` (`org.kysecurity.kyvault`) — Self-hosted Ky Vault (upstream master-password behavior, F-Droid).
- **Play upload:** the last job of `release.yml`, `publish-play`, sends the signed bundle to Play's
  internal track as a draft, which somebody rolls out in the console. Without
  `PLAY_SERVICE_ACCOUNT_JSON` in the `release` environment it only warns.
  It runs after the GitHub release is public. If it fails, rerun that job alone within 7 days,
  while the `play-bundle` artifact is kept, or upload the release's `*-play.aab` in the console
  by hand. Never run the whole workflow again: the version is used.
- **Release signing & dispatch pipeline:** `.github/workflows/release.yml` runs only via `workflow_dispatch` on `main` with the target `version` input (`concurrency: release`, never by pushing tags by hand). `validate-and-build` checks out `github.sha`, verifies `main` ancestry, matches `version` against `appVersionName` and enforces monotonic `appVersionCode` / non-decreasing `appVersionName` from `gradle/libs.versions.toml`, builds the GPL-3.0-only `bitwarden-uniffi` SDK for all ABIs, verifies zero proprietary Google dependencies/mappings and no cert fixtures, and builds unsigned Krotri artifacts (`krotriPlay` AAB, `krotriGithub` APK, `krotriFdroid` APK for our own F-Droid repo). A dedicated read-only `inspect-unsigned` job (`permissions: { contents: read }`, no `id-token`, no signing environment, no repo checkout) runs canonical ZIP validation (accepting local extra fields up to 16 KiB, central-directory extra fields, standard mode bits, and `aapt2 optimize` mixed-case short `res/` names; refusing prepended/trailing bytes, archive/entry comments, gaps, ZIP64, header mismatches, encryption, unsupported methods, unsafe names, Unicode NFC/NFD collisions, case collisions outside `res/`, corrupt CRC/deflate streams, and zip bombs; with `max_entry_uncompressed_bytes=256 MiB` and `max_total_uncompressed_bytes=1 GiB` configured for the ~132 MiB multi-module `proguard.map` in the Play AAB) and inspects unsigned artifacts with pinned `aapt2` (`36.0.0`) and SHA-256-pinned Google `bundletool` (`applicationId`, `versionName`, `versionCode`, non-debuggable, single `base` module, exact expected native libs, no fixtures, and manifest `org.kysecurity.release.brand`/`channel` consistency — which catches mislabelled/swapped files, while compromised-dependency protection relies on commit-pinned Actions, source-built SDK, and review) before emitting verified SHA-256 digests. `sign-and-publish` (`environment: release`, no repo checkout, no `bundletool`/`aapt2`) re-checks `main` ancestry, reads `gradle/release-signing-cert-sha256.txt` at `github.sha` (failing closed when empty), verifies inspected digests, checks the keystore certificate SHA-256 before signing, signs the AAB (`jarsigner -sigfile RELEASE`) and APKs (`zipalign -P 16` + `apksigner` v2/v3 only, `--v1-signing-enabled false`, verified at `--min-sdk-version 31`), verifies certificate SHA-256 on every signed file, verifies decompressed-entry equivalence via a single entry point, attests provenance, creates `refs/tags/v<version>` via Git Refs API and reads it back, verifies uploaded draft assets by release ID, and publishes (`kyFdroid` is built and signed by the main F-Droid repo). Halfway recovery: a failed release can leave a harmless public provenance record; once `refs/tags/v<version>` exists it is public and must never be deleted or moved; never publish a partial draft, fix the failure, and bump `appVersionCode` + `appVersionName` on `main`. The byte-identical shared `scripts/release_verify.py`, app config `scripts/release_config.json`, and hostile-fixture + parity/SHA-256 suite `scripts/test_release_verify.py` run in CI. Never commit keystores or signing secrets.

# Work Guidance

- Keep upstream deltas small and isolated under `app/src/main/kotlin/com/x8bit/bitwarden/ky/` where possible to simplify quarterly upstream merges from `bitwarden/android`.
- `HEADER_VALUE_CLIENT_VERSION` is the upstream release this app is based on, never its own version: servers leave out item types they think the client doesn't know. Every sign-in sends it, also `VaultKeyringApiClient`, which has an HTTP client of its own. Raise it with every upstream merge (`BaselineComplianceTest` compares it with the tag named above).
- Limits on Krotri's hosted server (`KyBrandConfig.isDefaultHostedEnvironment`): no master password sign-in or sign-up on the landing screen, Sends disabled through `PolicyManager.getEffectiveSendPolicy`, and a permanent delete that answers `400` with `kyStepUp` becomes `StepUpRequiredException`, whose message points to the browser until the app has its own confirmation. Other servers keep the upstream behavior.
- Account key settings are checked before the SDK derives a key with them (`ky/crypto/KeySettingsLimits.kt`: Argon2id memory 16 to 1024 MiB, at least 2 iterations, parallelism 1 to 16; no upper limit for iterations). `UnsupportedKeySettingsException` carries the message for the user, never counts as an unlock attempt and never signs out. The lower limits are the SDK's own; compare them with every SDK update. Check them in every new call that passes a password and a `Kdf`.
- Wave 3 keyring unlock (`com.x8bit.bitwarden.ky.keyring`):
  - `VaultXWing` (BouncyCastle 1.87 HPKE KEM `0x647A`), `VaultCanonicalTranscript`, `VaultBrowserAllowList` (cert-pinned Chrome/Firefox Custom Tabs), `VaultKeyringProtocol` (dual PKCE, 18-min TTL, constant-time `state` guard), `VaultKeyringApiClient` (redirects disabled), `VaultAppLinksPreflight` (API 31+ `DomainVerificationManager`), `VaultKeyringCallbackActivity` (declared in `app/src/krotri/AndroidManifest.xml` only; scrubs `Intent` before any early return), `VaultKeyringFlowManager` (in-memory seed only, 409 first-open race recovery), `VaultKeyringAccountStore` (non-secret scope metadata only), `KeyringUserKeyEnvelope` (97-byte `ky-ui` `keyring/1`), `VaultUserKeyStore` (per-use StrongBox/TEE `CryptoObject` alias `org.kysecurity.vault.user_key.v1`), and `VaultRefreshTierClassifier` (wired into `AuthRepositoryImpl.refreshAccessTokenSynchronously` + `UserLogoutManager.wipeTokensAndKeyringForTier2`).
  - Keyring-wrapped accounts skip *Set master password* (`UserStateJsonExtensions`), hide App PIN (`AccountSecurityScreen`, `SetupUnlockViewModel`), and disallow *Never* timeout (`AccountSecurityScreen`, `AccountSecurityViewModel`), following `KyIdentity-server/docs/superpowers/specs/2026-12-10-vault-keyring-unlock-design.md` §7.
  - **Keyring lifecycle gate & strict lock order (`VaultKeyringLifecycleGate`):** Every sign-in flow captures a `FlowSnapshot` before opening the browser; switch (`AuthRepositoryImpl.switchAccount`, `VaultLockManagerImpl.handleUserSwitch`), lock (`VaultLockManagerImpl.setVaultToLocked`), cancel (`VaultKeyringSignInCoordinator.cancelSignIn`), logout/removal (`UserLogoutManagerImpl.logout`/`softLogout`), and revocation (`UserLogoutManagerImpl.wipeTokensAndKeyringForTier2`, `VaultKeyringFlowManager.wipeForTier1`/`wipeForTier2`) raise the epoch synchronously. Every state commit (kind/provenance, tokens, `userState`/active account, vault `UNLOCKED` publication, and biometric cache commit) checks the snapshot and writes inside `lifecycleGate.withGate`. Never hold `gateLock` across suspending calls, network I/O, SDK crypto init, or biometric prompts. Strict lock acquisition order (acyclic):
    1. `VaultKeyringAccountStore.accountCreationMutex` (suspending outer lock)
    2. `VaultKeyringLifecycleGate.gateLock` (synchronous commit/invalidation gate)
    3. Leaf locks (never calling back into levels 1–2): `VaultKeyringFlowManager.lock`, `VaultKeyringAccountStore.stateLock`, `VaultUserKeyStore.lock`, `SharedPreferences.Editor.commit()`.

# Verification

- Build the non-commercial SDK first:
  - Local JVM/unit tests (no NDK required): `./scripts/build-sdk.sh --host-only`
  - Full Android ABIs (requires Android NDK + `cargo-ndk`): `./scripts/build-sdk.sh --all-abis`
- Run unit tests (including `BaselineComplianceTest` / Test A9):
  - `./gradlew :app:testKrotriPlayDebugUnitTest :app:testKyFdroidDebugUnitTest :cxf:testDebugUnitTest`
- Verify merged manifest `minSdkVersion >= 31` and zero proprietary Google dependencies on the compile/runtime classpaths.
