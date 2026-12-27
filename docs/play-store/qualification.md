# Release Qualification Checklist — Krotri Vault (`org.kysecurity.vault`)

1. **Compliance & Build:**
   - [ ] `scripts/build-sdk.sh --all-abis` succeeds with `--cfg bitwarden_ensure_non_commercial` from the pinned `bitwarden/sdk-internal` commit plus `scripts/sdk-patches/`, using pinned Rust `1.99.0`, `cargo-ndk 4.1.2`, Android NDK `27.3.13750724` (verified via `source.properties`), and strict `gradle/sdk-verification-metadata.xml` copied into the SDK checkout before Gradle runs.
   - [ ] Accepted trust boundary (shared across all six Android repositories): the GitHub Actions runner image and Google's Android SDK packages (`build-tools;36.0.0`, `ndk;27.3.13750724`) are trusted without separate repository digest files, while all root and SDK Gradle dependencies are checksum-verified by `gradle/verification-metadata.xml` and `gradle/sdk-verification-metadata.xml`.
   - [ ] CI green on `main` (`scripts/test_release_verify.py` shared SHA-256/parity/hostile-fixture suite, `BaselineComplianceTest` on `krotriPlayDebug` and `kyFdroidDebug` verifying `minSdk >= 31` and zero proprietary Google/Firebase libraries, `:cxf:testDebugUnitTest`).
   - [ ] `.github/workflows/release.yml` dispatched on `main` with `version` input (`validate-and-build` → read-only `inspect-unsigned` with canonical ZIP + pinned `aapt2`/`bundletool` → isolated `sign-and-publish` in `environment: release` checking `gradle/release-signing-cert-sha256.txt`, signing AAB with `-sigfile RELEASE` and APKs with v2/v3 only verified at `--min-sdk-version 31`, verifying decompressed-entry equivalence, attesting provenance, creating the tag via Git Refs API, verifying uploaded draft assets by release ID, and publishing; `kyFdroid` is built and signed by the main F-Droid repo). Note: `release.yml` does not re-run unit tests or lint (those run in `ci.yml`).
   - [ ] `adb install` fails with `INSTALL_FAILED_OLDER_SDK` on API 30 and succeeds on API 31+ (Test A9).
2. **Backend & Cell Readiness:**
   - [ ] `KyVault-backend` Android PR (`#45`) deployed on staging and production.
   - [ ] `ky-kubernetes` App Links & OIDC callback PR (`#146`) applied, with reviewed Play App Signing & GitHub signing SHA-256 fingerprints added to `cell/apps/android-signers.json`.
   - [ ] `https://vault.krotri.app/.well-known/assetlinks.json` verified on device (`adb shell pm get-app-links org.kysecurity.vault` shows `verified`).
3. **Keyring & Security Verification (§7.9 A1–A9):**
   - [ ] A1: First keyring unlock succeeds; biometric/device PIN reopens offline with zero KyIdentity calls.
   - [ ] A2: Per-use StrongBox/TEE `CryptoObject` (timeout 0); no-lockscreen fallback uses `prompt=login`.
   - [ ] A3: Lock screen removal / missing alias wipes cached record and prompts *Unlock with Krotri Account* without re-initializing user key.
   - [ ] A4: Three-tier refresh (`device_revoked` Tier 1 wipe DB, unknown `invalid_grant` Tier 2 wipe key/tokens keep DB, `session_expired`/`5xx`/`429`/offline Tier 3 keep record).
   - [ ] A7: App PIN and *Never* timeout hidden for keyring-wrapped accounts.
   - [ ] Autofill & Credential Manager passkeys verified on Android 12–16.
