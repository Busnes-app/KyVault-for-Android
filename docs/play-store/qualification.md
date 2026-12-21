# Release Qualification Checklist — Krotri Vault (`org.kysecurity.vault`)

1. **Compliance & Build:**
   - [ ] `scripts/build-sdk.sh --all-abis` succeeds with `--cfg bitwarden_ensure_non_commercial` from pinned `bitwarden/sdk-internal` commit.
   - [ ] `BaselineComplianceTest` passes on `krotriPlayDebug` and `kyFdroidDebug` (`minSdk >= 31`, zero proprietary Google/Firebase libraries).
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
