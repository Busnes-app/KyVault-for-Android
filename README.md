# KyVault for Android (`Busnes-app/KyVault-for-Android`)

GPL-3.0-only Android fork of [`bitwarden/android`](https://github.com/bitwarden/android) for **Krotri Vault** (`org.kysecurity.vault`) and self-hosted **Ky Vault** (`org.kysecurity.kyvault`).

## Key differences from upstream

- **GPL-3.0-only & Google-free across all channels:** All six proprietary Google/Firebase libraries (`firebase-messaging`, `firebase-crashlytics`, `billing`, `mlkit`, `play-review`, `providerevents-play-services`) and the `google-services`/`crashlytics` Gradle plugins are removed from every flavor.
- **Source-built non-commercial SDK:** `bitwarden-uniffi` is compiled from pinned `bitwarden/sdk-internal` source with `RUSTFLAGS="--cfg bitwarden_ensure_non_commercial"` via `scripts/build-sdk.sh`, plus one small patch shared with KyVault-web (`scripts/sdk-patches/`).
- **Android 12+ (`minSdk = 31`):** Required for verified Android App Links (`DomainVerificationManager`) and per-use hardware-backed `BiometricPrompt` `CryptoObject` keys.
- **Brand × Channel flavors:** `krotriPlay`, `krotriGithub`, `krotriFdroid` (`org.kysecurity.vault`) and `kyFdroid` (`org.kysecurity.kyvault`).

## Building locally

```bash
# 1. Build the GPL-3.0-only non-commercial bitwarden-uniffi SDK
#    Use --host-only for fast JVM unit tests (no NDK needed), or --all-abis for device APKs/AABs
./scripts/build-sdk.sh --host-only

# 2. Run compliance and unit tests
./gradlew :app:testKrotriPlayDebugUnitTest :app:testKyFdroidDebugUnitTest :cxf:testDebugUnitTest
```
