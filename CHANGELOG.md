# Changelog

All notable changes to Krotri Vault / Ky Vault for Android are documented here.

## [Unreleased]

### Added
- Initial GPL-3.0-only fork baseline from `bitwarden/android` (`v2026.12.0-bwpm`, `ea356b94`).
- Stripped all six proprietary Google/Firebase/Play libraries from every flavor.
- Source-built `bitwarden-uniffi` SDK build script (`scripts/build-sdk.sh`) enforcing `--cfg bitwarden_ensure_non_commercial`.
- Raised `minSdk` to 31 (Android 12+) per D10 / A9 with automated compliance tests.
- Added `brand` (`krotri`, `ky`) × `channel` (`play`, `github`, `fdroid`) product flavors, release `signingConfigs`, CI/release workflows, and Google Play store documentation.
