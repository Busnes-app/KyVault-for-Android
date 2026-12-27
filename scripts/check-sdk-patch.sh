#!/usr/bin/env bash
# The SDK patch is the reviewed one. KyVault-web checks its copy against the same SHA-256.
set -euo pipefail
cd "$(dirname "$0")/sdk-patches"

if command -v sha256sum >/dev/null; then
  sha256sum --check SHA256SUMS
else
  shasum -a 256 --check SHA256SUMS
fi
