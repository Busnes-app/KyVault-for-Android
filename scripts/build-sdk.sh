#!/usr/bin/env bash
# Builds the GPL-3.0-only non-commercial bitwarden-uniffi Android SDK from pinned source
# plus scripts/sdk-patches/, with `--cfg bitwarden_ensure_non_commercial`, and publishes it to
# mavenLocal / local-sdk-repo.
#
# Usage:
#   scripts/build-sdk.sh --host-only   # Generates Kotlin bindings from host Rust build (unit tests, no NDK needed)
#   scripts/build-sdk.sh --all-abis    # Cross-compiles all 4 Android ABIs via cargo-ndk (release/emulator APKs)
set -euo pipefail

SDK_COMMIT="569e77563934bc7ad4a2d685c5bce2ed0e95c398"
SDK_VERSION="4.0.0-10849-569e7756-ky.1"
SDK_REPO_URL="https://github.com/bitwarden/sdk-internal.git"
PINNED_RUST_VERSION="1.99.0"
PINNED_CARGO_NDK_VERSION="4.1.2"
PINNED_NDK_VERSION="27.3.13750724"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SDK_DIR="${KY_SDK_SRC_DIR:-$ROOT_DIR/.sdk-build/sdk-internal}"
MODE="${1:---all-abis}"

if [[ "$MODE" != "--host-only" && "$MODE" != "--all-abis" ]]; then
  echo "Usage: $0 [--host-only | --all-abis]" >&2
  exit 2
fi

mkdir -p "$(dirname "$SDK_DIR")"
if [[ ! -d "$SDK_DIR/.git" ]]; then
  git init "$SDK_DIR"
  git -C "$SDK_DIR" remote add origin "$SDK_REPO_URL"
fi

if ! git -C "$SDK_DIR" rev-parse --verify "${SDK_COMMIT}^{commit}" >/dev/null 2>&1; then
  git -C "$SDK_DIR" fetch --depth 1 origin "$SDK_COMMIT"
fi
git -C "$SDK_DIR" checkout -f -B main "$SDK_COMMIT"

# The same patch file as in KyVault-web (vendor/sdk-internal). It was written for the SDK commit
# there, so one hunk needs less context (-C2) on the commit above.
"$ROOT_DIR/scripts/check-sdk-patch.sh"
git -C "$SDK_DIR" clean -fdq -- crates/bitwarden-core crates/bitwarden-uniffi/src
git -C "$SDK_DIR" apply -C2 "$ROOT_DIR/scripts/sdk-patches/ky-v2-keys.patch"

if [[ "${KY_REQUIRE_PINNED_TOOLCHAIN:-0}" == "1" ]]; then
  ACTUAL_RUSTC="$(cd "$SDK_DIR" && rustc --version)"
  case "$ACTUAL_RUSTC" in
    "rustc ${PINNED_RUST_VERSION} "*) ;;
    *)
      echo "Expected rustc ${PINNED_RUST_VERSION}, got: ${ACTUAL_RUSTC}" >&2
      exit 1
      ;;
  esac
fi

export RUSTFLAGS="--cfg bitwarden_ensure_non_commercial ${RUSTFLAGS:-}"
KOTLIN_DIR="$SDK_DIR/crates/bitwarden-uniffi/kotlin"
JNI_DIR="$KOTLIN_DIR/sdk/src/main/jniLibs"
rm -rf "$JNI_DIR" "$KOTLIN_DIR/sdk/src/main/java"
mkdir -p "$JNI_DIR" "$KOTLIN_DIR/sdk/src/main/java"

if [[ "$MODE" == "--host-only" ]]; then
  case "$(uname -s)" in
    Darwin) LIB_EXT="dylib" ;;
    Linux) LIB_EXT="so" ;;
    *) echo "Unsupported host OS: $(uname -s)" >&2; exit 1 ;;
  esac
  (cd "$SDK_DIR" && cargo build --locked -p bitwarden-uniffi)
  BINDGEN_LIB="$SDK_DIR/target/debug/libbitwarden_uniffi.${LIB_EXT}"
else
  if ! command -v cargo-ndk >/dev/null 2>&1; then
    echo "cargo-ndk is required for --all-abis (install with: cargo install cargo-ndk --version ${PINNED_CARGO_NDK_VERSION} --locked)" >&2
    exit 1
  fi
  if [[ "${KY_REQUIRE_PINNED_TOOLCHAIN:-0}" == "1" ]]; then
    ACTUAL_NDK_TOOL="$(cargo ndk --version)"
    if [[ "$ACTUAL_NDK_TOOL" != "cargo-ndk ${PINNED_CARGO_NDK_VERSION}" ]]; then
      echo "Expected cargo-ndk ${PINNED_CARGO_NDK_VERSION}, got: ${ACTUAL_NDK_TOOL}" >&2
      exit 1
    fi
    if [[ -z "${ANDROID_NDK_HOME:-}" || ! -f "${ANDROID_NDK_HOME}/source.properties" ]]; then
      echo "ANDROID_NDK_HOME must point to an NDK with source.properties" >&2
      exit 1
    fi
    if ! grep -qx "Pkg.Revision = ${PINNED_NDK_VERSION}" "${ANDROID_NDK_HOME}/source.properties"; then
      echo "Unexpected NDK revision in ${ANDROID_NDK_HOME}/source.properties (expected ${PINNED_NDK_VERSION})" >&2
      cat "${ANDROID_NDK_HOME}/source.properties" >&2
      exit 1
    fi
  fi
  (
    cd "$SDK_DIR"
    cargo ndk \
      -t arm64-v8a \
      -t armeabi-v7a \
      -t x86_64 \
      -t x86 \
      --platform 31 \
      -o "$JNI_DIR" \
      build --locked -p bitwarden-uniffi --release
  )
  BINDGEN_LIB="$JNI_DIR/arm64-v8a/libbitwarden_uniffi.so"
fi

(
  cd "$SDK_DIR"
  cargo run --locked -p uniffi-bindgen generate \
    "$BINDGEN_LIB" \
    --language kotlin \
    --no-format \
    --out-dir "$KOTLIN_DIR/sdk/src/main/java"
)

SDK_VERIFICATION_METADATA="$ROOT_DIR/gradle/sdk-verification-metadata.xml"
if [[ ! -f "$SDK_VERIFICATION_METADATA" ]]; then
  echo "Missing committed SDK dependency verification metadata: $SDK_VERIFICATION_METADATA" >&2
  exit 1
fi
cp "$SDK_VERIFICATION_METADATA" "$KOTLIN_DIR/gradle/verification-metadata.xml"
if ! cmp -s "$SDK_VERIFICATION_METADATA" "$KOTLIN_DIR/gradle/verification-metadata.xml"; then
  echo "SDK verification-metadata.xml copy check failed" >&2
  exit 1
fi

(
  cd "$KOTLIN_DIR"
  ./gradlew :sdk:publishToMavenLocal \
    -Pversion="$SDK_VERSION" \
    --dependency-verification=strict \
    --no-daemon
)

echo "Published GPL-3.0-only non-commercial com.bitwarden:sdk-android:${SDK_VERSION} to mavenLocal"
