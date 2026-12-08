#!/usr/bin/env bash
# Compilation du moteur Dring pour Android : .so (cargo-ndk) + bindings
# Kotlin (UniFFI). Cf. core/android/README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE="$ROOT/core/android"
APP="$ROOT/clients/android/app"
# ABIs cibles, surchargeables : DRING_ANDROID_ABIS="aarch64-linux-android"
ABIS="${DRING_ANDROID_ABIS:-aarch64-linux-android x86_64-linux-android}"

command -v cargo >/dev/null || { echo "cargo absent : installez rustup" >&2; exit 1; }
if ! command -v cargo-ndk >/dev/null; then
  echo "cargo-ndk absent : cargo install cargo-ndk" >&2
  exit 1
fi
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  echo "ANDROID_NDK_HOME non defini (chemin du NDK Android)" >&2
  exit 1
fi

echo "== Cibles Rust Android =="
for abi in $ABIS; do
  rustup target add "$abi"
done

echo "== Compilation des .so (release) =="
ARGS=()
for abi in $ABIS; do
  ARGS+=(-t "$abi")
done
(cd "$ROOT/core" && cargo ndk "${ARGS[@]}" -o "$APP/src/main/jniLibs" \
  build --release --manifest-path android/Cargo.toml --lib --features p2p)

echo "== Generation des bindings Kotlin (UniFFI) =="
SO=""
for abi in $ABIS; do
  candidate="$ROOT/core/target/$abi/release/libdring_android.so"
  [ -f "$candidate" ] && SO="$candidate" && break
done
[ -n "$SO" ] || { echo "libdring_android.so introuvable apres build" >&2; exit 1; }
(cd "$CRATE" && cargo run --bin uniffi-bindgen -- generate \
  --library "$SO" --language kotlin --out-dir "$APP/src/main/kotlin")

echo "OK : bibliotheques dans $APP/src/main/jniLibs, Kotlin dans $APP/src/main/kotlin"
echo "Integration Gradle : cf. core/android/README.md"
