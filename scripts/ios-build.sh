#!/usr/bin/env bash
# Compilation du moteur Dring pour iOS : staticlib (appareil + simulateur)
# + bindings Swift (UniFFI), puis XCFramework si macOS. La meme crate
# (dring-android) sert aux deux plateformes : meme moteur, bindings
# Kotlin et Swift generes depuis la meme bibliotheque.
# Cf. docs/build-mobile.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE="$ROOT/core/android"
OUT="${DRING_IOS_OUT:-$ROOT/clients/ios/DringEngine}"

command -v cargo >/dev/null || { echo "cargo absent : installez rustup" >&2; exit 1; }

TARGETS="aarch64-apple-ios aarch64-apple-ios-sim"

echo "== Cibles Rust iOS =="
for t in $TARGETS; do
  rustup target add "$t"
done

echo "== Compilation des staticlib (release) =="
ARTIFACTS=()
for t in $TARGETS; do
  (cd "$CRATE" && cargo rustc --lib --release --target "$t" --crate-type staticlib)
  A="$CRATE/target/$t/release/libdring_android.a"
  [ -f "$A" ] || { echo "libdring_android.a introuvable pour $t" >&2; exit 1; }
  ARTIFACTS+=("$A")
done

echo "== Generation des bindings Swift (UniFFI) =="
mkdir -p "$OUT"
(cd "$CRATE" && cargo run --bin uniffi-bindgen -- generate \
  --library "${ARTIFACTS[0]}" --language swift --out-dir "$OUT")

echo "== Paquet XCFramework =="
if [ "$(uname)" = "Darwin" ] && command -v xcodebuild >/dev/null; then
  ARGS=()
  for a in "${ARTIFACTS[@]}"; do
    ARGS+=(-library "$a" -headers "$OUT")
  done
  xcodebuild -create-xcframework "${ARGS[@]}" -output "$OUT/DringEngine.xcframework"
else
  echo "Staticlibs + Swift generes dans $OUT"
  echo "Finalisation XCFramework a lancer sur macOS : xcodebuild -create-xcframework -library <device>.a -headers $OUT -library <sim>.a -headers $OUT -output $OUT/DringEngine.xcframework"
fi

echo "OK : integration Xcode cf. docs/build-mobile.md"
