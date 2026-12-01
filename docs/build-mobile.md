# Builds mobiles (Android / iOS)

Le moteur Dring est une unique bibliothèque Rust (`core`) exposée aux
mobiles via UniFFI, depuis la même crate `core/android` (dring-android) :
Kotlin pour Android, Swift pour iOS, mêmes types et mêmes tests.

## Android

Prérequis : rustup, cargo-ndk, Android NDK (`ANDROID_NDK_HOME`).

```bash
./scripts/android-build.sh
# Surcharge : DRING_ANDROID_ABIS="aarch64-linux-android"
```

Produits :

- `clients/android/app/src/main/jniLibs/<abi>/libdring_android.so`
- bindings Kotlin dans `clients/android/app/src/main/kotlin`

## iOS

Prérequis : rustup. Les staticlib Apple se compilent aussi depuis
Linux (pas d'édition de liens : `ar` seulement) ; le paquet
XCFramework se finalise sur macOS avec Xcode.

```bash
./scripts/ios-build.sh
```

Produits :

- `core/android/target/aarch64-apple-ios/release/libdring_android.a`
  (appareil) et `.../aarch64-apple-ios-sim/release/libdring_android.a`
  (simulateur)
- bindings Swift dans `clients/ios/DringEngine`
- `DringEngine.xcframework` (sur macOS uniquement)

Intégration Xcode : glisser `DringEngine.xcframework` dans le projet,
embarquer et signer ; les headers + modulemap générés par UniFFI
exposent `DringEngine` (mêmes méthodes que le binding Kotlin : new/
from_secrets, bundle, add_contact, send/receive, groupes, fichiers,
take_files...).

## CI

- Job `Binding Android (UniFFI)` : `cargo test` + build cdylib +
  génération Kotlin vérifiée.
- Job `Binding iOS (UniFFI Swift)` : staticlib appareil + simulateur +
  génération Swift vérifiée.

## Secrets et persistance

Les secrets du moteur traversent la frontière FFI uniquement pour être
persistés par l'hôte : Keystore Android (recommandé) / Keychain iOS.
Aucun secret dans le code, aucun log de clé (cf. docs/modele-menace.md).
