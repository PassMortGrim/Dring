# Binding Android (UniFFI)

Exposition native du moteur Rust `dring-core` aux clients Android
(Kotlin) et, plus tard, iOS (Swift, même crate).

## Architecture

- `dring-android` : ce crate. UniFFI expose un objet `DringEngine`
  (constructeurs `new()` et `fromSecrets()`), les messages de groupe
  (fan-out pairwise), et des méthodes hexadécimales/JSON alignées sur
  le binding web (`bundleJson()`, `addContactJson()`,
  `pendingMessages()`, `transmissionsDue()`, `send()`, `sendGroup()`...).
- `dring-core` (features `noise` uniquement) : toute la logique ; les
  transports restent côté application (WebSocket/OkHttp, BLE Android,
  passerelle Meshtastic).
- JNI : généré par UniFFI ; la `cdylib` s'appelle `libdring_android.so`.

## Compilation (Linux/macOS)

Prérequis : `cargo`, `rustup target add aarch64-linux-android
x86_64-linux-android`, `cargo install cargo-ndk`, NDK Android installé
(`ANDROID_NDK_HOME` défini).

```bash
./scripts/android-build.sh
```

Le script :
1. compile `libdring_android.so` pour `arm64-v8a` et `x86_64`
   (émulateur) via cargo-ndk, dans
   `clients/android/app/src/main/jniLibs/` ;
2. génère les bindings Kotlin dans
   `clients/android/app/src/main/kotlin/` (paquet `dring_android`).

## Intégration Gradle

Les fichiers générés sont du Kotlin ordinaire : aucune dépendance
supplémentaire n'est nécessaire au-delà du paquet généré. Côté app :

```kotlin
val engine = DringEngine.fromSecrets(identitySecret, dhSecret)
engine.addContactJson(contactBundleJson)
engine.send(peerIdentity, "salut", nowSecs)
for (envelope in engine.transmissionsDue(nowSecs)) { /* transport */ }
```

## Secrets et vie privée

- `identitySecret()` / `dhSecret()` ne sortent du bridge que pour être
  persistés : privilégier Android Keystore (clé de chiffrement du
  stockage), jamais SharedPreferences en clair.
- Aucune donnée de contact ni de message ne transite par le bridge hors
  de ce que l'application demande explicitement.

## CI

Le job « Binding Android (UniFFI) » de la CI compile le crate, exécute
ses tests (aller-retours X3DH/ratchet/groupes en Rust) et génère les
bindings Kotlin pour valider l'interface FFI à chaque commit.
