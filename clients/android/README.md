# Client Android (Kotlin + Jetpack Compose)

Squelette du client Android Dring. Implémentation planifiée :

- **Kotlin + Jetpack Compose**, minimum SDK 26.
- **Moteur Rust** : le crate `dring-core` (identités, ratchet) exposé via
  JNI/uniffi ; les clés restent dans Android Keystore.
- **Stockage local** : SQLCipher (SQLite chiffré).
- **Transports** : OkHttp + certificate pinning (serveur), Wi-Fi Direct et
  Wi-Fi Aware pour le P2P local, Bluetooth LE (proximité), UnifiedPush/Ntfy
  pour les notifications (alternative souveraine à FCM).
- **Appels** : WebRTC natif (libwebrtc), média DTLS-SRTP.

## Moteur natif (fait)

Le crate `core/android` expose le moteur Rust aux clients Android via
UniFFI (objet `DringEngine`, bindings Kotlin générés) : compilation avec
`scripts/android-build.sh` (cargo-ndk), détails dans `core/android/README.md`.
Tests terrain BLE/LoRa : `docs/tests-terrain.md` et `scripts/`.

## Compilation (une fois le code en place)

```bash
cd clients/android
./gradlew assembleDebug
```

Statut : squelette. Voir la feuille de route du README (MVP mois 1-4).
