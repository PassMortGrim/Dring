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

## APK de test (moteur E2EE, transport manuel)

Le job CI « Client Android (APK) » construit `app-debug.apk` (artefact
GitHub Actions `dring-debug-apk`) : libdring_android.so (arm64-v8a,
cargo-ndk), bindings Kotlin UniFFI générés à la volée, interface
minimale (identité, bundle, contact, chiffrer/déchiffrer). Le transport
n'est pas branché : le bundle s'échange en copiant le JSON, les
enveloppes chiffrées en copiant l'hex (n'importe quel canal). Test sur
deux téléphones :

1. Sur chaque téléphone : « Copier mon bundle », envoyez le JSON à l'autre.
2. Collez le bundle reçu, « Ajouter le contact » (premier contact =
   destinataire par défaut).
3. Tapez un message, « Chiffrer » : l'enveloppe hex est copiée,
   transmettez-la à l'autre téléphone.
4. Collez-la, « Déchiffrer » : le message déchiffré s'affiche.

Étape suivante : transport P2P (LAN/libp2p) branché au même moteur.
