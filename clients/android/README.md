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

## Transport P2P (LAN, libp2p)

Le module `DringP2p` (feature cargo `p2p`, active dans le script et la CI
Android, absente d'iOS) branche le même moteur E2EE au swarm libp2p :
découverte mDNS en LAN, diffusion gossip, bootstrap kademlia. Procédure
de test sur deux téléphones :

1. deux téléphones sur le même Wi-Fi, l'app ouverte des deux côtés ;
2. échange des bundles comme ci-dessus (« Copier mon bundle » puis
   « Ajouter le contact ») : le premier contact devient le destinataire ;
3. « Démarrer P2P (LAN) » des deux côtés (mDNS + dial automatique) ;
4. « Envoyer via P2P » : le message est chiffré par le moteur (X3DH +
   Double Ratchet) puis transporté dans l'enveloppe 0x30 par gossip ;
   la réception s'affiche dans le journal.

Les événements (pairs découverts, connexions, messages, rejets) sont
drainés toutes les 500 ms. `ring` n'étant pas compilable pour iOS depuis
Linux (xcrun requis), la feature reste hors des builds iOS.

## Transport Wi-Fi Direct (sans Internet, sans box)

`WifiDirectTransport.kt` branche le même moteur E2EE au Wi-Fi Direct
(Android WifiP2pManager) : deux téléphones se connectent directement,
sans box ni Internet. Procédure de test sur deux téléphones :

1. « Démarrer Wi-Fi Direct » des deux côtés (permission « appareils à
   proximité », ou localisation sous Android 12 et avant) ;
2. les pairs découverts s'affichent dans le journal ; chaque téléphone
   se connecte au premier pair trouvé (ou au nom saisi dans le champ) ;
   accepte l'invitation si Android en affiche une ;
3. le propriétaire du groupe écoute tcp/4002, l'autre s'y connecte ;
4. « Envoyer via Wi-Fi Direct » : enveloppe X3DH + Double Ratchet,
   une par ligne sur la socket ; la réception s'affiche dans le journal.

La socket ne porte que des enveloppes opaques, chiffrées de bout en
bout par le moteur (comme le relais ou le LAN) ; les clés restent
locales.
