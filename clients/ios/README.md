# Client iOS (Swift + SwiftUI)

Squelette du client iOS Dring. Implémentation planifiée :

- **Swift 5.9 + SwiftUI**, iOS 16 minimum.
- **Moteur Rust** : le crate `dring-core` exposé via FFI (uniffi) ;
  les clés restent dans Secure Enclave.
- **Stockage local** : SQLCipher (SQLite chiffré).
- **Transports** : URLSession + certificate pinning (serveur), Multipeer
  Connectivity pour le P2P local, Multipeer/BLE pour la proximité.
  Notifications : APNs (imposé par Apple, payload vide).
- **Appels** : WebRTC natif (libwebrtc), média DTLS-SRTP.

## Compilation (une fois le code en place)

Ouvrir `clients/ios/Dring.xcodeproj` avec Xcode 15+.

Statut : squelette. Voir la feuille de route du README (MVP mois 1-4).
