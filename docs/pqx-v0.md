# PQXDH v0 : X3DH hybride post-quantique dans Dring

## Motivation

Le X3DH classique repose uniquement sur du Diffie-Hellman sur courbes elliptiques (X25519) : un ordinateur quantique suffisamment puissant le casserait, y compris rétroactivement (attaque « store now, decrypt later »). Signal a répondu avec PQXDH, qui mélange X25519 et un KEM post-quantique (Kyber, aujourd'hui ML-KEM / FIPS 203).

Dring suit le même principe : le secret de session est dérivé des DH1..DH4 classiques PLUS le secret ML-KEM-768, mélangés dans un HKDF à étiquette dédiée. Un attaquant devrait casser les deux mécanismes pour retrouver la clé.

## Design

- Feature cargo optionnelle `pq` (dring-core) : `ml-kem 0.2.3` (RustCrypto, zeroize). Les bindings WASM et Android compilent sans cette feature et ne sont pas affectés.
- Le bundle publie un champ `kem_spk` (clé d'encapsulation ML-KEM-768, 1184 octets) associé à la Signed PreKey. La signature Ed25519 de la SPK couvre `SPK || KEM` : le KEM est authentifié par l'identité du pair.
- Nouvelle trame `SessionRequest 0x03` : identique à 0x01 (177 octets fixes) suivie du ciphertext ML-KEM-768 (1088 octets). Le secret KEM est mélangé aux DH dans `HKDF(F || DH1..DH4 || KEM_ss, info = dring-x3dh-v3-pq)`.
- Repli : un bundle sans `kem_spk` (client ancien) déclenche un X3DH classique (0x01). Réciproquement, un client compilé sans `pq` qui reçoit un 0x03 renvoie une erreur propre (`PqUnsupported`).
- Décapsulation : rejet implicite FIPS 203, jamais d'erreur explicite. Un ciphertext falsifié donne un secret différent, détecté au déchiffrement AEAD du message de ratchet.

## Limites de la v0

- Le KEM protège uniquement l'établissement de clé initial (SessionRequest). Le Double Ratchet reste en X25519 : un ordinateur quantique futur pourrait déchiffrer les messages suivants d'une session. Signal a la même limite historique ; un ratchet hybride (X25519 + ML-KEM par étape) est la suite prévue.
- L'authentification reste Ed25519 (classique). Des signatures hybrides (Ed25519 + ML-DSA) sont envisagées plus tard.
- Pas de ciphersuite MLS post-quantique pour les groupes (fan-out pairwise, v0).
- `ml-kem` (RustCrypto) n'a pas encore d'audit de sécurité indépendant ; implémentation de référence à surveiller.

## Tests

- `pqx` : accord encapsulation/décapsulation, ciphertext falsifié -> secret différent, mauvaise clé privée -> secret différent.
- `prekeys` : secret hybride identique côté initiateur/répondeur et différent du secret classique.
- `engine` : session hybride complète (0x03 puis Data 0x02), ciphertext KEM falsifié rejeté, repli classique (0x01) avec un bundle sans KEM.

La CI exécute ces tests dans le job `Moteur Rust (natif)` via `cargo test --all-features`.