# PQXDH v1 : X3DH hybride + ratchet hybride post-quantique dans Dring

## Motivation

Face à un ordinateur quantique suffisamment puissant (algorithme de Shor) :
- X25519 (X3DH) est cassé : plus de confidentialité face à un attaquant qui archive les trafics (HNDL, store now decrypt later) ;
- le Double Ratchet X25519 perd sa forward secrecy : les clés de ratchet retombent avec les DH ;
- Ed25519 n'empêche plus l'usurpation d'identité ni le MITM sur les bundles.

Signal a répondu par PQXDH (X25519 + ML-KEM/FIPS 203 à l'établissement). Dring va plus loin : le secret ML-KEM est mélangé à CHAQUE étape du ratchet, et la vérification hors bande est fournie par les nombres de sécurité.

## Établissement de clé (v0, inchangé)

- Feature cargo optionnelle `pq` (dring-core) : `ml-kem 0.2.3` (RustCrypto, zeroize). Les bindings WASM et Android compilent sans cette feature.
- Le bundle publie `kem_spk` (clé ML-KEM-768 associée à la Signed PreKey) ; la signature Ed25519 couvre `SPK || KEM`.
- Trame `SessionRequest 0x03` : le ciphertext ML-KEM (1088 o) suit l'en-tête ; le secret KEM est mélangé aux DH dans `HKDF(F || DH1..DH4 || KEM_ss, info = dring-x3dh-v3-pq)`.
- Repli 0x01 pour un bundle sans `kem_spk` ; `PqUnsupported` pour un client sans `pq` qui reçoit un 0x03.
- Décapsulation : rejet implicite FIPS 203, la falsification se détecte au déchiffrement AEAD.

## Ratchet hybride (v1)

- Chaque clé de ratchet d'émission est une paire (X25519, ML-KEM-768).
- À la création d'une nouvelle clé d'émission, encapsulation ML-KEM contre la clé KEM du pair (annoncée dans son en-tête) ; le ciphertext (1088 o) est répété dans chaque en-tête de l'époque (tolérance aux pertes) ; le secret est mélangé au secret DH dans la dérivation de racine (`HKDF(RK, DH_out || KEM_ss, info = dring-ratchet-pq)`, étiquette séparée de `dring-ratchet`).
- Le secret KEM de la SessionRequest est aussi mélangé à la première chaîne (initiateur) et à la première étape de réception (répondeur).
- En-tête à longueur variable : `[dh 32][pn 4][n 4][fanions 1][clé KEM 1184 ?][ciphertext KEM 1088 ?]` ; sans `pq`, 41 octets. L'en-tête entier est lié à l'AEAD (AAD).
- Coût : environ 2,3 Ko d'en-tête par message hybride (overhead PQ ; la fragmentation BLE/LoRa existante le supporte).

## Safety numbers

- `crypto/safety.rs` : SHA-512 itéré 5200 fois sur les deux clés d'identité Ed25519 (ordre canonique), 30 octets réduits en 6 groupes de 5 chiffres. Les deux parties affichent le même nombre (symétrique) ; à comparer hors bande (lecture croisée, QR). Toute substitution de clé change l'empreinte.

## Limites v1

- L'authentification reste Ed25519 (classique) : signatures hybrides Ed25519 + ML-DSA au chantier suivant.
- Pas de ciphersuite MLS post-quantique pour les groupes (fan-out pairwise hybride).
- `ml-kem` (RustCrypto) n'a pas encore d'audit de sécurité indépendant.
- Overhead : en-tête ~2,3 Ko en hybride ; optimisation possible (clé KEM annoncée seulement au changement, ciphertext répété jusqu'à accusé de ratchet).

## Tests

- `pqx` : accord encapsulation/décapsulation, ciphertext falsifié, mauvaise clé, encodage clé de décapsulation.
- `ratchet` : en-têtes à fanions (41 o sans pq, 2313 o en hybride), ratchet hybride multi-allers-retours, ciphertext KEM falsifié (payload et en-tête) rejeté.
- `prekeys` : secret hybride identique des deux côtés, différent du classique.
- `engine` : session hybride 0x03 puis Data, ciphertext KEM falsifié, repli classique 0x01, safety numbers symétriques.

La CI exécute ces tests dans le job `Moteur Rust (natif)` via `cargo test --all-features`.