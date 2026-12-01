# 🔔 Dring

> Messagerie chiffrée, décentralisée et souveraine, capable de fonctionner sans Internet.
> Encrypted, decentralized and sovereign messaging, able to work without the Internet.

![Licence](https://img.shields.io/badge/licence-AGPL_v3-blue.svg)
![Statut](https://img.shields.io/badge/statut-phase_de_conception-orange.svg)
![Moteur](https://img.shields.io/badge/moteur-Rust-DEA584.svg)
![Backend](https://img.shields.io/badge/backend-Go_1.22-00ADD8.svg)
![Mobile](https://img.shields.io/badge/mobile-Kotlin_%7C_Swift-green.svg)
![Tor](https://img.shields.io/badge/anonymat-Tor_onion-7D4698.svg)
![P2P](https://img.shields.io/badge/réseau-libp2p_%7C_Mesh-blueviolet.svg)

**[🇫🇷 Français](#-français) | [🇬🇧 English](#-english)**

---

## 🇫🇷 Français

### 📌 À propos

Dring est une messagerie instantanée moderne, gratuite, libre (AGPL-3.0) et indépendante : texte, notes vocales, appels audio et vidéo, et fichiers, chiffrés de bout en bout (E2EE). Elle s'inspire de Tor, Matrix et Meshtastic pour le réseau, de SimpleX Chat et Briar pour l'absence d'identifiant central, et du protocole de Signal (auditable sur GitHub) pour le chiffrement.

Cinq exigences non négociables :

- **Décentralisation réelle** : aucun serveur officiel, aucun point de contrôle unique. Chacun peut auto-héberger son serveur, les serveurs peuvent se fédérer, et le moteur P2P (libp2p) permet de communiquer sans aucun serveur.
- **Chiffrement forcé** : l'E2EE est obligatoire et non désactivable, côté client comme côté serveur. Il n'existe aucun mode « en clair ».
- **Anonymat** : transport complet possible via Tor (onion services), identité pseudonyme sans numéro de téléphone, protection stricte des métadonnées.
- **Fonctionnement sans Internet** : réseaux locaux, Wi-Fi Direct, Bluetooth et relais LoRa (Meshtastic), avec synchronisation différée (store-and-forward).
- **Souveraineté** : logicielle (open source auditable) et matérielle (auto-hébergement, hébergement français si cloud).

### 🎯 Critères de conception

| Critère | Statut | Implémentation |
|---|---|---|
| Fonctionner sans Internet | 🚧 cible V2 | libp2p sur LAN (mDNS), Wi-Fi Direct, Bluetooth LE, relais LoRa Meshtastic, store-and-forward |
| Interopérabilité forte | 🚧 v0 en cours | pont Matrix v0 livré (texte, pont non chiffré, docs/interop-matrix.md), SDK Rust Matrix, passerelle Meshtastic, MLS (RFC 9420) à l'étude, enveloppes documentées |
| Sécurité et chiffrement fort | ✅ conception | Ed25519, X25519, AES-256-GCM, SHA-256/HMAC, Double Ratchet (libsignal), bibliothèques auditées uniquement |
| Anonymat (Tor) | 🚧 cible V1 | transport Tor via arti, onion services v3 pour les serveurs, identité pseudonyme optionnelle |
| Asynchrone | ✅ conception | boîtes aux lettres chiffrées, files NATS JetStream, synchronisation différée multi-appareils |
| Décentralisation réelle | 🚧 cible V2 | P2P libp2p + fédération serveur-à-serveur optionnelle + auto-hébergement |
| Protection des métadonnées | ✅ conception | sealed sender, padding des messages, timestamps arrondis, aucun graphe social côté serveur |
| Auto-hébergement | ✅ conception | un serveur = un binaire Go + Docker Compose ; Kubernetes pour la montée en charge |

✅ = intégré à la conception actuelle du dépôt. 🚧 = architecture définie, implémentation planifiée dans la feuille de route.

### ⚙️ Principe de fonctionnement

Dring sépare **identités cryptographiques**, **transports interchangeables** et **contenu**. Le même message chiffré peut emprunter n'importe quel transport sans être jamais déchiffré en route.

**Les quatre transports :**

| Transport | Quand | Confidentialité |
|---|---|---|
| TLS 1.3 vers un serveur (auto-hébergé ou fédéré) | Mode par défaut quand Internet est disponible | E2EE + TLS, le serveur voit des enveloppes opaques |
| Tor (arti + onion services v3) | Mode anonyme | E2EE + onion, aucune adresse IP exposée, aucun DNS |
| P2P libp2p (LAN mDNS, Wi-Fi Direct, Bluetooth LE) | Sans Internet, proximité | E2EE direct entre pairs, aucun intermédiaire |
| Relais LoRa (passerelle Meshtastic) | Zones sans réseau | E2EE par-dessus le mesh radio, faible débit, messages courts |

**Architecture (mode serveur) :**

```
┌────────────────────────────────────────────────────────────┐
│                         CLIENTS                            │
│   iOS (Swift/SwiftUI)   Android (Kotlin)   Web (Svelte)   │
│    ↕ TLS 1.3 + pinning | ↕ Tor onion | ↕ P2P libp2p       │
├────────────────────────────────────────────────────────────┤
│            MOTEUR RUST (core) : identités, ratchet,        │
│            transports, store-and-forward asynchrone        │
├────────────────────────────────────────────────────────────┤
│           SERVEUR (Go, auto-hébergeable, fédérable)        │
│   Nginx/WAF | services (auth, message, call, media...)     │
│   NATS JetStream (files) | LiveKit SFU | Coturn TURN       │
├────────────────────────────────────────────────────────────┤
│   PostgreSQL 16 | Valkey | MinIO | OpenBao | Grafana/Loki  │
└────────────────────────────────────────────────────────────┘
```

**Cycle de vie d'un message :**

1. **Identité** : paires de clés générées localement (Ed25519 pour les identités et signatures, X25519 pour les échanges). Aucune clé privée ne quitte l'appareil. Deux niveaux d'identité : **pseudonyme** (sans numéro, contact par lien ou QR, inspiré de SimpleX) ou **vérifiée** (numéro haché avec Argon2id pour l'anti-arnaque, jamais exposé).
2. **Établissement de session** : X3DH + Double Ratchet (implémentation de référence auditable de Signal via libsignal), AEAD AES-256-GCM, confidentialité persistante (forward secrecy) et rétablissement après compromission.
3. **Chiffrement** : chaque message est une enveloppe autonome, signée (Ed25519), hachée (SHA-256/HMAC-SHA256), complétée (padding) et scellée (sealed sender : le serveur ne connaît pas l'expéditeur).
4. **Transport** : l'enveloppe part sur le premier transport disponible (Internet, Tor, P2P local, LoRa) et est stockée dans une boîte aux lettres chiffrée si le destinataire est hors ligne (asynchrone, synchronisation différée).
5. **Réception** : vérification de signature, dé-ratchet, accusés de réception optionnels et chiffrés, timestamps arrondis à la minute.
6. **Appels** : signalisation WebRTC via WebSocket ou onion, média DTLS-SRTP en pair-à-pair direct, relais TURN en secours, SFU LiveKit pour les groupes.
7. **Anti-arnaque (identité vérifiée)** : Trust Score (0-100) calculé à partir de signaux de surface uniquement, sans jamais accéder au contenu des messages.

### 🛰️ Sans Internet et réseaux maillés

- **Découverte locale** : mDNS/DNS-SD sur le réseau local, Wi-Fi Direct et Wi-Fi Aware sur Android, Multipeer Connectivity sur iOS.
- **Bluetooth LE** : canal de proximité pour l'échange de clés et les messages courts (inspiré de Briar).
- **LoRa / Meshtastic** : passerelle optionnelle vers un réseau maillé Meshtastic existant, messages courts chiffrés par-dessus le mesh.
- **Store-and-forward asynchrone** : les nœuds relais (serveurs auto-hébergés ou pairs) stockent des enveloppes chiffrées opaques et les livrent à la reconnexion ; rien n'est lisible par le relais.
- **Résilience** : l'application bascule automatiquement entre les transports selon la disponibilité (Internet > Tor > LAN > Bluetooth > LoRa).

### 🕸️ Décentralisation réelle

- **Aucun serveur officiel** : le projet ne dépend d'aucune infrastructure centralisée ; n'importe qui peut héberger un serveur.
- **Fédération optionnelle** : les serveurs peuvent se fédérer serveur-à-serveur (inspiré de Matrix) pour router les enveloppes entre domains.
- **Pur P2P** : le moteur libp2p permet la découverte de pairs, les échanges directs, les relais et le fonctionnement sur réseau local, sans aucun serveur (indépendant de Matrix).
- **Identités autosouveraines** : les identités sont des paires de clés Ed25519, pas des comptes chez un fournisseur.

### 🧅 Anonymat (Tor)

- **Transport** : tout le trafic peut passer par Tor via **arti** (implémentation Tor en Rust), activé par défaut en « mode anonyme ».
- **Serveurs invisibles** : chaque serveur publie un **onion service v3** ; aucune IP n'est exposée, aucun DNS n'est requis.
- **Identité pseudonyme** : création de compte sans numéro de téléphone, connexion par lien d'invitation ou QR code (approche SimpleX).
- **Métadonnées** : pas de fuite WebRTC/DNS, timestamps arrondis, padding des messages, pas de graphe social côté serveur.

### 🔐 Chiffrement forcé et primitives

L'E2EE est **obligatoire et non désactivable** : il n'existe aucun mode sans chiffrement, côté client comme côté serveur. Aucune primitive n'est développée maison : uniquement des bibliothèques éprouvées et auditées (libsignal, RustCrypto, Noise).

| Usage | Primitive |
|---|---|
| Identités et signatures | Ed25519 |
| Échange de clés (X3DH) | X25519 (Curve25519) |
| Chiffrement de session | AES-256-GCM (AEAD) |
| Intégrité et hachage | SHA-256, HMAC-SHA256 |
| Dérivation de clés | HKDF-SHA256 |
| Ratchet de session | Double Ratchet (libsignal) |
| Protocole de transport sécurisé | Noise Protocol |
| Hachage du numéro (identité vérifiée) | Argon2id |
| Stockage local chiffré | SQLCipher (AES-256) |
| Appels | DTLS-SRTP (WebRTC natif) |

### 🕊️ Interopérabilité

- **Matrix** : pont v0 livré, client minimal de l'API client-serveur (whoami/join/send/sync) sans dépendance : texte mappé vers m.room.message, identité Dring dans dev.dring.sender/thread, écho filtré, envois idempotents (backend/internal/bridge/matrix, cmd/dring-matrix-bridge, docs/interop-matrix.md) ; SDK Rust Matrix visé pour un pont E2EE complet.
- **libp2p** : interopérabilité avec l'écosystème libp2p pour la couche P2P.
- **Meshtastic** : passerelle LoRa vers les réseaux maillés existants.
- **MLS (IETF RFC 9420)** : à l'étude pour les grands groupes chiffrés.
- **Formats ouverts** : les enveloppes, la rotation de clés et l'export local sont documentés pour permettre des clients tiers.

### 🏠 Auto-hébergement

- **Un serveur = un binaire Go** + Docker Compose (PostgreSQL, Valkey, NATS, MinIO) ; Kubernetes pour la montée en charge.
- Le serveur ne voit que des **enveloppes chiffrées opaques** : il ne peut ni lire les messages, ni reconstruire le graphe social.
- **Onion service v3** recommandé pour rendre le serveur inaccessible hors Tor.
- Tous les secrets sont gérés par **OpenBao** (aucun secret en dur).

### 🧱 Technologies

| Couche | Technologie | Rôle |
|---|---|---|
| Moteur / Crypto | Rust + libsignal, Noise, RustCrypto | E2EE, identités, ratchet |
| Transports | libp2p, arti (Tor), WebSocket, QUIC (Quinn) | Internet, Tor, P2P local, mesh |
| Backend API | Go 1.22 + Fiber | Serveur auto-hébergeable et fédérable |
| Android | Kotlin + Jetpack Compose | Client mobile natif |
| iOS | Swift + SwiftUI | Client mobile natif |
| Web / Desktop | TypeScript + SvelteKit, Tauri | Client web et application desktop |
| Temps réel / asynchrone | WebSocket, NATS JetStream | Messagerie, boîtes aux lettres, files |
| Appels | WebRTC, LiveKit, Coturn | Audio/vidéo E2EE |
| Données | PostgreSQL 16, Valkey, MinIO, SQLCipher | Persistance, cache, stockage chiffré |
| Sécurité | OpenBao (fork Vault) | Secrets, rotation des clés, PKI |
| Observabilité | Grafana, Loki, Prometheus, Tempo | Supervision sans données personnelles |
| Qualité | Go test, Gosec (SAST), Docker, Kubernetes | Tests, analyse statique, déploiement |

### 📁 Arborescence (structure cible)

```
Dring/
├── README.md                 # Ce fichier
├── LICENSE                   # Licence AGPL-3.0
├── docs/                     # Conception, modèle de menace, DPIA, transports
├── core/                     # Moteur Rust
│   ├── crypto/               # Ed25519, X25519, AES-256-GCM, SHA-256, Double Ratchet
│   ├── transport/            # Noise XX (TCP), Tor SOCKS5/onion, découverte LAN, mesh LoRa
│   └── sync/                 # Store-and-forward asynchrone, synchronisation multi-appareils
├── backend/                  # Serveur Go auto-hébergeable (Fiber)
│   ├── cmd/server/           # Point d'entrée
│   ├── internal/
│   │   ├── auth/             # Sessions, identités, récupération
│   │   ├── user/             # Profils, contacts, Trust Score
│   │   ├── message/          # Enveloppes chiffrées, boîtes aux lettres, routage
│   │   ├── call/             # Signalisation WebRTC
│   │   ├── media/            # Fichiers chiffrés
│   │   ├── notification/     # APNs, FCM, Ntfy, VAPID
│   │   └── moderation/       # Signalements, blocages (identité vérifiée)
│   ├── pkg/logger/           # Logs structurés sans données personnelles
│   └── Dockerfile.backend
├── clients/
│   ├── android/              # Kotlin + Jetpack Compose
│   ├── ios/                  # Swift + SwiftUI
│   └── web/                  # SvelteKit + TypeScript
└── deploy/
    ├── docker/               # docker-compose.dev.yml, docker-compose.prod.yml
    └── k8s/                  # Manifestes Kubernetes
```

### 🚀 Installation

Deux modes d'utilisation : **avec serveur** (recommandé pour la fiabilité et l'asynchrone) ou **pur P2P sans serveur** (aucune installation, les clients se découvrent localement).

**Prérequis** : Docker (avec Compose v2) et Go 1.22 ou plus récent.

1. Cloner le dépôt :

```bash
git clone https://github.com/PassMortGrim/Dring.git
cd Dring
```

2. Démarrer l'infrastructure de développement (PostgreSQL 16, Valkey 7, NATS JetStream, MinIO, Loki, Grafana) :

```bash
docker compose -f deploy/docker/docker-compose.dev.yml up -d
# Pour tout arrêter en supprimant les volumes :
docker compose -f deploy/docker/docker-compose.dev.yml down -v
```

3. Lancer le serveur :

```bash
cd backend
go mod download
go run ./cmd/server
```

4. (Optionnel, mode anonyme) Publier le serveur en onion service et activer le transport Tor côté client :

```bash
# Le manifeste Tor et la configuration arti seront fournis dans deploy/tor/
```

5. (Mode sans Internet) Aucune étape serveur : lancer deux clients sur le même réseau local ou à proximité (Bluetooth), ils se découvrent automatiquement via libp2p (mDNS).

**Ports exposés en développement :**

| Port | Service |
|---|---|
| 5432 | PostgreSQL |
| 6379 | Valkey |
| 4222 / 8222 | NATS (client / monitoring) |
| 9000 / 9001 | MinIO (API S3 / console web) |
| 3100 | Loki |

> ⚠️ La configuration Docker est réservée au développement local (identifiants par défaut). En production, tous les secrets sont injectés par OpenBao, le chiffrement E2EE est obligatoire et aucune donnée ne transite en clair.

### 🗺️ Feuille de route

| Phase | Période | Contenu |
|---|---|---|
| **MVP** | Mois 1-4 | Identités cryptographiques, messages texte E2EE 1-to-1, notes vocales, appels audio E2EE, boîtes aux lettres chiffrées (asynchrone), signalement et blocage, clients iOS/Android/web, serveur auto-hébergeable |
| **V1** | Mois 5-9 | Appels vidéo E2EE, groupes jusqu'à 200 membres, fichiers chiffrés (50 Mo), messages éphémères, multi-appareils, mode Tor complet (onion services + arti), identité pseudonyme sans numéro, pont Matrix |
| **V2** | Mois 10-18 | Moteur P2P libp2p, fonctionnement hors ligne (LAN, Wi-Fi Direct, Bluetooth LE), passerelle Meshtastic (LoRa), fédération serveur-à-serveur, MLS pour les grands groupes, France Connect / SSO (identité vérifiée), canaux de diffusion |

### 🔐 Sécurité

- Aucun système n'est « 100 % sûr ». Limites assumées et documentées : compromission de l'appareil client (l'E2EE ne protège plus), métadonnées résiduelles côté serveur (atténuées par le sealed sender), débit très faible en LoRa, dépendance APNs/FCM pour les notifications mobiles (alternative UnifiedPush/Ntfy sur Android).
- Le modèle de menace couvre : compromission partielle d'un serveur (enveloppes opaques), SIM swap (identité vérifiée), énumération, replay, analyse du graphe social.
- Chiffrement forcé : impossible de créer un compte ou un canal sans chiffrement, côté client comme côté serveur.
- Audits : tests cryptographiques, tests de protocoles et audits indépendants intégrés au dépôt ; conformité RGPD et DPIA à valider avec un juriste et un expert ANSSI.
- Divulgation responsable : les vulnérabilités doivent être signalées en privé via l'onglet Security de GitHub, jamais en public.

### ⚖️ Licence

Ce projet est distribué sous licence **GNU Affero General Public License v3.0 (AGPL-3.0)**. Voir le fichier [LICENSE](LICENSE).

Toute version modifiée du logiciel, même déployée en tant que service en ligne (SaaS), doit rendre son code source complet disponible conformément à l'article 13 de la licence.

---

## 🇬🇧 English

### 📌 About

Dring is a modern, free, open source (AGPL-3.0) and independent instant messenger: text, voice notes, audio and video calls, and files, all end-to-end encrypted (E2EE). It draws on Tor, Matrix and Meshtastic for the network layer, SimpleX Chat and Briar for the absence of a central identifier, and the Signal protocol (auditable on GitHub) for encryption.

Five non-negotiable requirements:

- **Real decentralization**: no official server, no single point of control. Anyone can self-host a server, servers can federate, and the P2P engine (libp2p) allows communication with no server at all.
- **Forced encryption**: E2EE is mandatory and cannot be disabled, on both the client and the server side. There is no "clear text" mode.
- **Anonymity**: full traffic can run over Tor (onion services), pseudonymous identity without a phone number, strict metadata protection.
- **Works without the Internet**: local networks, Wi-Fi Direct, Bluetooth and LoRa relays (Meshtastic), with deferred synchronization (store-and-forward).
- **Sovereignty**: software (auditable open source) and material (self-hosting, French hosting if cloud is used).

### 🎯 Design criteria

| Criterion | Status | Implementation |
|---|---|---|
| Works without the Internet | 🚧 V2 target | libp2p over LAN (mDNS), Wi-Fi Direct, Bluetooth LE, Meshtastic LoRa relay, store-and-forward |
| Strong interoperability | 🚧 v0 in progress | Matrix bridge v0 shipped (text, unencrypted bridge, docs/interop-matrix.md), Rust Matrix SDK, Meshtastic gateway, MLS (RFC 9420) under study, documented envelopes |
| Strong security and encryption | ✅ design | Ed25519, X25519, AES-256-GCM, SHA-256/HMAC, Double Ratchet (libsignal), audited libraries only |
| Anonymity (Tor) | 🚧 V1 target | Tor transport via arti, onion services v3 for servers, optional pseudonymous identity |
| Asynchronous | ✅ design | encrypted mailboxes, NATS JetStream queues, deferred multi-device sync |
| Real decentralization | 🚧 V2 target | libp2p P2P + optional server-to-server federation + self-hosting |
| Metadata protection | ✅ design | sealed sender, message padding, rounded timestamps, no server-side social graph |
| Self-hosting | ✅ design | one server = one Go binary + Docker Compose; Kubernetes for scale |

✅ = integrated in the current design. 🚧 = architecture defined, implementation planned in the roadmap.

### ⚙️ How it works

Dring separates **cryptographic identities**, **interchangeable transports** and **content**. The same encrypted message can travel over any transport without ever being decrypted in transit.

**The four transports:**

| Transport | When | Confidentiality |
|---|---|---|
| TLS 1.3 to a server (self-hosted or federated) | Default mode when the Internet is available | E2EE + TLS, the server sees opaque envelopes |
| Tor (arti + onion services v3) | Anonymous mode | E2EE + onion, no IP exposed, no DNS |
| P2P libp2p (LAN mDNS, Wi-Fi Direct, Bluetooth LE) | No Internet, close range | Direct E2EE between peers, no intermediary |
| LoRa relay (Meshtastic gateway) | Areas with no network | E2EE over the radio mesh, low bandwidth, short messages |

**Architecture (server mode):**

```
┌────────────────────────────────────────────────────────────┐
│                         CLIENTS                            │
│   iOS (Swift/SwiftUI)   Android (Kotlin)   Web (Svelte)   │
│    ↕ TLS 1.3 + pinning | ↕ Tor onion | ↕ P2P libp2p       │
├────────────────────────────────────────────────────────────┤
│        RUST ENGINE (core): identities, ratchet,            │
│        transports, asynchronous store-and-forward          │
├────────────────────────────────────────────────────────────┤
│        SERVER (Go, self-hostable, federable)               │
│   Nginx/WAF | services (auth, message, call, media...)     │
│   NATS JetStream (queues) | LiveKit SFU | Coturn TURN      │
├────────────────────────────────────────────────────────────┤
│   PostgreSQL 16 | Valkey | MinIO | OpenBao | Grafana/Loki  │
└────────────────────────────────────────────────────────────┘
```

**Message lifecycle:**

1. **Identity**: key pairs generated locally (Ed25519 for identities and signatures, X25519 for key exchange). No private key ever leaves the device. Two identity levels: **pseudonymous** (no phone number, connection via link or QR code, inspired by SimpleX) or **verified** (phone number hashed with Argon2id for anti-scam, never exposed).
2. **Session establishment**: X3DH + Double Ratchet (Signal's auditable reference implementation via libsignal), AES-256-GCM AEAD, forward secrecy and break-in recovery.
3. **Encryption**: every message is a self-contained envelope, signed (Ed25519), hashed (SHA-256/HMAC-SHA256), padded and sealed (sealed sender: the server does not know the sender).
4. **Transport**: the envelope travels over the first available transport (Internet, Tor, local P2P, LoRa) and is stored in an encrypted mailbox if the recipient is offline (asynchronous, deferred synchronization).
5. **Reception**: signature verification, ratchet advance, optional and encrypted read receipts, timestamps rounded to the minute.
6. **Calls**: WebRTC signaling over WebSocket or onion, DTLS-SRTP media in direct peer-to-peer, TURN relay as fallback, LiveKit SFU for groups.
7. **Anti-scam (verified identity)**: Trust Score (0-100) computed from surface signals only, never accessing message content.

### 🛰️ Offline and mesh networks

- **Local discovery**: mDNS/DNS-SD on the local network, Wi-Fi Direct and Wi-Fi Aware on Android, Multipeer Connectivity on iOS.
- **Bluetooth LE**: proximity channel for key exchange and short messages (inspired by Briar).
- **LoRa / Meshtastic**: optional gateway into an existing Meshtastic mesh, short encrypted messages over the mesh.
- **Asynchronous store-and-forward**: relay nodes (self-hosted servers or peers) store opaque encrypted envelopes and deliver them on reconnection; nothing is readable by the relay.
- **Resilience**: the app switches automatically between transports based on availability (Internet > Tor > LAN > Bluetooth > LoRa).

### 🕸️ Real decentralization

- **No official server**: the project depends on no centralized infrastructure; anyone can host a server.
- **Optional federation**: servers can federate server-to-server (inspired by Matrix) to route envelopes across domains.
- **Pure P2P**: the libp2p engine provides peer discovery, direct exchanges, relays and local network operation without any server (independent of Matrix).
- **Self-sovereign identities**: identities are Ed25519 key pairs, not accounts at a provider.

### 🧅 Anonymity (Tor)

- **Transport**: all traffic can run through Tor via **arti** (Rust Tor implementation), enabled by default in "anonymous mode".
- **Invisible servers**: every server publishes an **onion service v3**; no IP is exposed, no DNS required.
- **Pseudonymous identity**: account creation without a phone number, connection via invitation link or QR code (SimpleX approach).
- **Metadata**: no WebRTC/DNS leaks, rounded timestamps, message padding, no server-side social graph.

### 🔐 Forced encryption and primitives

E2EE is **mandatory and cannot be disabled**: there is no clear-text mode, on either the client or the server side. No home-made cryptography: only proven, audited libraries (libsignal, RustCrypto, Noise).

| Usage | Primitive |
|---|---|
| Identities and signatures | Ed25519 |
| Key exchange (X3DH) | X25519 (Curve25519) |
| Session encryption | AES-256-GCM (AEAD) |
| Integrity and hashing | SHA-256, HMAC-SHA256 |
| Key derivation | HKDF-SHA256 |
| Session ratchet | Double Ratchet (libsignal) |
| Secure transport protocol | Noise Protocol |
| Phone number hashing (verified identity) | Argon2id |
| Encrypted local storage | SQLCipher (AES-256) |
| Calls | DTLS-SRTP (native WebRTC) |

### 🕊️ Interoperability

- **Matrix**: v0 bridge shipped, dependency-free minimal client-server API client (whoami/join/send/sync): text mapped to m.room.message, Dring identity in dev.dring.sender/thread, echo filtered, idempotent sends (backend/internal/bridge/matrix, cmd/dring-matrix-bridge, docs/interop-matrix.md); Rust Matrix SDK targeted for a full E2EE bridge.
- **libp2p**: interoperability with the libp2p ecosystem for the P2P layer.
- **Meshtastic**: LoRa gateway to existing mesh networks.
- **MLS (IETF RFC 9420)**: under study for large encrypted groups.
- **Open formats**: envelopes, key rotation and local export are documented to allow third-party clients.

### 🏠 Self-hosting

- **One server = one Go binary** + Docker Compose (PostgreSQL, Valkey, NATS, MinIO); Kubernetes for scale.
- The server only sees **opaque encrypted envelopes**: it can neither read messages nor rebuild the social graph.
- **Onion service v3** recommended so the server is unreachable outside Tor.
- All secrets are managed by **OpenBao** (no hard-coded secrets).

### 🧱 Technology stack

| Layer | Technology | Role |
|---|---|---|
| Engine / Crypto | Rust + libsignal, Noise, RustCrypto | E2EE, identities, ratchet |
| Transports | libp2p, arti (Tor), WebSocket, QUIC (Quinn) | Internet, Tor, local P2P, mesh |
| Backend API | Go 1.22 + Fiber | Self-hostable, federable server |
| Android | Kotlin + Jetpack Compose | Native mobile client |
| iOS | Swift + SwiftUI | Native mobile client |
| Web / Desktop | TypeScript + SvelteKit, Tauri | Web client and desktop app |
| Realtime / async | WebSocket, NATS JetStream | Messaging, mailboxes, queues |
| Calls | WebRTC, LiveKit, Coturn | E2EE audio/video |
| Data | PostgreSQL 16, Valkey, MinIO, SQLCipher | Persistence, cache, encrypted storage |
| Security | OpenBao (Vault fork) | Secrets, key rotation, PKI |
| Observability | Grafana, Loki, Prometheus, Tempo | Monitoring without personal data |
| Quality | Go test, Gosec (SAST), Docker, Kubernetes | Testing, static analysis, deployment |

### 📁 Repository layout (target structure)

```
Dring/
├── README.md                 # This file
├── LICENSE                   # AGPL-3.0 license
├── docs/                     # Design, threat model, DPIA, transports
├── core/                     # Rust engine
│   ├── crypto/               # Ed25519, X25519, AES-256-GCM, SHA-256, Double Ratchet
│   ├── transport/            # Noise XX (TCP), Tor SOCKS5/onion, LAN discovery, Meshtastic chunks
│   └── sync/                 # Asynchronous store-and-forward, multi-device sync
├── backend/                  # Self-hostable Go server (Fiber)
│   ├── cmd/server/           # Entry point
│   ├── internal/
│   │   ├── auth/             # Sessions, identities, recovery
│   │   ├── user/             # Profiles, contacts, Trust Score
│   │   ├── message/          # Encrypted envelopes, mailboxes, routing
│   │   ├── call/             # WebRTC signaling
│   │   ├── media/            # Encrypted files
│   │   ├── notification/     # APNs, FCM, Ntfy, VAPID
│   │   └── moderation/       # Reports, blocks (verified identity)
│   ├── pkg/logger/           # Structured logging without PII
│   └── Dockerfile.backend
├── clients/
│   ├── android/              # Kotlin + Jetpack Compose
│   ├── ios/                  # Swift + SwiftUI
│   └── web/                  # SvelteKit + TypeScript
└── deploy/
    ├── docker/               # docker-compose.dev.yml, docker-compose.prod.yml
    └── k8s/                  # Kubernetes manifests
```

### 🚀 Installation

Two usage modes: **with a server** (recommended for reliability and asynchronicity) or **pure serverless P2P** (no installation, clients discover each other locally).

**Prerequisites**: Docker (with Compose v2) and Go 1.22 or newer.

1. Clone the repository:

```bash
git clone https://github.com/PassMortGrim/Dring.git
cd Dring
```

2. Start the development infrastructure (PostgreSQL 16, Valkey 7, NATS JetStream, MinIO, Loki, Grafana):

```bash
docker compose -f deploy/docker/docker-compose.dev.yml up -d
# To stop everything and remove volumes:
docker compose -f deploy/docker/docker-compose.dev.yml down -v
```

3. Run the server:

```bash
cd backend
go mod download
go run ./cmd/server
```

4. (Optional, anonymous mode) Publish the server as an onion service and enable the Tor transport on the client:

```bash
# The Tor manifest and arti configuration will be provided in deploy/tor/
```

5. (No-Internet mode) No server step: launch two clients on the same local network or nearby (Bluetooth), they discover each other automatically via libp2p (mDNS).

**Ports exposed in development:**

| Port | Service |
|---|---|
| 5432 | PostgreSQL |
| 6379 | Valkey |
| 4222 / 8222 | NATS (client / monitoring) |
| 9000 / 9001 | MinIO (S3 API / web console) |
| 3100 | Loki |

> ⚠️ This Docker setup is for local development only (default credentials). In production, all secrets are injected by OpenBao, E2EE is mandatory and no data ever travels in clear text.

### 🗺️ Roadmap

| Phase | Timeline | Content |
|---|---|---|
| **MVP** | Months 1-4 | Cryptographic identities, 1-to-1 E2EE text messages, voice notes, E2EE audio calls, encrypted mailboxes (asynchronous), reporting and blocking, iOS/Android/web clients, self-hostable server |
| **V1** | Months 5-9 | E2EE video calls, groups up to 200 members, encrypted files (50 MB), ephemeral messages, multi-device, full Tor mode (onion services + arti), pseudonymous identity without phone number, Matrix bridge |
| **V2** | Months 10-18 | libp2p P2P engine, offline operation (LAN, Wi-Fi Direct, Bluetooth LE), Meshtastic gateway (LoRa), server-to-server federation, MLS for large groups, France Connect / SSO (verified identity), broadcast channels |

### 🔐 Security

- No system is "100% secure". Known, documented limitations: compromised client device (E2EE no longer protects), residual server-side metadata (mitigated by sealed sender), very low LoRa bandwidth, APNs/FCM dependency for mobile notifications (UnifiedPush/Ntfy alternative on Android).
- The threat model covers: partial server compromise (opaque envelopes), SIM swap (verified identity), enumeration, replay, social graph analysis.
- Forced encryption: it is impossible to create an account or channel without encryption, on both the client and the server side.
- Audits: cryptographic tests, protocol tests and independent audits integrated into the repository; GDPR compliance and DPIA to be validated with a lawyer and an ANSSI expert.
- Responsible disclosure: vulnerabilities must be reported privately through the GitHub Security tab, never publicly.

### ⚖️ License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See the [LICENSE](LICENSE) file.

Any modified version of the software, even one deployed as an online service (SaaS), must make its complete source code available under Article 13 of the license.
