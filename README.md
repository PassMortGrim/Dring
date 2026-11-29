# 🔔 Dring

> Messagerie sécurisée et souveraine, made in France.
> Secure and sovereign messaging, made in France.

![Licence](https://img.shields.io/badge/licence-AGPL_v3-blue.svg)
![Statut](https://img.shields.io/badge/statut-phase_de_conception-orange.svg)
![Backend](https://img.shields.io/badge/backend-Go_1.22-00ADD8.svg)
![Moteur](https://img.shields.io/badge/moteur-Rust-DEA584.svg)
![Mobile](https://img.shields.io/badge/mobile-Kotlin_%7C_Swift-green.svg)

**[🇫🇷 Français](#-français) | [🇬🇧 English](#-english)**

---

## 🇫🇷 Français

### 📌 À propos

Dring est un projet de messagerie instantanée sécurisée et souveraine, pensée pour le marché français : texte, notes vocales, appels audio et vidéo, et fichiers, chiffrés de bout en bout (E2EE). Elle se positionne comme une alternative à WhatsApp et Signal, avec trois exigences fortes :

- **Souveraineté** : hébergement 100 % français (OVHcloud ou Scaleway), briques open source, priorité systématique aux solutions françaises ou européennes.
- **Confidentialité** : chiffrement de bout en bout (Double Ratchet + X3DH via libsignal), protection des métadonnées (sealed sender), minimisation stricte des données (RGPD by design).
- **Anti-arnaque** : compte lié à un numéro de téléphone (haché, jamais exposé), scoring de confiance calculé sans accès au contenu des messages, friction adaptative contre les bots et le démarchage automatisé par IA.

> ⚠️ **Statut du projet** : phase de conception. Le dépôt contient le dossier de conception complet et le socle de déploiement (Docker, Kubernetes, code d'exemple Go). Le code applicatif complet est en cours d'écriture.

### ⚙️ Principe de fonctionnement

```
┌────────────────────────────────────────────────────────────┐
│                         CLIENTS                            │
│   iOS (Swift/SwiftUI)   Android (Kotlin)   Web (Svelte)   │
│               ↕ TLS 1.3 + certificate pinning              │
├────────────────────────────────────────────────────────────┤
│                  EDGE / REVERSE PROXY                      │
│                  Nginx + WAF (ModSecurity)                 │
├────────────────┬──────────────────┬────────────────────────┤
│  API Gateway   │ Message service  │  WebRTC SFU (LiveKit)  │
│  services Go   │ (WebSocket)      │  + TURN (Coturn)       │
│  (Fiber)       │                  │                        │
├────────────────┴──────────────────┴────────────────────────┤
│              MESSAGE BROKER : NATS JetStream               │
├────────────────┬──────────────────┬────────────────────────┤
│  PostgreSQL 16 │ Valkey (cache)   │ MinIO (objets chiffrés)│
├────────────────┴──────────────────┴────────────────────────┤
│   Sécurité & observabilité : OpenBao, Grafana, Loki        │
└────────────────────────────────────────────────────────────┘
```

**Cycle de vie d'un message :**

1. **Inscription** : vérification OTP par SMS (fournisseur français), numéro haché avec Argon2id. Le serveur ne stocke jamais le numéro en clair.
2. **Clés** : paires de clés générées localement (Secure Enclave / Android Keystore). Aucune clé privée ne quitte l'appareil.
3. **Chiffrement** : Double Ratchet + X3DH (libsignal), AEAD AES-256-GCM, confidentialité persistante (forward secrecy) et rétablissement après compromission.
4. **Transport** : le serveur ne voit que des enveloppes chiffrées opaques. L'expéditeur est masqué (sealed sender) et les timestamps sont arrondis à la minute.
5. **Appels** : signalisation WebRTC via WebSocket, média chiffré DTLS-SRTP en pair-à-pair direct, relais TURN en secours, SFU LiveKit pour les appels de groupe.
6. **Anti-arnaque** : chaque compte porte un Trust Score (0-100) calculé uniquement à partir de signaux de surface (ancienneté, signalements, volumes d'envoi). Les comptes récents sont bridés et les premiers messages d'inconnus arrivent dans une boîte de demandes séparée.

### 🧱 Technologies

| Couche | Technologie | Rôle |
|---|---|---|
| Backend API | Go 1.22 + Fiber | Microservices : auth, messages, appels, médias, notifications, modération |
| Moteur / Crypto | Rust + libsignal, Noise, RustCrypto | Chiffrement E2EE, futur moteur P2P (libp2p) |
| Android | Kotlin + Jetpack Compose | Client mobile natif |
| iOS | Swift + SwiftUI | Client mobile natif |
| Web / Desktop | TypeScript + SvelteKit, Tauri | Client web et application desktop |
| Temps réel | WebSocket, NATS JetStream | Messagerie, files de livraison hors ligne |
| Appels | WebRTC, LiveKit, Coturn | Audio/vidéo E2EE |
| Données | PostgreSQL 16, Valkey, MinIO, SQLCipher | Persistance, cache, stockage objet chiffré |
| Sécurité | OpenBao (fork Vault) | Secrets, rotation des clés, PKI |
| Observabilité | Grafana, Loki, Prometheus, Tempo | Supervision sans données personnelles |
| Hébergement | OVHcloud / Scaleway | Infrastructure française |
| Qualité | Go test, Gosec (SAST), Docker, Kubernetes | Tests, analyse statique, déploiement |

### 📁 Arborescence (structure cible)

```
Dring/
├── README.md                 # Ce fichier
├── LICENSE                   # Licence AGPL-3.0
├── docs/                     # Dossier de conception, modèle de menace, DPIA
├── backend/                  # API Go (Fiber)
│   ├── cmd/server/           # Point d'entrée
│   ├── internal/
│   │   ├── auth/             # OTP, sessions, refresh tokens
│   │   ├── user/             # Profils, contacts, Trust Score
│   │   ├── message/          # Enveloppes chiffrées, routage
│   │   ├── call/             # Signalisation WebRTC
│   │   ├── media/            # Fichiers chiffrés
│   │   ├── notification/     # APNs, FCM, Ntfy, VAPID
│   │   └── moderation/       # Signalements, blocages
│   ├── pkg/logger/           # Logs structurés sans données personnelles
│   └── Dockerfile.backend
├── core/                     # Moteur Rust (crypto, P2P libp2p)
├── clients/
│   ├── android/              # Kotlin + Jetpack Compose
│   ├── ios/                  # Swift + SwiftUI
│   └── web/                  # SvelteKit + TypeScript
└── deploy/
    ├── docker/               # docker-compose.dev.yml, init-postgres.sql
    └── k8s/                  # Manifestes Kubernetes
```

### 🚀 Installation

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

3. Lancer le backend Go :

```bash
cd backend
go mod download
go run ./cmd/server
```

**Ports exposés en développement :**

| Port | Service |
|---|---|
| 5432 | PostgreSQL |
| 6379 | Valkey |
| 4222 / 8222 | NATS (client / monitoring) |
| 9000 / 9001 | MinIO (API S3 / console web) |
| 3100 | Loki |

> ⚠️ Cette configuration Docker est réservée au développement local (identifiants par défaut). En production, tous les secrets sont injectés par OpenBao et aucune donnée ne transite en clair.

### 🗺️ Feuille de route

| Phase | Période | Contenu |
|---|---|---|
| **MVP** | Mois 1-4 | Inscription OTP + PIN, messages texte E2EE 1-to-1, notes vocales, appels audio E2EE, demande de contact, signalement et blocage, clients iOS/Android/web, Trust Score v1 |
| **V1** | Mois 5-9 | Appels vidéo E2EE, groupes jusqu'à 200 membres, fichiers chiffrés (50 Mo), messages éphémères, multi-appareils (5 max), Trust Score v2, interface d'administration, export RGPD automatisé |
| **V2** | Mois 10-18 | API entreprise on-premise, France Connect, SSO/LDAP, canaux de diffusion, messagerie pro, moteur P2P (libp2p), fonctionnement hors ligne (Bluetooth, LoRa) |

### 🔐 Sécurité

- Aucun système n'est « 100 % sûr ». Les limites assumées sont documentées : compromission de l'appareil client, métadonnées résiduelles côté serveur, dépendance APNs/FCM pour les notifications mobiles.
- La conformité RGPD (bases légales, Trust Score, transferts hors UE) et le modèle de menace sont des **cibles à valider** avec un juriste RGPD, un DPO et un expert ANSSI.
- Une DPIA (analyse d'impact) est requise avant tout lancement public.
- Divulgation responsable : les vulnérabilités doivent être signalées en privé via les issues GitHub (onglet Security), jamais en public.

### ⚖️ Licence

Ce projet est distribué sous licence **GNU Affero General Public License v3.0 (AGPL-3.0)**. Voir le fichier [LICENSE](LICENSE).

Toute version modifiée du logiciel, même déployée en tant que service en ligne (SaaS), doit rendre son code source complet disponible conformément à l'article 13 de la licence.

---

## 🇬🇧 English

### 📌 About

Dring is a secure, sovereign instant messaging project designed for the French market: text, voice notes, audio and video calls, and files, all end-to-end encrypted (E2EE). It positions itself as an alternative to WhatsApp and Signal, with three strong requirements:

- **Sovereignty**: 100% French hosting (OVHcloud or Scaleway), open source building blocks, systematic priority given to French or European solutions.
- **Privacy**: end-to-end encryption (Double Ratchet + X3DH via libsignal), metadata protection (sealed sender), strict data minimization (GDPR by design).
- **Anti-scam**: accounts tied to a phone number (hashed, never exposed), trust scoring computed without any access to message content, adaptive friction against bots and AI-driven mass marketing.

> ⚠️ **Project status**: design phase. The repository contains the full design document and the deployment foundation (Docker, Kubernetes, sample Go code). The full application code is being written.

### ⚙️ How it works

```
┌────────────────────────────────────────────────────────────┐
│                         CLIENTS                            │
│   iOS (Swift/SwiftUI)   Android (Kotlin)   Web (Svelte)   │
│               ↕ TLS 1.3 + certificate pinning              │
├────────────────────────────────────────────────────────────┤
│                  EDGE / REVERSE PROXY                      │
│                  Nginx + WAF (ModSecurity)                 │
├────────────────┬──────────────────┬────────────────────────┤
│  API Gateway   │ Message service  │  WebRTC SFU (LiveKit)  │
│  Go services   │ (WebSocket)      │  + TURN (Coturn)       │
│  (Fiber)       │                  │                        │
├────────────────┴──────────────────┴────────────────────────┤
│              MESSAGE BROKER : NATS JetStream               │
├────────────────┬──────────────────┬────────────────────────┤
│  PostgreSQL 16 │ Valkey (cache)   │ MinIO (encrypted blobs)│
├────────────────┴──────────────────┴────────────────────────┤
│   Security & observability : OpenBao, Grafana, Loki        │
└────────────────────────────────────────────────────────────┘
```

**Message lifecycle:**

1. **Sign-up**: SMS OTP verification (French provider), phone number hashed with Argon2id. The server never stores the number in clear text.
2. **Keys**: key pairs generated locally (Secure Enclave / Android Keystore). No private key ever leaves the device.
3. **Encryption**: Double Ratchet + X3DH (libsignal), AES-256-GCM AEAD, forward secrecy and break-in recovery.
4. **Transport**: the server only sees opaque encrypted envelopes. The sender is hidden (sealed sender) and timestamps are rounded to the minute.
5. **Calls**: WebRTC signaling over WebSocket, DTLS-SRTP encrypted media in direct peer-to-peer, TURN relay as fallback, LiveKit SFU for group calls.
6. **Anti-scam**: every account carries a Trust Score (0-100) computed only from surface signals (account age, reports, sending volumes). New accounts are throttled and first messages from strangers land in a separate request inbox.

### 🧱 Technology stack

| Layer | Technology | Role |
|---|---|---|
| Backend API | Go 1.22 + Fiber | Microservices: auth, messages, calls, media, notifications, moderation |
| Engine / Crypto | Rust + libsignal, Noise, RustCrypto | E2EE, future P2P engine (libp2p) |
| Android | Kotlin + Jetpack Compose | Native mobile client |
| iOS | Swift + SwiftUI | Native mobile client |
| Web / Desktop | TypeScript + SvelteKit, Tauri | Web client and desktop app |
| Realtime | WebSocket, NATS JetStream | Messaging, offline delivery queues |
| Calls | WebRTC, LiveKit, Coturn | E2EE audio/video |
| Data | PostgreSQL 16, Valkey, MinIO, SQLCipher | Persistence, cache, encrypted object storage |
| Security | OpenBao (Vault fork) | Secrets, key rotation, PKI |
| Observability | Grafana, Loki, Prometheus, Tempo | Monitoring without personal data |
| Hosting | OVHcloud / Scaleway | French infrastructure |
| Quality | Go test, Gosec (SAST), Docker, Kubernetes | Testing, static analysis, deployment |

### 📁 Repository layout (target structure)

```
Dring/
├── README.md                 # This file
├── LICENSE                   # AGPL-3.0 license
├── docs/                     # Design document, threat model, DPIA
├── backend/                  # Go API (Fiber)
│   ├── cmd/server/           # Entry point
│   ├── internal/
│   │   ├── auth/             # OTP, sessions, refresh tokens
│   │   ├── user/             # Profiles, contacts, Trust Score
│   │   ├── message/          # Encrypted envelopes, routing
│   │   ├── call/             # WebRTC signaling
│   │   ├── media/            # Encrypted files
│   │   ├── notification/     # APNs, FCM, Ntfy, VAPID
│   │   └── moderation/       # Reports, blocks
│   ├── pkg/logger/           # Structured logging without PII
│   └── Dockerfile.backend
├── core/                     # Rust engine (crypto, libp2p P2P)
├── clients/
│   ├── android/              # Kotlin + Jetpack Compose
│   ├── ios/                  # Swift + SwiftUI
│   └── web/                  # SvelteKit + TypeScript
└── deploy/
    ├── docker/               # docker-compose.dev.yml, init-postgres.sql
    └── k8s/                  # Kubernetes manifests
```

### 🚀 Installation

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

3. Run the Go backend:

```bash
cd backend
go mod download
go run ./cmd/server
```

**Ports exposed in development:**

| Port | Service |
|---|---|
| 5432 | PostgreSQL |
| 6379 | Valkey |
| 4222 / 8222 | NATS (client / monitoring) |
| 9000 / 9001 | MinIO (S3 API / web console) |
| 3100 | Loki |

> ⚠️ This Docker setup is for local development only (default credentials). In production, all secrets are injected by OpenBao and no data ever travels in clear text.

### 🗺️ Roadmap

| Phase | Timeline | Content |
|---|---|---|
| **MVP** | Months 1-4 | OTP + PIN sign-up, 1-to-1 E2EE text messages, voice notes, E2EE audio calls, contact requests, reporting and blocking, iOS/Android/web clients, Trust Score v1 |
| **V1** | Months 5-9 | E2EE video calls, groups up to 200 members, encrypted files (50 MB), ephemeral messages, multi-device (up to 5), Trust Score v2, admin interface, automated GDPR export |
| **V2** | Months 10-18 | On-premise enterprise API, France Connect, SSO/LDAP, broadcast channels, business messaging, P2P engine (libp2p), offline operation (Bluetooth, LoRa) |

### 🔐 Security

- No system is "100% secure". Known limitations are documented: compromised client devices, residual server-side metadata, APNs/FCM dependency for mobile notifications.
- GDPR compliance (legal bases, Trust Score, non-EU transfers) and the threat model are **targets to be validated** with a GDPR lawyer, a DPO and an ANSSI expert.
- A DPIA (data protection impact assessment) is required before any public launch.
- Responsible disclosure: vulnerabilities must be reported privately through the GitHub Security tab, never publicly.

### ⚖️ License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See the [LICENSE](LICENSE) file.

Any modified version of the software, even one deployed as an online service (SaaS), must make its complete source code available under Article 13 of the license.
