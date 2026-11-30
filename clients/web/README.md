# Client Web Dring (SvelteKit + WASM)

Interface TypeScript du client Dring, branchée sur le moteur Rust `dring-core`
compilé en WebAssembly. Le chiffrement de bout en bout (Ed25519, X25519,
AES-256-GCM, SHA-256, Double Ratchet) vient toujours du moteur ; l'interface
ne manipule jamais la cryptographie elle-même.

## Thèmes et modes

- **Thèmes** : Dring, Discord, Signal, WhatsApp, Telegram, sélectionnables
  dans la barre latérale (pour que chacun se sente chez soi).
- **Modes** : clair, sombre, système (suit la préférence de l'OS), mémorisés
  dans le navigateur.

## Architecture

```
src/
├── app.css                  # Variables CSS : modes (clair/sombre) et thèmes
├── lib/
│   ├── themes.ts            # Liste des thèmes et modes
│   ├── stores.ts            # Stores persistants (thème, mode, relais)
│   ├── qr.ts                # Bundle public ↔ payload QR (dring:v1:…)
│   ├── storage.ts           # Persistance locale IndexedDB (repli localStorage)
│   ├── transport/
│   │   ├── relay.ts         # Transport WebSocket relais (0x10-0x12)
│   │   ├── noise.ts         # Canal Noise XX piloté par l'hôte (bindings WASM)
│   │   ├── webrtc.ts        # Transport P2P WebRTC (DataChannel direct)
│   │   └── ble.ts           # Transport BLE Web Bluetooth (sans Internet)
│   ├── bridge/
│   │   ├── types.ts         # Contrat du pont UI ↔ moteur
│   │   ├── wasm.ts          # Pont réel vers le moteur WASM (E2EE réel)
│   │   └── demo.ts          # Pont de démonstration (UI seule, sans réseau)
│   └── wasm/                # Sortie de wasm-pack (générée, non versionnée)
└── routes/
    ├── +layout.ts           # SPA statique (ssr = false)
    ├── +layout.svelte
    └── +page.svelte         # Interface : contacts, QR, relais, chat, thèmes
```

## Compiler le moteur WASM

```bash
cargo install wasm-pack
wasm-pack build core/wasm --target web --out-dir ../../clients/web/src/lib/wasm
```

Tant que `src/lib/wasm/` est absent, l'interface démarre en **mode
démonstration** : un contact simulé répond, sans chiffrement ni réseau, pour
développer et tester l'UI.

## Messagerie distante via un relais

Le client parle le protocole relais du core (0x10 Put / 0x11 Fetch /
0x12 Deliver), servi par le backend Go sur `/ws/relay` :

```bash
# Lancer le backend (voir deploy/docker/docker-compose.dev.yml)
cd backend && DRING_ADDR=:3000 go run ./cmd/server
# Dans le client : ws://127.0.0.1:3000/ws/relay puis « Connecter »
```

Le relais ne peut rien lire : les enveloppes sont chiffrées de bout en bout
(Double Ratchet) et l'expéditeur y est scellé (sealed sender). En production,
servez le relais derrière TLS (`wss://`). Le canal Noise XX natif du core
(`core/src/transport/channel.rs`) reste la voie de référence côté Rust.

**Test à deux onglets** : ouvrez deux fenêtres du client (identités
distinctes), générez le QR du bundle de A dans l'onglet B (bouton
« Copier mon bundle » puis collage, ou lecture du QR), connectez les deux au
relais, puis échangez des messages : chiffrement réel, transit réel.

## Échange de bundle par QR code

- **Mon bundle** : QR affiché dans la barre latérale, payload compact en
  hexadécimal, format `dring:v2` (X3DH complet, spéc Signal) :
  identité + clé statique + signature + Signed PreKey + signature SPK +
  One-Time PreKey + identifiant OPK. L'ancien format `dring:v1` reste
  lisible, mais un contact v1 (sans prekeys) ne peut plus établir de
  session : ré-échangez vos bundles après mise à jour.
- **Ajouter un contact** : collage du payload, ou **scan caméra** via
  l'API native `BarcodeDetector` (Chrome, Edge, Android ; Firefox : collage).
- Vérification supplémentaire recommandée : comparer les clés hors bande
  (safety number), comme le recommande la conception.

## P2P WebRTC (connexion directe)

Deux clients peuvent aussi se connecter **directement** : la signalisation
SDP/ICE transite par le serveur d'appels (`/ws/call/:peerID`), jamais le
contenu. Le canal est protégé par DTLS (natif WebRTC) et, si le moteur WASM
est compilé, par un **canal Noise XX mutuellement authentifié** (liaison
Ed25519 <-> clé Noise, anti man-in-the-middle) établi au-dessus du
DataChannel avant tout échange d'enveloppes.

1. Dans les deux clients : même base de signalisation (ex. `ws://127.0.0.1:3000`).
2. Chacun saisit l'identifiant P2P de l'autre (affiché dans le panneau P2P).
3. Le rôle d'offre est déterminé par comparaison des identifiants : aucune
   collision d'offres SDP.
4. Puis échangez des messages : enveloppes E2EE envoyées directement.

Par défaut, le STUN public Google est utilisé pour traverser les NAT ;
retirez-le pour un usage strictement local (LAN) si les métadonnées vous
préoccupent.

## BLE (Web Bluetooth, sans Internet)

Le navigateur parle directement aux appareils Dring en Bluetooth LE
(service GATT `8e6b0001-2a3d-4c5e-8f60-1a2b-3c4d-5e6f`, écriture
`…0002`, notifications `…0003`) : aucune installation, le navigateur
fait central GATT. Le cadrage de tranches est identique au moteur natif
(`core/src/ble.rs`) : en-tête 8 octets (id, total, index), tranches de
`MTU - 3 - 8` octets, réassemblage tolérant au désordre et borné.

Le MTU est négocié : l'appareil publie son MTU ATT préféré sur la
caractéristique `8e6b0004-…` (u16 little-endian) ; sans elle, repli
conservateur à 185 octets. Web Bluetooth exige un navigateur compatible
(Chrome, Edge, Android) et un contexte sécurisé (HTTPS ou localhost) ;
l'appareil est choisi via la boîte de dialogue du navigateur.

## Relais chiffré (Noise XX) et persistance locale

Depuis cette version :

- **Le relais WebSocket est chiffré par Noise XX** (moteur WASM requis) :
  le client présente un pseudonyme éphémère par connexion, le relais vérifie
  la signature Ed25519 (anti-MITM) sans rien apprendre de l'identité réelle,
  puis tout le flux 0x10-0x12 passe chiffré. Le badge affiche `· Noise`.
- **Persistance locale via IndexedDB** (repli localStorage) : clés privées
  du moteur (identité Ed25519 + X25519, jamais transmises au serveur),
  contacts, historique (500 derniers messages). L'identité et les contacts
  survivent au rechargement.

## Épinglage du relais (anti-MITM persistant)

Le relais publie sa clé Noise statique sur `GET /ws/relay/pubkey` quand
`DRING_RELAY_NOISE_SECRET` est défini (sinon clé éphémère par démarrage).
Collez cette clé dans le panneau Relais : à chaque connexion, le client
compare la clé présentée au handshake avec la clé épinglée ; toute
substitution refuse la connexion. Sans épinglage, TLS reste la protection du
transport et le Double Ratchet celui du contenu.

## Synchro multi-appareils chiffrée

Liez vos autres appareils dans le panneau « Mes appareils » (leur bundle,
même mécanisme que les contacts). Chaque appareil lié :

- reçoit une copie chiffrée de vos messages émis et reçus, ré-encryptée
  par le Double Ratchet vers la clé de cet appareil ;
- affiche ces copies dans le bon fil, du bon côté (copie JSON
  `{thread, text, dir}` transportée dans le message chiffré).

Les copies transitent par les mêmes transports (relais, P2P, BLE) que les
messages normaux ; le serveur ne voit rien de lisible.

**Pas de doublon** : chaque copie sortante porte un identifiant et chaque
copie entrante est dédupliquée par son contenu ; une copie déjà vue ou déjà
reçue directement du contact est ignorée, même si plusieurs appareils la
relaient. Cas limite assumé : deux copies entrantes strictement identiques
reçues l'une après l'autre ne comptent que pour une bulle.

## Développement

```bash
cd clients/web
npm install
npm run dev
```

## Build statique (auto-hébergement)

```bash
npm run build    # sortie : build/ (adapter-static, SPA)
```

Le dossier `build/` se sert derrière n'importe quel serveur statique. Pour
l'anonymat, servez-le en onion service Tor (voir `deploy/tor/`).

## Limites actuelles (honnêtes)

- BLE : disponible côté client via Web Bluetooth (Chrome, Edge, Android,
  HTTPS) et côté moteur natif (btleplug) ; à valider sur matériel réel.
  LoRa : encodage protobuf Meshtastic implémenté côté core
  (`core/src/meshtastic.rs`, passerelle TCP longueur-préfixée) ; à tester
  sur matériel réel.
- Le mode démonstration n'utilise **aucun** chiffrement : il sert uniquement
  à l'interface.
- Sur le relais WebSocket, la confidentialité du transport repose sur TLS
  (`wss://`) ; le handshake Noise XX est exposé côté WASM et utilisé sur le
  canal P2P, pas encore devant le relais. Le chiffrement de bout en bout
  reste garanti par le Double Ratchet dans tous les cas.
- Le scan QR nécessite un navigateur avec `BarcodeDetector` ; sinon, copier/
  coller le bundle.
- L'historique est local au navigateur (500 messages) ; la synchro
  multi-appareils recopie les messages en E2EE entre appareils (pas de
  copie centralisée), avec possible doublon si plusieurs appareils
  relaient le même message.

> CI : le bundle `dring:v2` (Signed PreKey + One-Time PreKey) est validé par
> `cargo check --target wasm32-unknown-unknown` (job « Moteur Rust (WASM) »).
