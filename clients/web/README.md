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
│   ├── transport/
│   │   └── relay.ts         # Transport WebSocket relais (0x10-0x12)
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

- **Mon bundle** : QR affiché dans la barre latérale, payload compact
  `dring:v1:<identité 32o><clé X25519 32o><signature 64o>` en hexadécimal.
- **Ajouter un contact** : collage du payload, ou **scan caméra** via
  l'API native `BarcodeDetector` (Chrome, Edge, Android ; Firefox : collage).
- Vérification supplémentaire recommandée : comparer les clés hors bande
  (safety number), comme le recommande la conception.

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

- Le transport WebRTC P2P, BLE et LoRa restent à brancher ; le client
  passe aujourd'hui par le relais WebSocket (store-and-forward).
- Le mode démonstration n'utilise **aucun** chiffrement : il sert uniquement
  à l'interface.
- Le canal Noise XX n'est pas encore exposé côté WASM : sur WebSocket, la
  confidentialité du transport repose sur TLS (`wss://`) ; le chiffrement
  de bout en bout reste garanti par le Double Ratchet.
- Le scan QR nécessite un navigateur avec `BarcodeDetector` ; sinon, copier/
  coller le bundle.
