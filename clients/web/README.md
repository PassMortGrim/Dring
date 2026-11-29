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
│   ├── stores.ts            # Stores persistants (thème, mode)
│   ├── bridge/
│   │   ├── types.ts         # Contrat du pont UI ↔ moteur
│   │   ├── wasm.ts          # Pont réel vers le moteur WASM (E2EE réel)
│   │   └── demo.ts          # Pont de démonstration (UI seule, sans réseau)
│   └── wasm/                # Sortie de wasm-pack (générée, non versionnée)
└── routes/
    ├── +layout.ts           # SPA statique (ssr = false)
    ├── +layout.svelte
    └── +page.svelte         # Interface complète : contacts, chat, thèmes
```

## Compiler le moteur WASM

```bash
cargo install wasm-pack
wasm-pack build core/wasm --target web --out-dir ../../clients/web/src/lib/wasm
```

Tant que `src/lib/wasm/` est absent, l'interface démarre en **mode
démonstration** : un contact simulé répond, sans chiffrement ni réseau, pour
développer et tester l'UI.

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

- Les transports (WebSocket vers un relais, WebRTC P2P, BLE) sont les
  prochaines étapes : la démo ne fait aucun réseau.
- Le mode démonstration n'utilise **aucun** chiffrement : il sert uniquement
  à l'interface.
- L'ajout de contact demande le bundle complet (identité, clé X25519,
  signature) : l'échange par QR code ou lien vient ensuite.
