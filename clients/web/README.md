# Client Web (SvelteKit + TypeScript)

Squelette du client web Dring. Implémentation planifiée :

- **SvelteKit + TypeScript** (Vite), aucune dépendance Meta/React.
- **Crypto** : moteur Rust compilé en WASM (`dring-core`) pour les
  identités et le ratchet, WebCrypto natif en secours.
- **Stockage local** : IndexedDB chiffré (clé dérivée du PIN via PBKDF2).
- **Transports** : WebSocket (serveur), Web Push VAPID auto-hébergé.
- **Appels** : API WebRTC native du navigateur.

## Développement (une fois le code en place)

```bash
cd clients/web
npm install
npm run dev
```

Statut : squelette. Voir la feuille de route du README (MVP mois 1-4).
