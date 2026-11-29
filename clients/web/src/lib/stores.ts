import { writable } from 'svelte/store';
import type { Mode, Theme } from './themes';

// Petit store persistant (localStorage), sûr en SPA.
function persisted<T extends string>(key: string, initial: T) {
  const saved = typeof localStorage !== 'undefined' ? localStorage.getItem(key) : null;
  const store = writable<T>((saved as T) ?? initial);
  store.subscribe((value) => {
    if (typeof localStorage !== 'undefined') localStorage.setItem(key, value);
  });
  return store;
}

export const theme = persisted<Theme>('dring-theme', 'dring');
export const mode = persisted<Mode>('dring-mode', 'system');
// Adresse du relais store-and-forward (protocole 0x10-0x12). wss:// en production.
export const relayUrl = persisted<string>('dring-relay-url', 'ws://127.0.0.1:3000/ws/relay');
// Clé statique X25519 épinglée du relais (hex 64, optionnel) : anti-MITM
// persistant. Récupérable sur GET /ws/relay/pubkey du relais.
export const relayPubkey = persisted<string>('dring-relay-pubkey', '');
// Signalisation WebRTC : base du serveur d'appels (/ws/call/:peerID).
export const signalBase = persisted<string>('dring-signal-base', 'ws://127.0.0.1:3000');
// Identifiants de pair P2P (rôle d'offre déterminé par comparaison).
export const peerId = persisted<string>('dring-peer-id', '');
export const remotePeerId = persisted<string>('dring-remote-peer-id', '');

/** Applique le mode au document : clair, sombre, ou suit le système. */
export function applyMode(m: Mode) {
  const dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.mode = m === 'system' ? (dark ? 'dark' : 'light') : m;
}
