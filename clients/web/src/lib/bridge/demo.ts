// Pont de démonstration : simule un contact pour développer et tester
// l'interface sans compiler le moteur WASM. AUCUN chiffrement ici : les
// messages restent dans le navigateur et ne sortent jamais.

import type { DringBridge, EngineHandle, PendingMessage } from './types';

interface DemoState {
  identity: string;
  bot: string;
  messages: PendingMessage[];
  nextId: number;
}

const REPLIES = [
  'Message bien reçu (mode démonstration, sans chiffrement réel).',
  'Compilez le moteur pour du E2EE réel : wasm-pack build core/wasm --target web.',
  "Dring : décentralisé, chiffré de bout en bout, sans Internet. Ici, seule l'interface est simulée.",
  'Bienvenue ! Rien ne quitte votre navigateur en mode démonstration.'
];

export function createDemoBridge(): DringBridge {
  const engines = new Map<number, DemoState>();
  let nextHandle = 1;

  const randomHex = (n: number) =>
    Array.from({ length: n }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0')).join('');

  return {
    kind: 'demo',

    createEngine(): EngineHandle {
      const id = nextHandle++;
      engines.set(id, { identity: randomHex(32), bot: randomHex(32), messages: [], nextId: 1 });
      return { id };
    },

    myIdentity(handle) {
      return engines.get(handle.id)?.identity ?? '';
    },

    myBundle(handle) {
      return {
        identity: this.myIdentity(handle),
        dhStatic: randomHex(32),
        signature: randomHex(64),
        signedPrekey: randomHex(32),
        signedPrekeySignature: randomHex(64),
        oneTimePrekey: randomHex(32),
        oneTimePrekeyId: '1'
      };
    },

    botIdentity(handle) {
      return engines.get(handle.id)?.bot ?? '';
    },

    addContact() {
      // Démo : tout bundle est accepté.
    },

    send(handle, peer, text) {
      const state = engines.get(handle.id);
      if (!state) return '';
      // Le message envoyé apparaît côté émetteur.
      state.messages.push({ id: state.nextId++, sender: state.identity, text });
      if (peer === state.bot) {
        const reply = REPLIES[state.nextId % REPLIES.length];
        setTimeout(() => {
          state.messages.push({ id: state.nextId++, sender: state.bot, text: reply });
        }, 700);
      }
      return 'demo-' + state.nextId;
    },

    receive() {
      // Démo : pas de transport.
    },

    pending(handle) {
      return (engines.get(handle.id)?.messages ?? []).slice();
    },

    acknowledge(handle, id) {
      const state = engines.get(handle.id);
      if (state) state.messages = state.messages.filter((m) => m.id !== id);
    },

    due() {
      return [];
    },

    markSent() {},

    markFailed() {},

    hasSession(handle, peer) {
      // Démo : le contact simulé répond, la session est toujours là.
      void handle;
      void peer;
      return true;
    },

    safetyNumber(handle, peer) {
      // Démo : empreinte factice mais au format réel (6 groupes de 5 chiffres),
      // déterministe pour un même pair.
      const state = engines.get(handle.id);
      let h = 7;
      const seed = (state?.identity ?? '') + peer;
      for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) % 2147483647;
      const groups: string[] = [];
      for (let g = 0; g < 6; g++) {
        h = (h * 48271) % 2147483647;
        groups.push(String(h % 100000).padStart(5, '0'));
      }
      return groups.join(' ');
    },

    engineSecrets() {
      return null; // démo : pas de clés à persister
    }
  };
}
