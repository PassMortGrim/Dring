// Canal Noise XX piloté par l'hôte, au-dessus de n'importe quel transport
// message (WebRTC DataChannel ici). Requiert le moteur WASM compilé avec
// les bindings noise_* (core/wasm). La liaison d'identité Ed25519 <-> Noise
// détecte tout man-in-the-middle, comme sur le canal natif Rust.

let wasmMod: any = null;

/** Charge le moteur WASM une seule fois ; null si non compilé. */
export async function loadWasmBindings(): Promise<any | null> {
  if (wasmMod) return wasmMod;
  try {
    const url = new URL('../wasm/dring_wasm.js', import.meta.url).href;
    wasmMod = await import(/* @vite-ignore */ url);
    if (typeof wasmMod?.noise_initiator !== 'function') return null;
    return wasmMod;
  } catch {
    return null;
  }
}

export interface NoiseIdentity {
  identity: string;
  identitySecret: string;
  dhPublic: string;
  dhSecret: string;
}

const IDENTITY_KEY = 'dring-noise-identity';

/** Identité de canal Noise, générée puis persistée dans le navigateur. */
export function loadOrCreateNoiseIdentity(): NoiseIdentity | null {
  if (!wasmMod) return null;
  const saved = localStorage.getItem(IDENTITY_KEY);
  if (saved) {
    try {
      return JSON.parse(saved) as NoiseIdentity;
    } catch {
      // entrée corrompue : régénérée plus bas
    }
  }
  const created = JSON.parse(wasmMod.noise_new_identity()) as NoiseIdentity;
  localStorage.setItem(IDENTITY_KEY, JSON.stringify(created));
  return created;
}

/** Cadres du canal P2P : [kind 1 octet][payload hex]. */
export const MSG_HANDSHAKE = 0x01;
export const MSG_IDENTITY = 0x02;
export const MSG_ENVELOPE = 0x03;

export function frame(kind: number, payloadHex: string): string {
  return kind.toString(16).padStart(2, '0') + payloadHex;
}

export function parseFrame(frameHex: string): { kind: number; payload: string } {
  return { kind: Number.parseInt(frameHex.slice(0, 2), 16), payload: frameHex.slice(2) };
}

/** Canal Noise XX : handshake piloté par l'appelant, puis mode transport. */
export class NoiseChannel {
  private hs: number;
  private session: number | null = null;

  constructor(private wasm: any, public role: 'initiator' | 'responder', private identity: NoiseIdentity) {
    this.hs =
      role === 'initiator'
        ? wasm.noise_initiator(identity.identitySecret, identity.dhSecret)
        : wasm.noise_responder(identity.identitySecret, identity.dhSecret);
  }

  /** Prochain message de handshake à transmettre, ou null s'il faut lire. */
  nextWrite(): string | null {
    return this.wasm.noise_next_write(this.hs);
  }

  /** Consomme un message de handshake ; renvoie la réponse éventuelle. */
  onHandshake(message: string): string | null {
    this.wasm.noise_read(this.hs, message);
    return this.nextWrite();
  }

  get handshakeDone(): boolean {
    return this.wasm.noise_finished(this.hs);
  }

  /** Bascule en mode transport (consomme le handle de handshake). */
  finish(): void {
    this.session = this.wasm.noise_into_session(this.hs);
  }

  get ready(): boolean {
    return this.session !== null;
  }

  /** Charge d'identité chiffrée, à transmettre dans le canal. */
  identityCiphertext(): string {
    if (this.session === null) throw new Error('handshake Noise non terminé');
    const payload = this.wasm.noise_identity_payload(this.session);
    return this.wasm.noise_encrypt(this.session, payload);
  }

  /** Vérifie la charge du pair ; renvoie son identité Ed25519. */
  authenticate(ciphertext: string): string {
    if (this.session === null) throw new Error('handshake Noise non terminé');
    return this.wasm.noise_authenticate(this.session, ciphertext);
  }

  remoteIdentity(): string | null {
    if (this.session === null) return null;
    return this.wasm.noise_remote_identity(this.session);
  }

  encryptHex(plainHex: string): string {
    if (this.session === null) throw new Error('session Noise absente');
    return this.wasm.noise_encrypt(this.session, plainHex);
  }

  decryptHex(ciphertext: string): string {
    if (this.session === null) throw new Error('session Noise absente');
    return this.wasm.noise_decrypt(this.session, ciphertext);
  }
}
