// Transport WebSocket vers un relais Dring, chiffré par Noise XX.
//
// Un message binaire WebSocket = un message du protocole, identique à
// core/src/relay.rs côté serveur Go :
//   - mode clair (repli, historique) : 0x10/0x11 directs ;
//   - mode Noise : premier message [0x20][msg1], puis trames de handshake
//     nues, puis trames chiffrées dont la première charge déchiffrée est la
//     liaison d'identité. Le client présente un pseudonyme éphémère (une
//     identité par connexion) : le relais vérifie la signature anti-MITM
//     sans rien apprendre de l'identité réelle (sealed sender préservé).
//   - Le contenu est de toute façon chiffré de bout en bout (Double
//     Ratchet) : Noise protège ici les métadonnées de protocole et le flux.

import { loadWasmBindings } from './noise';

const RELAY_PUT = 0x10;
const RELAY_FETCH = 0x11;
const RELAY_DELIVER = 0x12;
const FRAME_NOISE = 0x20;

// Annuaire public de bundles : dépôt (0x13) et lecture (0x14), réponse 0x15.
const BUNDLE_PUT = 0x13;
const BUNDLE_GET = 0x14;
const BUNDLE_FRAME = 0x15;

export type RelayStatus = 'disconnected' | 'connecting' | 'connected' | 'error';

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0) throw new Error('hexadécimal de longueur impaire');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error('hexadécimal invalide');
    out[i] = byte;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Identifiant d'enveloppe (u64 big-endian, 8 premiers octets). */
export function envelopeIdFromHex(envelopeHex: string): number {
  return Number(BigInt('0x' + envelopeHex.slice(0, 16)));
}

interface PendingRequest {
  resolve: (data: Uint8Array) => void;
  reject: (e: Error) => void;
}

export class RelayClient {
  private ws: WebSocket | null = null;
  private pending: PendingRequest | null = null;
  private statusValue: RelayStatus = 'disconnected';
  private noiseSession: number | null = null;
  private noiseWasm: any = null;

  /** Callback de changement d'état (branché par l'interface). */
  onStatus?: (status: RelayStatus) => void;

  /** Clé statique X25519 épinglée du relais (hex 64), optionnelle. */
  private pinnedKey: string;

  constructor(public url: string, pinnedKey = '') {
    this.pinnedKey = pinnedKey.trim();
  }

  get status(): RelayStatus {
    return this.statusValue;
  }

  /** true si le canal vers le relais est chiffré par Noise XX. */
  get encrypted(): boolean {
    return this.noiseSession !== null;
  }

  /** true si la clé du relais correspond à la clé épinglée. */
  get pinnedVerified(): boolean {
    return this.noiseSession !== null && this.pinnedKey.length > 0;
  }

  private setStatus(status: RelayStatus) {
    this.statusValue = status;
    this.onStatus?.(status);
  }

  async connect(): Promise<void> {
    this.setStatus('connecting');
    const ws = new WebSocket(this.url);
    ws.binaryType = 'arraybuffer';
    this.ws = ws;
    await new Promise<void>((resolve, reject) => {
      ws.onopen = () => resolve();
      ws.onerror = () => {
        this.setStatus('error');
        reject(new Error('connexion au relais impossible'));
      };
    });
    ws.onclose = () => {
      if (this.statusValue !== 'error') this.setStatus('disconnected');
    };
    ws.onmessage = (ev: MessageEvent) => {
      const data = new Uint8Array(ev.data as ArrayBuffer);
      const waiter = this.pending;
      this.pending = null;
      waiter?.resolve(data);
    };

    // Handshake Noise XX si le moteur WASM est compilé ; sinon TLS seul.
    const wasmAvailable = (await loadWasmBindings()) !== null;
    if (!wasmAvailable && this.pinnedKey) {
      throw new Error('épinglage exigé mais moteur WASM non compilé');
    }
    try {
      const wasm = await loadWasmBindings();
      if (wasm) await this.noiseHandshake(wasm);
    } catch (e) {
      this.noiseSession = null;
      this.noiseWasm = null;
      // Clé épinglée : aucun repli en clair, la connexion est refusée.
      if (this.pinnedKey) throw e;
    }
    this.setStatus('connected');
  }

  disconnect() {
    if (this.ws) {
      this.ws.onclose = null;
      this.ws.close();
      this.ws = null;
    }
    const waiter = this.pending;
    this.pending = null;
    waiter?.reject(new Error('relais déconnecté'));
    this.noiseSession = null;
    this.noiseWasm = null;
    this.setStatus('disconnected');
  }

  private get isOpen(): boolean {
    return this.ws?.readyState === WebSocket.OPEN;
  }

  /** Lit la prochaine trame (handshake ou réponse). */
  private readRaw(timeoutMs = 5000): Promise<Uint8Array> {
    return new Promise((resolve, reject) => {
      this.pending = { resolve, reject };
      setTimeout(() => {
        if (this.pending) {
          this.pending = null;
          reject(new Error('relais sans réponse'));
        }
      }, timeoutMs);
    });
  }

  /**
   * Handshake Noise XX côté initiateur : msg1 (e) -> msg2 (e,ee,s,es) ->
   * msg3 (s,se) -> session -> charge d'identité chiffrée.
   */
  private async noiseHandshake(wasm: any) {
    const identity = JSON.parse(wasm.noise_new_identity()) as {
      identitySecret: string;
      dhSecret: string;
    };
    const hs = wasm.noise_initiator(identity.identitySecret, identity.dhSecret);
    const msg1: string | null = wasm.noise_next_write(hs);
    if (msg1) this.ws!.send(hexToBytes(FRAME_NOISE.toString(16).padStart(2, '0') + msg1));
    const msg2 = await this.readRaw();
    wasm.noise_read(hs, bytesToHex(msg2));
    const msg3: string | null = wasm.noise_next_write(hs);
    if (msg3) this.ws!.send(hexToBytes(msg3));
    this.noiseSession = wasm.noise_into_session(hs);
    this.noiseWasm = wasm;
    // Épinglage : la clé statique du relais doit correspondre exactement.
    if (this.pinnedKey) {
      const remote = wasm.noise_remote_static(this.noiseSession).toLowerCase();
      if (remote !== this.pinnedKey.toLowerCase()) {
        this.noiseSession = null;
        this.noiseWasm = null;
        throw new Error('clé du relais différente de celle épinglée (MITM ?)');
      }
    }
    // Liaison d'identité : le relais vérifie la signature avant le protocole.
    const payload = wasm.noise_identity_payload(this.noiseSession);
    const ciphertext = wasm.noise_encrypt(this.noiseSession, payload);
    this.ws!.send(hexToBytes(ciphertext));
  }

  /** Échange requête/réponse, chiffré si le canal Noise est établi. */
  private async exchange(msg: Uint8Array): Promise<Uint8Array> {
    if (!this.isOpen || !this.ws) throw new Error('relais déconnecté');
    if (this.pending) throw new Error('requête relais déjà en cours');
    let frame = msg;
    if (this.noiseSession !== null && this.noiseWasm) {
      frame = hexToBytes(this.noiseWasm.noise_encrypt(this.noiseSession, bytesToHex(msg)));
    }
    this.ws.send(frame);
    const resp = await this.readRaw();
    if (this.noiseSession !== null && this.noiseWasm) {
      return hexToBytes(this.noiseWasm.noise_decrypt(this.noiseSession, bytesToHex(resp)));
    }
    return resp;
  }

  /** Dépose une enveloppe (hex) ; true si le relais l'accepte. */
  async put(envelopeHex: string): Promise<boolean> {
    const envelope = hexToBytes(envelopeHex);
    const msg = new Uint8Array(5 + envelope.length);
    msg[0] = RELAY_PUT;
    new DataView(msg.buffer).setUint32(1, envelope.length, false);
    msg.set(envelope, 5);
    const ack = await this.exchange(msg);
    return ack.length === 1 && ack[0] === 1;
  }

  /** Récupère les enveloppes en attente pour une identité (hex 64). */
  async fetch(identityHex: string): Promise<string[]> {
    const identity = hexToBytes(identityHex);
    if (identity.length !== 32) throw new Error('identité : 32 octets attendus');
    const msg = new Uint8Array(33);
    msg[0] = RELAY_FETCH;
    msg.set(identity, 1);
    const resp = await this.exchange(msg);
    if (resp.length < 5 || resp[0] !== RELAY_DELIVER) throw new Error('réponse relais invalide');
    const view = new DataView(resp.buffer, resp.byteOffset, resp.byteLength);
    const count = view.getUint32(1, false);
    let offset = 5;
    const envelopes: string[] = [];
    for (let i = 0; i < count; i++) {
      if (resp.length < offset + 4) throw new Error('réponse relais tronquée');
      const len = view.getUint32(offset, false);
      offset += 4;
      if (resp.length < offset + len) throw new Error('réponse relais tronquée');
      envelopes.push(bytesToHex(resp.subarray(offset, offset + len)));
      offset += len;
    }
    return envelopes;
  }

  /** Dépose notre bundle dans l'annuaire du relais (échange de contacts
   * sans copier-coller) ; true si le relais l'accepte. */
  async putBundle(identityHex: string, bundleJson: string): Promise<boolean> {
    const identity = hexToBytes(identityHex);
    if (identity.length !== 32) throw new Error('identité : 32 octets attendus');
    const bundle = new TextEncoder().encode(bundleJson);
    const msg = new Uint8Array(1 + 32 + 4 + bundle.length);
    msg[0] = BUNDLE_PUT;
    msg.set(identity, 1);
    new DataView(msg.buffer).setUint32(33, bundle.length, false);
    msg.set(bundle, 37);
    const ack = await this.exchange(msg);
    return ack.length === 1 && ack[0] === 1;
  }

  /** Récupère le bundle d'une identité depuis l'annuaire (JSON, ou
   * chaîne vide si le relais n'en connaît pas). */
  async getBundle(identityHex: string): Promise<string> {
    const identity = hexToBytes(identityHex);
    if (identity.length !== 32) throw new Error('identité : 32 octets attendus');
    const msg = new Uint8Array(33);
    msg[0] = BUNDLE_GET;
    msg.set(identity, 1);
    const resp = await this.exchange(msg);
    if (resp.length < 5 || resp[0] !== BUNDLE_FRAME) throw new Error('réponse annuaire invalide');
    const len = new DataView(resp.buffer, resp.byteOffset, resp.byteLength).getUint32(1, false);
    if (len === 0) return '';
    if (resp.length < 5 + len) throw new Error('réponse annuaire tronquée');
    return new TextDecoder().decode(resp.subarray(5, 5 + len));
  }
}
