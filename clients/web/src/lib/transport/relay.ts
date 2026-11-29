// Transport WebSocket vers un relais Dring (protocole 0x10-0x12).
//
// Un message binaire WebSocket = un message du protocole, identique à
// core/src/relay.rs :
//   0x10 Put   : [0x10][len u32 BE][enveloppe]   -> ack [0x01|0x00]
//   0x11 Fetch : [0x11][identité 32]             -> [0x12][count u32]([len u32][enveloppe])*
//
// Le relais ne peut rien lire : enveloppes chiffrées de bout en bout,
// expéditeur scellé (sealed sender).

const RELAY_PUT = 0x10;
const RELAY_FETCH = 0x11;
const RELAY_DELIVER = 0x12;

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

  /** Callback de changement d'état (branché par l'interface). */
  onStatus?: (status: RelayStatus) => void;

  constructor(public url: string) {}

  get status(): RelayStatus {
    return this.statusValue;
  }

  private setStatus(status: RelayStatus) {
    this.statusValue = status;
    this.onStatus?.(status);
  }

  connect(): Promise<void> {
    return new Promise((resolve, reject) => {
      this.setStatus('connecting');
      const ws = new WebSocket(this.url);
      ws.binaryType = 'arraybuffer';
      this.ws = ws;
      ws.onopen = () => {
        this.setStatus('connected');
        resolve();
      };
      ws.onerror = () => {
        this.setStatus('error');
        reject(new Error('connexion au relais impossible'));
      };
      ws.onclose = () => {
        if (this.statusValue !== 'error') this.setStatus('disconnected');
      };
      ws.onmessage = (ev: MessageEvent) => {
        const data = new Uint8Array(ev.data as ArrayBuffer);
        const waiter = this.pending;
        this.pending = null;
        waiter?.resolve(data);
      };
    });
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
    this.setStatus('disconnected');
  }

  private get isOpen(): boolean {
    return this.ws?.readyState === WebSocket.OPEN;
  }

  /** Requête/réponse : un message à la fois (le protocole est strictement aller-retour). */
  private async request(msg: Uint8Array, timeoutMs = 5000): Promise<Uint8Array> {
    if (!this.isOpen || !this.ws) throw new Error('relais déconnecté');
    if (this.pending) throw new Error('requête relais déjà en cours');
    const response = new Promise<Uint8Array>((resolve, reject) => {
      this.pending = { resolve, reject };
      setTimeout(() => {
        if (this.pending) {
          this.pending = null;
          reject(new Error('relais sans réponse'));
        }
      }, timeoutMs);
    });
    this.ws.send(msg);
    return response;
  }

  /** Dépose une enveloppe (hex) ; true si le relais l'accepte. */
  async put(envelopeHex: string): Promise<boolean> {
    const envelope = hexToBytes(envelopeHex);
    const msg = new Uint8Array(5 + envelope.length);
    msg[0] = RELAY_PUT;
    new DataView(msg.buffer).setUint32(1, envelope.length, false);
    msg.set(envelope, 5);
    const ack = await this.request(msg);
    return ack.length === 1 && ack[0] === 1;
  }

  /** Récupère les enveloppes en attente pour une identité (hex 64). */
  async fetch(identityHex: string): Promise<string[]> {
    const identity = hexToBytes(identityHex);
    if (identity.length !== 32) throw new Error('identité : 32 octets attendus');
    const msg = new Uint8Array(33);
    msg[0] = RELAY_FETCH;
    msg.set(identity, 1);
    const resp = await this.request(msg);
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
}
