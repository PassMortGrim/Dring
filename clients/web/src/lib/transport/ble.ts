// Transport Web Bluetooth (BLE sans installation) : le navigateur devient
// central GATT et parle directement aux appareils Dring (service
// 8e6b0001-2a3d-4c5e-8f60-1a2b-3c4d-5e6f). Le cadrage de tranches est
// identique au moteur natif (core/src/ble.rs) : en-tete de 8 octets
// (id u32, total u16, index u16, big endian), tranches de mtu - 3 - 8
// octets, reassemblage tolerant au desordre et borne en memoire. Le flux
// transporte des enveloppes E2EE opaques, produites par le moteur WASM.

const DRING_SERVICE = '8e6b0001-2a3d-4c5e-8f60-1a2b-3c4d-5e6f';
const DRING_WRITE = '8e6b0002-2a3d-4c5e-8f60-1a2b-3c4d-5e6f';
const DRING_NOTIFY = '8e6b0003-2a3d-4c5e-8f60-1a2b-3c4d-5e6f';
const DRING_MTU = '8e6b0004-2a3d-4c5e-8f60-1a2b-3c4d-5e6f';

const HEADER_LEN = 8;
const MTU_MIN = 20;
const MTU_CONSERVATIVE = 185;
const MTU_MAX = 517;
const MAX_CHUNKS = 1024;

export type BleStatus = 'unsupported' | 'disconnected' | 'connecting' | 'connected' | 'error';

/** Web Bluetooth : Chrome, Edge, Android ; contexte securise requis. */
export function bleSupported(): boolean {
  return typeof navigator !== 'undefined' && !!(navigator as { bluetooth?: unknown }).bluetooth;
}

/** Negociation MTU, meme logique que core/src/ble.rs negotiated_mtu. */
function negotiatedMtu(advertised: number | null): number {
  if (advertised !== null && advertised >= MTU_MIN) return Math.min(advertised, MTU_MAX);
  return MTU_CONSERVATIVE;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.length % 2 === 0 ? hex : '0' + hex;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

interface PartialMessage {
  total: number;
  parts: Map<number, Uint8Array>;
}

export class BleClient {
  status: BleStatus = 'disconnected';
  mtu = MTU_CONSERVATIVE;
  onStatus: ((s: BleStatus) => void) | null = null;
  onEnvelope: ((hex: string) => void) | null = null;

  private device: any = null;
  private writeChar: any = null;
  private partial = new Map<number, PartialMessage>();
  private nextId = 0;

  private setStatus(s: BleStatus) {
    this.status = s;
    this.onStatus?.(s);
  }

  private onValue = (event: Event) => {
    const value = (event.target as { value?: DataView }).value;
    if (!value) return;
    this.ingest(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
  };

  private onDisconnect = () => this.setStatus('disconnected');

  /** Boite de dialogue du navigateur (geste utilisateur), session GATT. */
  async connect(): Promise<void> {
    const bt = (navigator as { bluetooth?: any }).bluetooth;
    if (!bt) {
      this.setStatus('unsupported');
      throw new Error('Web Bluetooth indisponible dans ce navigateur');
    }
    this.setStatus('connecting');
    try {
      this.device = await bt.requestDevice({
        filters: [{ namePrefix: 'Dring' }],
        optionalServices: [DRING_SERVICE]
      });
      this.device.addEventListener('gattserverdisconnected', this.onDisconnect);
      const server = await this.device.gatt.connect();
      const service = await server.getPrimaryService(DRING_SERVICE);
      this.writeChar = await service.getCharacteristic(DRING_WRITE);
      const notify = await service.getCharacteristic(DRING_NOTIFY);
      await notify.startNotifications();
      notify.addEventListener('characteristicvaluechanged', this.onValue);
      // MTU : l'appareil publie son ATT MTU prefere (u16 little-endian) ;
      // caractéristique absente ou illisible -> repli conservateur.
      let advertised: number | null = null;
      try {
        const mtuChar = await service.getCharacteristic(DRING_MTU);
        const value = await mtuChar.readValue();
        if (value.byteLength >= 2) advertised = value.getUint16(0, true);
      } catch {
        // caractéristique absente : repli conservateur
      }
      this.mtu = negotiatedMtu(advertised);
      this.setStatus('connected');
    } catch (e) {
      this.setStatus('error');
      throw e;
    }
  }

  /** Envoie une enveloppe (hex) fragmentee en tranches GATT. */
  sendEnvelope(hex: string): boolean {
    if (this.status !== 'connected' || !this.writeChar) return false;
    const payload = hexToBytes(hex);
    const id = this.nextId;
    this.nextId = (this.nextId + 1) >>> 0;
    const chunkPayload = Math.max(1, this.mtu - 3 - HEADER_LEN);
    const total = Math.max(1, Math.ceil(payload.length / chunkPayload));
    const writeChar = this.writeChar;
    void (async () => {
      try {
        for (let index = 0; index < total; index++) {
          const start = index * chunkPayload;
          const part = payload.subarray(start, start + chunkPayload);
          const chunk = new Uint8Array(HEADER_LEN + part.length);
          const view = new DataView(chunk.buffer);
          view.setUint32(0, id);
          view.setUint16(4, total);
          view.setUint16(6, index);
          chunk.set(part, HEADER_LEN);
          if (writeChar.properties?.writeWithoutResponse) {
            await writeChar.writeValueWithoutResponse(chunk);
          } else {
            await writeChar.writeValueWithResponse(chunk);
          }
        }
      } catch {
        this.setStatus('error');
      }
    })();
    return true;
  }

  private ingest(data: Uint8Array) {
    if (data.length < HEADER_LEN) return;
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const id = view.getUint32(0);
    const total = view.getUint16(4);
    const index = view.getUint16(6);
    if (total === 0 || total > MAX_CHUNKS || index >= total) return;
    let entry = this.partial.get(id);
    if (!entry || entry.total !== total) {
      entry = { total, parts: new Map() };
      this.partial.set(id, entry);
    }
    entry.parts.set(index, data.slice(HEADER_LEN));
    if (this.partial.size > 8) {
      // Borne memoire : on jette le plus ancien message incomplet.
      const oldest = this.partial.keys().next().value as number | undefined;
      if (oldest !== undefined && oldest !== id) this.partial.delete(oldest);
    }
    if (entry.parts.size !== entry.total) return;
    this.partial.delete(id);
    let length = 0;
    for (let i = 0; i < total; i++) length += entry.parts.get(i)?.length ?? 0;
    const payload = new Uint8Array(length);
    let offset = 0;
    for (let i = 0; i < total; i++) {
      const part = entry.parts.get(i);
      if (!part) return; // trou inattendu : message abandonne
      payload.set(part, offset);
      offset += part.length;
    }
    this.onEnvelope?.(bytesToHex(payload));
  }

  disconnect() {
    try {
      this.device?.gatt?.disconnect();
    } catch {
      // deja deconnecte
    }
    this.device = null;
    this.writeChar = null;
    this.partial.clear();
    this.setStatus('disconnected');
  }
}
