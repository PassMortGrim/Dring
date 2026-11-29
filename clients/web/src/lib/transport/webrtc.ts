// Transport P2P WebRTC : DataChannel direct entre deux navigateurs.
//
// Signalisation SDP/ICE via le serveur d'appels Dring (/ws/call/:peerID) ;
// le média ne transite JAMAIS par le serveur. Le canal est protégé par
// DTLS (natif WebRTC) et, si le moteur WASM est compilé, par un canal
// Noise XX mutuellement authentifié (liaison Ed25519) au-dessus duquel
// passent les enveloppes E2EE déjà ratchetées.
//
// Rôle déterminé par comparaison des identifiants de pair (pas de collision
// d'offres SDP) : le plus petit identifiant crée l'offre.

import {
  MSG_ENVELOPE,
  MSG_HANDSHAKE,
  MSG_IDENTITY,
  NoiseChannel,
  frame,
  loadOrCreateNoiseIdentity,
  loadWasmBindings,
  parseFrame
} from './noise';

export type P2pStatus = 'disconnected' | 'connecting' | 'connected' | 'error';

const DEFAULT_ICE = [{ urls: 'stun:stun.l.google.com:19302' }];

export class P2PClient {
  private ws: WebSocket | null = null;
  private pc: RTCPeerConnection | null = null;
  private channel: RTCDataChannel | null = null;
  private noise: NoiseChannel | null = null;
  private noisePhase: 'off' | 'handshake' | 'identity' | 'ready' = 'off';
  private isInitiator = false;
  private myPeerId = '';
  private remotePeerId = '';
  private statusValue: P2pStatus = 'disconnected';

  onStatus?: (status: P2pStatus) => void;
  /** Enveloppe (hex) déchiffrée et prête pour engine.receive. */
  onEnvelope?: (envelopeHex: string) => void;

  get status(): P2pStatus {
    return this.statusValue;
  }

  /** true si le canal Noise mutuellement authentifié est établi. */
  get noiseActive(): boolean {
    return this.noisePhase === 'ready';
  }

  /** true si des enveloppes peuvent être envoyées maintenant. */
  get canSend(): boolean {
    return this.channel?.readyState === 'open';
  }

  private setStatus(status: P2pStatus) {
    this.statusValue = status;
    this.onStatus?.(status);
  }

  async connect(signalBase: string, myPeerId: string, remotePeerId: string): Promise<void> {
    this.disconnect();
    this.setStatus('connecting');
    this.myPeerId = myPeerId;
    this.remotePeerId = remotePeerId;
    this.isInitiator = myPeerId < remotePeerId;

    const ws = new WebSocket(signalBase.replace(/\/+$/, '') + '/ws/call/' + encodeURIComponent(myPeerId));
    this.ws = ws;
    await new Promise<void>((resolve, reject) => {
      ws.onopen = () => resolve();
      ws.onerror = () => {
        this.setStatus('error');
        reject(new Error('serveur de signalisation injoignable'));
      };
    });

    const pc = new RTCPeerConnection({ iceServers: DEFAULT_ICE });
    this.pc = pc;

    if (this.isInitiator) {
      this.channel = pc.createDataChannel('dring', { ordered: true });
      this.wireChannel();
    } else {
      pc.ondatachannel = (ev) => {
        this.channel = ev.channel;
        this.wireChannel();
      };
    }
    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        this.signal({ to: remotePeerId, type: 'ice', candidate: ev.candidate.toJSON() });
      }
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed') this.setStatus('error');
    };

    if (this.isInitiator) {
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      this.signal({ to: remotePeerId, type: 'offer', sdp: pc.localDescription!.sdp });
    }

    ws.onmessage = (ev) => {
      void this.onSignalMessage(ev.data as string);
    };
    ws.onclose = () => {
      if (this.statusValue === 'connected' || this.statusValue === 'connecting') {
        this.setStatus('disconnected');
      }
    };
  }

  disconnect() {
    if (this.ws) {
      this.ws.onclose = null;
      this.ws.close();
      this.ws = null;
    }
    if (this.pc) {
      this.pc.close();
      this.pc = null;
    }
    this.channel = null;
    this.noise = null;
    this.noisePhase = 'off';
    this.setStatus('disconnected');
  }

  /** Envoie une enveloppe (hex) ; false si le canal est fermé. */
  sendEnvelope(envelopeHex: string): boolean {
    if (!this.canSend) return false;
    const payload = this.noisePhase === 'ready' ? this.noise!.encryptHex(envelopeHex) : envelopeHex;
    this.channel!.send(frame(MSG_ENVELOPE, payload));
    return true;
  }

  private signal(message: Record<string, unknown>) {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(message));
    }
  }

  private async onSignalMessage(raw: string) {
    let msg: any;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    const pc = this.pc;
    if (!pc) return;
    try {
      if (msg.type === 'offer') {
        await pc.setRemoteDescription(new RTCSessionDescription({ type: 'offer', sdp: msg.sdp }));
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        this.signal({ to: this.remotePeerId, type: 'answer', sdp: pc.localDescription!.sdp });
      } else if (msg.type === 'answer') {
        if (pc.signalingState !== 'stable') {
          await pc.setRemoteDescription(new RTCSessionDescription({ type: 'answer', sdp: msg.sdp }));
        }
      } else if (msg.type === 'ice' && msg.candidate) {
        await pc.addIceCandidate(new RTCIceCandidate(msg.candidate));
      }
    } catch {
      // négociation déjà à jour ou candidat tardif : sans conséquence
    }
  }

  private wireChannel() {
    const channel = this.channel;
    if (!channel) return;
    channel.onopen = () => {
      this.startNoiseHandshake();
      this.setStatus('connected');
    };
    channel.onmessage = (ev) => {
      const data = typeof ev.data === 'string' ? ev.data : new TextDecoder().decode(ev.data as ArrayBuffer);
      this.onChannelFrame(data);
    };
    channel.onclose = () => this.setStatus('disconnected');
  }

  /** Démarre le handshake Noise si le moteur WASM est disponible. */
  private startNoiseHandshake() {
    void loadWasmBindings().then((wasm) => {
      if (!wasm) return; // DTLS seul ; les enveloppes restent E2EE
      const identity = loadOrCreateNoiseIdentity();
      if (!identity) return;
      this.noise = new NoiseChannel(wasm, this.isInitiator ? 'initiator' : 'responder', identity);
      this.noisePhase = 'handshake';
      if (this.isInitiator) {
        const first = this.noise.nextWrite();
        if (first) this.channel?.send(frame(MSG_HANDSHAKE, first));
      }
    });
  }

  private onChannelFrame(raw: string) {
    const { kind, payload } = parseFrame(raw);
    if ((kind === MSG_HANDSHAKE || kind === MSG_IDENTITY) && this.noise && !this.noise.ready) {
      this.handleNoiseFrame(kind, payload);
      return;
    }
    if (kind === MSG_ENVELOPE) {
      const envelopeHex = this.noisePhase === 'ready' ? this.noise!.decryptHex(payload) : payload;
      this.onEnvelope?.(envelopeHex);
    }
  }

  /** Machine à états du handshake Noise et de la liaison d'identité. */
  private handleNoiseFrame(kind: number, payload: string) {
    const noise = this.noise;
    if (!noise) return;
    try {
      if (kind === MSG_HANDSHAKE) {
        const reply = noise.onHandshake(payload);
        if (reply) this.channel?.send(frame(MSG_HANDSHAKE, reply));
        if (noise.handshakeDone && !noise.ready) {
          noise.finish();
          this.noisePhase = 'identity';
          // L'initiateur envoie sa charge d'identité en premier.
          if (this.isInitiator) {
            this.channel?.send(frame(MSG_IDENTITY, noise.identityCiphertext()));
          }
        }
      } else if (kind === MSG_IDENTITY && this.noisePhase === 'identity') {
        noise.authenticate(payload);
        if (!this.isInitiator) {
          this.channel?.send(frame(MSG_IDENTITY, noise.identityCiphertext()));
        }
        this.noisePhase = 'ready';
        this.setStatus('connected');
      }
    } catch {
      // Handshake invalide : canal DTLS seul, enveloppes toujours E2EE.
      this.noise = null;
      this.noisePhase = 'off';
    }
  }
}
