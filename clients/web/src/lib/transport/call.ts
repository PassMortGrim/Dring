// Appels audio/vidéo WebRTC : média direct entre navigateurs.
//
// Réutilise la même signalisation que le P2P (/ws/call/:peerID) sur un canal
// dédié "<peerID>-call" : le hub ferme l'ancienne connexion au même
// identifiant, il ne faut donc pas partager la connexion du DataChannel P2P.
// Le média (audio/vidéo) ne transite JAMAIS par le serveur : le chiffrement
// DTLS-SRTP est natif au WebRTC, de bout en bout entre les deux navigateurs.
//
// Machine à états :
//   off -> outgoing (appelant) -> active -> off
//   off -> ringing  (appelé)   -> active -> off
// Les messages de ringing (call-invite/accept/reject/end) précèdent la
// négociation SDP standard (offer/answer/ice). Le serveur relaie les messages
// tels quels : chaque message embarque son émetteur ("from") car le hub
// n'ajoute aucun champ (aucune métadonnée journalisée).

export type CallStatus = 'off' | 'outgoing' | 'ringing' | 'active';

/** Média demandé pour l'appel. */
export interface CallMedia {
  audio: boolean;
  video: boolean;
}

const DEFAULT_ICE = [{ urls: 'stun:stun.l.google.com:19302' }];

/** Suffixe du canal de signalisation dédié aux appels. */
const CALL_SUFFIX = '-call';

export class CallClient {
  private ws: WebSocket | null = null;
  private pc: RTCPeerConnection | null = null;
  private myPeerId = '';
  private peer = '';
  private state: CallStatus = 'off';
  private media: CallMedia = { audio: true, video: false };
  private localStream: MediaStream | null = null;
  private muted = false;
  private cameraOff = false;

  onStatus?: (status: CallStatus) => void;
  /** Appel entrant : identifiant du pair (sans suffixe) et média demandé. */
  onIncoming?: (from: string, media: CallMedia) => void;
  onRemoteStream?: (stream: MediaStream) => void;
  onLocalStream?: (stream: MediaStream) => void;
  /** Appel terminé/refusé/échoué ; vide si simple déconnexion. */
  onEnded?: (info: string) => void;

  get status(): CallStatus {
    return this.state;
  }

  private setStatus(status: CallStatus) {
    this.state = status;
    this.onStatus?.(status);
  }

  /** Connexion (ou reconnexion) au canal de signalisation dédié. */
  async connect(signalBase: string, myPeerId: string): Promise<void> {
    this.disconnect();
    this.myPeerId = myPeerId;
    const ws = new WebSocket(
      signalBase.replace(/\/+$/, '') + '/ws/call/' + encodeURIComponent(myPeerId + CALL_SUFFIX)
    );
    this.ws = ws;
    await new Promise<void>((resolve, reject) => {
      ws.onopen = () => resolve();
      ws.onerror = () => reject(new Error('serveur de signalisation injoignable'));
    });
    ws.onmessage = (ev) => {
      void this.onSignalMessage(ev.data as string);
    };
    ws.onclose = () => {
      if (this.state !== 'off') this.cleanup('interrompu (signalisation perdue)');
    };
  }

  /** Connecte si nécessaire (idempotent). */
  async ensureConnected(signalBase: string, myPeerId: string): Promise<void> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return;
    await this.connect(signalBase, myPeerId);
  }

  disconnect() {
    this.cleanup('');
    if (this.ws) {
      this.ws.onclose = null;
      this.ws.onmessage = null;
      this.ws.close();
      this.ws = null;
    }
  }

  /** Démarre un appel sortant (le média est acquis à l'acceptation). */
  async call(peer: string, media: CallMedia): Promise<void> {
    if (this.state !== 'off') throw new Error('un appel est déjà en cours');
    if (!peer) throw new Error('identifiant du pair manquant');
    this.peer = peer;
    this.media = media;
    this.setStatus('outgoing');
    this.signal(peer, { type: 'call-invite', media });
  }

  /** Accepte l'appel entrant : acquisition du média puis call-accept. */
  async accept(): Promise<void> {
    if (this.state !== 'ringing' || !this.peer) return;
    try {
      await this.ensureMedia();
    } catch (e) {
      const peer = this.peer;
      this.cleanup('média indisponible (' + (e as Error).message + ')');
      this.signal(peer, { type: 'call-reject' });
      return;
    }
    this.setStatus('active');
    this.signal(this.peer, { type: 'call-accept' });
  }

  reject() {
    if (this.state !== 'ringing') return;
    const peer = this.peer;
    this.cleanup('refusé');
    this.signal(peer, { type: 'call-reject' });
  }

  hangup() {
    if (this.state === 'off') return;
    const peer = this.peer;
    this.cleanup('terminé');
    if (peer) this.signal(peer, { type: 'call-end' });
  }

  /** Coupe/active le micro ; renvoie true si le micro est coupé. */
  toggleMute(): boolean {
    this.muted = !this.muted;
    const track = this.localStream?.getAudioTracks()[0];
    if (track) track.enabled = !this.muted;
    return this.muted;
  }

  /** Coupe/active la caméra ; renvoie true si la caméra est coupée. */
  toggleCamera(): boolean {
    this.cameraOff = !this.cameraOff;
    const track = this.localStream?.getVideoTracks()[0];
    if (track) track.enabled = !this.cameraOff;
    return this.cameraOff;
  }

  private signal(peer: string, extra: Record<string, unknown>) {
    if (this.ws?.readyState !== WebSocket.OPEN) return;
    this.ws.send(
      JSON.stringify({
        to: peer + CALL_SUFFIX,
        from: this.myPeerId + CALL_SUFFIX,
        ...extra
      })
    );
  }

  /** Acquiert le média local et crée la RTCPeerConnection (idempotent). */
  private async ensureMedia(): Promise<RTCPeerConnection> {
    if (this.pc) return this.pc;
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: this.media.audio,
      video: this.media.video
    });
    this.localStream = stream;
    this.onLocalStream?.(stream);
    const pc = new RTCPeerConnection({ iceServers: DEFAULT_ICE });
    this.pc = pc;
    for (const track of stream.getTracks()) pc.addTrack(track, stream);
    pc.ontrack = (ev) => {
      const remote = ev.streams[0];
      if (remote) this.onRemoteStream?.(remote);
    };
    pc.onicecandidate = (ev) => {
      if (ev.candidate && this.peer) {
        this.signal(this.peer, { type: 'ice', candidate: ev.candidate.toJSON() });
      }
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed') {
        this.cleanup('échec de la connexion média');
      }
    };
    return pc;
  }

  /** Côté appelant : média acquis puis offre SDP. */
  private async onAccepted(): Promise<void> {
    const pc = await this.ensureMedia();
    this.setStatus('active');
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    this.signal(this.peer, { type: 'offer', sdp: pc.localDescription!.sdp });
  }

  private async onSignalMessage(raw: string) {
    let msg: any;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    const type = msg.type as string | undefined;
    if (!type) return;

    if (type === 'call-invite') {
      if (this.state !== 'off') {
        // Occupé : refus implicite, pas de file d'attente en v1.
        const from = peerOf(msg.from);
        if (from) this.signal(from, { type: 'call-reject' });
        return;
      }
      const from = peerOf(msg.from);
      if (!from) return;
      this.peer = from;
      this.media = {
        audio: !!msg.media?.audio,
        video: !!msg.media?.video
      };
      this.setStatus('ringing');
      this.onIncoming?.(from, this.media);
      return;
    }

    if (!this.peer) return; // aucun appel en cours

    try {
      if (type === 'call-accept' && this.state === 'outgoing') {
        await this.onAccepted();
      } else if (type === 'offer') {
        // L'appelé reçoit l'offre après son call-accept ; par sécurité, si
        // l'offre arrive avant (course de signalisation), on démarre le média.
        if (this.state === 'ringing') this.setStatus('active');
        const pc = await this.ensureMedia();
        await pc.setRemoteDescription(new RTCSessionDescription({ type: 'offer', sdp: msg.sdp }));
        const answer = await pc.createAnswer();
        await pc.setLocalDescription(answer);
        this.signal(this.peer, { type: 'answer', sdp: pc.localDescription!.sdp });
      } else if (type === 'answer' && this.pc && this.pc.signalingState !== 'stable') {
        await this.pc.setRemoteDescription(new RTCSessionDescription({ type: 'answer', sdp: msg.sdp }));
      } else if (type === 'ice' && msg.candidate && this.pc) {
        await this.pc.addIceCandidate(new RTCIceCandidate(msg.candidate));
      } else if (type === 'call-reject') {
        this.cleanup('refusé');
      } else if (type === 'call-end') {
        this.cleanup('terminé');
      }
    } catch {
      // Signal tardif ou négociation déjà à jour : sans conséquence.
    }
  }

  /** Nettoyage complet : tracks stoppés, connexion fermée, état remis à off. */
  private cleanup(reason: string) {
    this.localStream?.getTracks().forEach((t) => t.stop());
    this.localStream = null;
    if (this.pc) {
      this.pc.onicecandidate = null;
      this.pc.ontrack = null;
      this.pc.onconnectionstatechange = null;
      this.pc.close();
      this.pc = null;
    }
    this.peer = '';
    this.muted = false;
    this.cameraOff = false;
    this.state = 'off';
    if (reason) this.onEnded?.(reason);
    this.onStatus?.('off');
  }
}

/** Retire le suffixe du canal d'appel pour retrouver le pair P2P. */
function peerOf(from: unknown): string {
  if (typeof from !== 'string') return '';
  return from.endsWith(CALL_SUFFIX) ? from.slice(0, -CALL_SUFFIX.length) : from;
}
