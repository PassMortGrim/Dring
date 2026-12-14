<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { THEMES, THEME_LABELS, type Mode } from '$lib/themes';
  import { applyMode, mode, peerId, relayPubkey, relayUrl, remotePeerId, signalBase, theme } from '$lib/stores';
  import { createDemoBridge } from '$lib/bridge/demo';
  import { createWasmBridge } from '$lib/bridge/wasm';
  import type { DringBridge, EngineHandle, GroupInfo, GroupMessageJson, IdentityBundleJson, MlsGroupInfo, PendingMessage } from '$lib/bridge/types';
  import { RelayClient, envelopeIdFromHex, type RelayStatus } from '$lib/transport/relay';
  import { P2PClient, type P2pStatus } from '$lib/transport/webrtc';
  import { CallClient, type CallMedia, type CallStatus } from '$lib/transport/call';
  import { BleClient, bleSupported, type BleStatus } from '$lib/transport/ble';
  import { parseBundleJson, parseBundlePayload } from '$lib/qr';
  import { kvGet, kvSet } from '$lib/storage';

  /** Entrée d'historique : sender pour le côté de la bulle, peer pour le fil. */
  interface HistoryEntry {
    id: number;
    sender: string;
    peer: string;
    text: string;
    /** Identifiant de groupe si le message appartient à un groupe. */
    group?: string;
    /** Identifiant de transfert si pièce jointe (fichier/note vocale). */
    transferId?: string;
    /** Type d'entrée : texte (défaut), fichier ou note vocale. */
    kind?: 'text' | 'file' | 'voice';
    name?: string;
    mime?: string;
    /** Contenu en data URL (persistable). */
    dataUrl?: string;
  }

  interface SavedContact {
    label: string;
    bundle: IdentityBundleJson;
  }

  /** Copie de synchro inter-appareils (texte JSON transporté par le moteur). */
  interface SyncPayload {
    thread: string;
    text: string;
    dir: 'in' | 'out';
    /** Identifiant de copie (messages sortants) pour la déduplication. */
    id?: string;
  }

  const HISTORY_LIMIT = 500;
  /** Nombre de clés de déduplication de copies de synchro mémorisées. */
  const SYNC_SEEN_LIMIT = 200;

  let bridge: DringBridge | null = null;
  let engine: EngineHandle | null = null;
  let myIdentity = '';
  let bundleJson = '{}';
  let draft = '';
  let activeContact = '';
  let activeGroup = '';
  let groups: GroupInfo[] = [];
  let groupName = '';
  let groupMembers: string[] = [];
  // Groupes MLS : identifiants affichés + KeyPackages collés (l'état
  // moteur est volatile, les welcomes reçus rétablissent les groupes).
  let mlsGroups: MlsGroupInfo[] = [];
  let activeMls = '';
  let mlsPackages: string[] = [];
  let mlsPackageInput = '';
  // Sécurité du fil : cadenas + panneau de détails (méthode, réseau, safety number).
  let securityOpen = false;
  let safetyNumber = '';
  let safetyError = '';
  let fileInput: HTMLInputElement | null = null;
  let recording = false;
  let mediaRecorder: MediaRecorder | null = null;
  let recordChunks: Blob[] = [];
  let contactError = '';
  let contactIdentity = '';
  let contactDh = '';
  let contactSig = '';
  let contactSpk = '';
  let contactSpkSig = '';
  let contactOpk = '';
  let contactOpkId = '';
  let contactKem = '';
let contactMldsaPk = '';
let contactMldsaSig = '';
let contactMldsaSpkSig = '';
  let pastePayload = '';
  let contacts: SavedContact[] = [];
  let history: HistoryEntry[] = [];
  // Copies de synchro déjà traitées (plusieurs appareils peuvent relayer
  // la même copie) : déduplication persistée.
  let seenSync: string[] = [];
  let restored = false;

  // Appareils liés (synchro multi-appareils chiffrée).
  let devices: SavedContact[] = [];
  let devicePayload = '';
  let deviceBundle: IdentityBundleJson | null = null;

  // Transport relais (protocole 0x10-0x12, enveloppes E2EE).
  let relay: RelayClient | null = null;
  let relayStatus: RelayStatus = 'disconnected';
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  // Annuaire de bundles du relais : identité demandée + statut affiché.
  let annuaireIdentity = '';
  let annuaireStatus = '';

  // Transport P2P WebRTC (DataChannel direct, Noise par-dessus).
  let p2p: P2PClient | null = null;
  let p2pStatus: P2pStatus = 'disconnected';
  let p2pTimer: ReturnType<typeof setInterval> | null = null;
  let p2pNoise = false;

  // Transport BLE (Web Bluetooth, sans Internet ni installation).
  let ble: BleClient | null = null;
  let bleStatus: BleStatus = 'disconnected';
  let bleTimer: ReturnType<typeof setInterval> | null = null;
  let bleMtu = 0;

  // ---- Appels audio/vidéo (WebRTC, média direct) ---------------------------

  let call: CallClient | null = null;
  let callStatus: CallStatus = 'off';
  let callFrom = '';
  let callMedia: CallMedia = { audio: true, video: false };
  let callError = '';
  let callRemoteStream: MediaStream | null = null;
  let callLocalStream: MediaStream | null = null;
  let callMuted = false;
  let callCameraOff = false;
  let callVideoEl: HTMLVideoElement | null = null;
  let callLocalVideoEl: HTMLVideoElement | null = null;
  let callAudioEl: HTMLAudioElement | null = null;

  $: if (callVideoEl) callVideoEl.srcObject = callRemoteStream;
  $: if (callLocalVideoEl) callLocalVideoEl.srcObject = callLocalStream;
  $: if (callAudioEl) callAudioEl.srcObject = callRemoteStream;

  /** Fil visible : messages du contact ou du groupe actif, dans l'ordre. */
  $: thread = activeMls
    ? history.filter((m) => m.peer === 'm:' + activeMls).sort((a, b) => a.id - b.id)
    : activeGroup
    ? history.filter((m) => m.group === activeGroup).sort((a, b) => a.id - b.id)
    : history.filter((m) => m.peer === activeContact && !m.group).sort((a, b) => a.id - b.id);

  /** Cadenas : vert dès qu'un fil est ouvert (le chiffrement est forcé dans Dring). */
  $: lockOn = !!(activeContact || activeGroup || activeMls);

  /** Session E2EE déjà établie avec le contact du fil (rafraîchi à chaque message). */
  $: sessionOk = sessionProbe(history.length);
  function sessionProbe(_rev: number): boolean {
    if (!engine || !bridge?.hasSession || !activeContact) return false;
    try {
      return bridge.hasSession(engine, activeContact);
    } catch {
      return false;
    }
  }

  /** Réseau actuellement susceptible de porter les enveloppes du fil. */
  $: networkLabel =
    bleStatus === 'connected'
      ? 'Bluetooth LE (sans Internet)'
      : p2pStatus === 'connected'
      ? 'P2P direct (WebRTC)'
      : relayStatus === 'connected'
      ? 'relais distant chiffré (Noise, sealed sender)'
      : 'aucun transport connecté — envoi différé jusqu\'à la reconnexion';

  /** Détecte une copie de synchro inter-appareils dans un texte reçu. */
  function parseSyncText(text: string): SyncPayload | null {
    if (!text.startsWith('{')) return null;
    try {
      const parsed = JSON.parse(text) as Partial<SyncPayload>;
      if (
        typeof parsed.thread === 'string' &&
        typeof parsed.text === 'string' &&
        (parsed.dir === 'in' || parsed.dir === 'out')
      ) {
        return parsed as SyncPayload;
      }
    } catch {
      // pas une copie de synchro
    }
    return null;
  }

  /** Clé de déduplication d'une copie de synchro : identifiant de copie
   * (messages sortants) ou contenu (messages entrants relayés). */
  function syncKey(sync: SyncPayload): string {
    return sync.dir === 'out' && sync.id
      ? 'out:' + sync.id
      : sync.dir + ':' + sync.thread + ':' + sync.text;
  }

  function rememberSync(key: string) {
    seenSync = [...seenSync.filter((k) => k !== key), key].slice(-SYNC_SEEN_LIMIT);
    void kvSet('sync-seen', seenSync);
  }

  /** Copie un message vers les autres appareils liés (E2EE, engine.send). */
  function mirrorToDevices(text: string, threadPeer: string, dir: 'in' | 'out', copyId?: string) {
    if (!bridge || !engine || devices.length === 0) return;
    const payload: SyncPayload = copyId
      ? { thread: threadPeer, text, dir, id: copyId }
      : { thread: threadPeer, text, dir };
    for (const device of devices) {
      if (device.bundle.identity === myIdentity) continue;
      try {
        bridge.send(engine, device.bundle.identity, JSON.stringify(payload));
      } catch {
        // appareil injoignable : l'outbox réessaiera
      }
    }
  }

  /** Découverte ou mise à jour d'un groupe reçu (vue de l'expéditeur). */
  function upsertGroup(message: GroupMessageJson) {
    const members = [...message.members].sort();
    const existing = groups.find((g) => g.id === message.groupId);
    if (existing) {
      if (existing.name === message.name && existing.members.join() === members.join()) return;
      groups = groups.map((g) => (g.id === message.groupId ? { ...g, name: message.name, members } : g));
    } else {
      groups = [...groups, { id: message.groupId, name: message.name, members }];
    }
    void kvSet('groups', groups);
  }

  /** Crée un groupe local parmi les contacts sélectionnés. */
  function createGroup() {
    contactError = '';
    if (!bridge?.createGroup || !engine || !groupName.trim() || groupMembers.length === 0) return;
    try {
      const id = bridge.createGroup(engine, groupName.trim(), groupMembers);
      groups = [...groups, { id, name: groupName.trim(), members: [myIdentity, ...groupMembers].sort() }];
      void kvSet('groups', groups);
      activeGroup = id;
      activeContact = '';
      groupName = '';
      groupMembers = [];
    } catch (e) {
      contactError = 'Groupe impossible : ' + (e as Error).message;
    }
  }

  /** Envoi d'un fichier : découpage en chunks E2EE par le moteur. */
  async function sendFile(file: File) {
    if (!bridge?.sendFile || !engine || !activeContact) return;
    contactError = '';
    try {
      const mime = file.type || 'application/octet-stream';
      // Data URL : persistable dans l'historique (IndexedDB).
      const dataUrl = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(reader.error ?? new Error('lecture impossible'));
        reader.readAsDataURL(file);
      });
      const bytes = new Uint8Array(await file.arrayBuffer());
      const result = bridge.sendFile(engine, activeContact, mime, file.name, bytes);
      history = [
        ...history,
        { id: Date.now(), sender: myIdentity, peer: activeContact, text: '', kind: 'file', transferId: result.transferId, name: file.name, mime, dataUrl },
      ].slice(-HISTORY_LIMIT);
      void kvSet('history', history);
      setTimeout(refresh, 800);
      void syncRelay();
      void syncP2p();
      void syncBle();
    } catch (e) {
      contactError = 'Fichier impossible : ' + (e as Error).message;
    }
  }

  /** Note vocale : MediaRecorder, puis envoi comme fichier audio. */
  async function toggleRecord() {
    if (recording) {
      mediaRecorder?.stop();
      return;
    }
    if (!bridge?.sendFile || !engine || !activeContact) return;
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      recordChunks = [];
      const recorder = new MediaRecorder(stream);
      recorder.ondataavailable = (event) => {
        if (event.data.size > 0) recordChunks.push(event.data);
      };
      recorder.onstop = async () => {
        stream.getTracks().forEach((track) => track.stop());
        recording = false;
        const mime = (recorder.mimeType || 'audio/webm').split(';')[0];
        const blob = new Blob(recordChunks, { type: mime });
        const file = new File([blob], 'note-vocale-' + Date.now() + '.webm', { type: mime });
        await sendFile(file);
      };
      mediaRecorder = recorder;
      recorder.start();
      recording = true;
    } catch (e) {
      contactError = 'Micro inaccessible : ' + (e as Error).message;
    }
  }

  function mergePending() {
    if (!bridge || !engine) return;
    const known = new Set(history.map((m) => m.sender + ':' + m.id));
    const fresh: HistoryEntry[] = [];
    for (const m of bridge.pending(engine)) {
      if (known.has(m.sender + ':' + m.id)) continue;
      const sync = parseSyncText(m.text);
      if (sync) {
        // Copie de synchro : déduplication (plusieurs appareils relaient
        // la même copie, ou le contact écrit déjà à chaque appareil).
        const key = syncKey(sync);
        if (seenSync.includes(key)) continue;
        if (
          sync.dir === 'in' &&
          history.some((h) => h.sender === sync.thread && h.text === sync.text)
        ) {
          continue;
        }
        rememberSync(key);
      } else if (m.group) {
        // Message de groupe : découverte/mise à jour de la vue locale (pas
        // de copie de synchro : le fan-out pairwise livre déjà chaque appareil).
        upsertGroup(m.group);
      } else if (m.sender !== myIdentity) {
        // Message d'un contact : copie chiffrée vers les autres appareils.
        mirrorToDevices(m.text, m.sender, 'in');
      }
      fresh.push(
        sync
          ? sync.dir === 'out'
            ? { id: m.id, sender: myIdentity, peer: sync.thread, text: sync.text }
            : { id: m.id, sender: sync.thread, peer: sync.thread, text: sync.text }
          : m.group
            ? { id: m.id, sender: m.sender, peer: 'g:' + m.group.groupId, group: m.group.groupId, text: m.text }
            : { id: m.id, sender: m.sender, peer: m.sender, text: m.text }
      );
    }
    // Fichiers complets (chunks E2EE réassemblés par le moteur) : une
    // seule prise, convertis en data URL persistable.
    if (bridge.takeFiles && engine) {
      for (const file of bridge.takeFiles(engine)) {
        if (history.some((h) => h.transferId === file.id)) continue;
        const kind = file.mime.startsWith('audio/') ? 'voice' : 'file';
        fresh.push({
          id: Date.now() + Math.floor(Math.random() * 1000),
          sender: file.sender,
          peer: file.sender,
          text: '',
          kind,
          transferId: file.id,
          name: file.name,
          mime: file.mime,
          dataUrl: 'data:' + file.mime + ';base64,' + file.data,
        });
      }
    }
    if (fresh.length > 0) {
      history = [...history, ...fresh].slice(-HISTORY_LIMIT);
      void kvSet('history', history);
    }
  }

  function refresh() {
    if (!bridge || !engine) return;
    bundleJson = JSON.stringify(bridge.myBundle(engine));
    mergePending();
    refreshMls();
    // Le moteur a pu évoluer (réception, envoi, fichiers, MLS) : snapshot
    // persisté si l'état a réellement changé.
    void persistEngine();
  }

  /** Dernier snapshot écrit (déduplication des écritures IndexedDB). */
  let lastSnapshot = '';

  /** Persiste l'état complet du moteur (identités, prekeys, sessions,
   * contacts, groupes pairwise) : au rechargement, on restaure cet état
   * plutôt que de simples clés, et les sessions ratchetées continuent. */
  async function persistEngine(): Promise<void> {
    if (!bridge?.engineSnapshot || !engine) return;
    const snap = bridge.engineSnapshot(engine);
    if (!snap || snap === lastSnapshot) return;
    lastSnapshot = snap;
    await kvSet('engine-snapshot', snap);
  }

  function shortHex(hex: string): string {
    return hex.length > 10 ? hex.slice(0, 8) + '…' : hex;
  }

  onMount(async () => {
    // Moteur WASM réel s'il est compilé, sinon interface de démonstration.
    bridge = (await createWasmBridge()) ?? createDemoBridge();

    // Restauration de l'état complet persisté (snapshot : prekeys,
    // sessions, contacts, groupes) ; repli sur les clés seules, puis
    // création d'un moteur neuf au premier lancement.
    if (bridge.restoreSnapshot) {
      const savedSnapshot = await kvGet<string>('engine-snapshot');
      if (savedSnapshot) engine = bridge.restoreSnapshot(savedSnapshot);
      restored = engine !== null;
    }
    if (!engine && bridge.restoreEngine) {
      const savedKeys = await kvGet<{ identitySecret: string; dhSecret: string }>('engine-keys');
      if (savedKeys) engine = bridge.restoreEngine(savedKeys.identitySecret, savedKeys.dhSecret);
      restored = engine !== null;
    }
    if (!engine) engine = bridge.createEngine();
    // Premier lancement (ou snapshot indisponible) : écrit immédiatement,
    // refresh() le mettra à jour après chaque mutation.
    void persistEngine();

    myIdentity = bridge.myIdentity(engine);

    // Contacts et appareils persistés.
    const savedContacts = (await kvGet<SavedContact[]>('contacts')) ?? [];
    for (const c of savedContacts) {
      try {
        bridge.addContact(
          engine,
          c.bundle.identity,
          c.bundle.dhStatic,
          c.bundle.signature,
          c.bundle.signedPrekey ?? null,
          c.bundle.signedPrekeySignature ?? null,
          c.bundle.oneTimePrekey ?? null,
          c.bundle.oneTimePrekeyId ?? null,
          c.bundle.mldsaPk ?? null,
          c.bundle.mldsaSignature ?? null,
          c.bundle.mldsaSpkSignature ?? null
        );
        contacts.push(c);
      } catch {
        // contact invalide : ignoré
      }
    }
    if (bridge.kind === 'demo' && bridge.botIdentity && contacts.length === 0) {
      contacts.push({ label: 'Assistant (démo)', bundle: { identity: bridge.botIdentity(engine), dhStatic: '', signature: '' } });
    }
    devices = (await kvGet<SavedContact[]>('devices')) ?? [];
    for (const d of devices) {
      try {
        bridge.addContact(
          engine,
          d.bundle.identity,
          d.bundle.dhStatic,
          d.bundle.signature,
          d.bundle.signedPrekey ?? null,
          d.bundle.signedPrekeySignature ?? null,
          d.bundle.oneTimePrekey ?? null,
          d.bundle.oneTimePrekeyId ?? null
        );
      } catch {
        // appareil invalide : ignoré
      }
    }

    history = (await kvGet<HistoryEntry[]>('history')) ?? [];
    seenSync = (await kvGet<string[]>('sync-seen')) ?? [];
    // Groupes persistés : réenregistrés dans le moteur restauré (l'état
    // groupes du moteur est en mémoire volatile).
    groups = (await kvGet<GroupInfo[]>('groups')) ?? [];
    if (bridge.restoreGroup) {
      for (const g of groups) {
        try {
          bridge.restoreGroup(engine, g.id, g.name, g.members);
        } catch {
          // groupe invalide : ignoré, il sera découvert à la première réception
        }
      }
    }
    // Groupes MLS : liste affichée et paquets collés persistés ; les
    // groupes réels se rétablissent à la réception des welcomes.
    mlsGroups = (await kvGet<MlsGroupInfo[]>('mls-groups')) ?? [];
    mlsPackages = (await kvGet<string[]>('mls-packages')) ?? [];
    refreshMls();
    activeContact = contacts[0]?.bundle.identity ?? '';
    if (!$peerId) peerId.set(crypto.randomUUID());

    refresh();
    applyMode($mode);
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    media.addEventListener('change', () => {
      if ($mode === 'system') applyMode('system');
    });
  });

  onDestroy(() => {
    stopPolling();
    stopP2pPolling();
    stopBlePolling();
    relay?.disconnect();
    p2p?.disconnect();
    ble?.disconnect();
    call?.disconnect();
  });

  function setMode(m: Mode) {
    mode.set(m);
    applyMode(m);
  }

  // ---- Ajout de contact (bundle collé ou scanné) ---------------------------

  function applyPayload(text: string) {
    // JSON d'abord (dring:v3), payload QR dring:v1/v2 ensuite.
    const bundle = parseBundleJson(text) ?? parseBundlePayload(text);
    if (!bundle) {
      contactError = 'Bundle invalide : JSON ou payload dring:v1/v2 attendu.';
      return false;
    }
    contactIdentity = bundle.identity;
    contactDh = bundle.dhStatic;
    contactSig = bundle.signature;
    contactSpk = bundle.signedPrekey ?? '';
    contactSpkSig = bundle.signedPrekeySignature ?? '';
    contactOpk = bundle.oneTimePrekey ?? '';
    contactOpkId = bundle.oneTimePrekeyId ?? '';
    contactKem = bundle.kemSpk ?? '';
    contactMldsaPk = bundle.mldsaPk ?? '';
    contactMldsaSig = bundle.mldsaSignature ?? '';
    contactMldsaSpkSig = bundle.mldsaSpkSignature ?? '';
    contactError = '';
    return true;
  }

  function onPaste() {
    if (pastePayload.trim()) applyPayload(pastePayload);
  }

  function addContact() {
    contactError = '';
    if (!bridge || !engine) return;
    if (pastePayload.trim() && !applyPayload(pastePayload)) return;
    const identity = contactIdentity.trim();
    try {
      bridge.addContact(
        engine,
        identity,
        contactDh.trim(),
        contactSig.trim(),
        contactSpk.trim() || null,
        contactSpkSig.trim() || null,
        contactOpk.trim() || null,
        contactOpkId.trim() || null,
        contactKem.trim() || null,
        contactMldsaPk.trim() || null,
        contactMldsaSig.trim() || null,
        contactMldsaSpkSig.trim() || null
      );
      const contact: SavedContact = {
        label: shortHex(identity),
        bundle: {
          identity,
          dhStatic: contactDh.trim(),
          signature: contactSig.trim(),
          signedPrekey: contactSpk.trim() || undefined,
          signedPrekeySignature: contactSpkSig.trim() || undefined,
          oneTimePrekey: contactOpk.trim() || undefined,
          oneTimePrekeyId: contactOpkId.trim() || undefined,
          kemSpk: contactKem.trim() || undefined,
          mldsaPk: contactMldsaPk.trim() || undefined,
          mldsaSignature: contactMldsaSig.trim() || undefined,
          mldsaSpkSignature: contactMldsaSpkSig.trim() || undefined
        }
      };
      contacts = [...contacts, contact];
      void kvSet('contacts', contacts);
      activeContact = identity;
      contactIdentity = contactDh = contactSig = contactSpk = contactSpkSig = contactOpk = contactOpkId = contactKem = contactMldsaPk = contactMldsaSig = contactMldsaSpkSig = pastePayload = '';
    } catch (e) {
      contactError = 'Bundle invalide : ' + (e as Error).message;
    }
  }

  // ---- Appareils liés (synchro multi-appareils) ----------------------------

  function onDevicePaste() {
    const text = devicePayload.trim();
    deviceBundle = text ? (parseBundleJson(text) ?? parseBundlePayload(text)) : null;
    if (text && !deviceBundle) {
      contactError = 'Appareil : bundle JSON ou payload dring:v1/v2 attendu.';
    }
  }

  function addDevice() {
    contactError = '';
    if (!bridge || !engine || !deviceBundle) return;
    try {
      bridge.addContact(
        engine,
        deviceBundle.identity,
        deviceBundle.dhStatic,
        deviceBundle.signature,
        deviceBundle.signedPrekey ?? null,
        deviceBundle.signedPrekeySignature ?? null,
        deviceBundle.oneTimePrekey ?? null,
        deviceBundle.oneTimePrekeyId ?? null,
        deviceBundle.kemSpk ?? null,
        deviceBundle.mldsaPk ?? null,
        deviceBundle.mldsaSignature ?? null,
        deviceBundle.mldsaSpkSignature ?? null
      );
      devices = [...devices, { label: shortHex(deviceBundle.identity), bundle: deviceBundle }];
      void kvSet('devices', devices);
      devicePayload = '';
      deviceBundle = null;
    } catch (e) {
      contactError = 'Appareil invalide : ' + (e as Error).message;
    }
  }

  // ---- Transport relais : messagerie distante via le serveur ---------------

  const relayLabels: Record<RelayStatus, string> = {
    disconnected: 'Déconnecté',
    connecting: 'Connexion…',
    connected: 'Relais connecté',
    error: 'Relais injoignable'
  };

  function stopPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
  }

  /** Pousser les envois dûs et récupérer les messages en attente. */
  async function syncRelay() {
    if (!bridge || !engine || !relay || relay.status !== 'connected') return;
    try {
      for (const hex of bridge.due(engine)) {
        const accepted = await relay.put(hex);
        const id = envelopeIdFromHex(hex);
        if (accepted) bridge.markSent(engine, id);
        else bridge.markFailed(engine, id);
      }
      const inbox = await relay.fetch(myIdentity);
      for (const hex of inbox) {
        bridge.receive(engine, hex);
      }
      if (inbox.length > 0) refresh();
    } catch {
      // Relais injoignable : la boucle réessaiera au prochain cycle.
    }
  }

  async function connectRelay() {
    if (!bridge || !engine || bridge.kind !== 'wasm') return;
    stopPolling();
    relay?.disconnect();
    relay = new RelayClient($relayUrl.trim(), $relayPubkey.trim());
    relay.onStatus = (s) => {
      relayStatus = s;
    };
    try {
      await relay.connect();
      await syncRelay();
      pollTimer = setInterval(syncRelay, 5000);
    } catch (e) {
      contactError = 'Relais injoignable : ' + (e as Error).message;
    }
  }

  function disconnectRelay() {
    stopPolling();
    relay?.disconnect();
    relayStatus = 'disconnected';
  }

  // ---- Transport P2P WebRTC : connexion directe entre navigateurs ----------

  const p2pLabels: Record<P2pStatus, string> = {
    disconnected: 'Déconnecté',
    connecting: 'Connexion…',
    connected: 'P2P connecté',
    error: 'P2P en échec'
  };

  function stopP2pPolling() {
    if (p2pTimer) clearInterval(p2pTimer);
    p2pTimer = null;
  }

  /** Pousser les envois dûs sur le DataChannel (livraison directe). */
  async function syncP2p() {
    if (!bridge || !engine || !p2p || !p2p.canSend) return;
    p2pNoise = p2p.noiseActive;
    for (const hex of bridge.due(engine)) {
      if (p2p.sendEnvelope(hex)) {
        bridge.markSent(engine, envelopeIdFromHex(hex));
      }
    }
    refresh();
  }

  async function connectP2p() {
    if (!bridge || !engine || bridge.kind !== 'wasm') return;
    stopP2pPolling();
    p2p?.disconnect();
    p2p = new P2PClient();
    p2p.onStatus = (s) => {
      p2pStatus = s;
      p2pNoise = p2p ? p2p.noiseActive : false;
    };
    p2p.onEnvelope = (hex) => {
      if (!bridge || !engine) return;
      try {
        bridge.receive(engine, hex);
        refresh();
      } catch {
        // enveloppe invalide ou pas pour nous : ignorée
      }
    };
    try {
      await p2p.connect($signalBase.trim(), $peerId, $remotePeerId.trim());
      p2pTimer = setInterval(syncP2p, 5000);
    } catch (e) {
      contactError = 'P2P impossible : ' + (e as Error).message;
    }
  }

  function disconnectP2p() {
    stopP2pPolling();
    p2p?.disconnect();
    p2pStatus = 'disconnected';
    p2pNoise = false;
  }


  // ---- Appels audio/vidéo (WebRTC, média direct) ---------------------------

  const callLabels: Record<CallStatus, string> = {
    off: 'Disponible',
    outgoing: 'Appel en cours…',
    ringing: 'Appel entrant',
    active: 'En communication'
  };

  function wireCall(client: CallClient) {
    client.onStatus = (s) => (callStatus = s);
    client.onIncoming = (from, media) => {
      callFrom = from;
      callMedia = media;
    };
    client.onRemoteStream = (s) => (callRemoteStream = s);
    client.onLocalStream = (s) => (callLocalStream = s);
    client.onEnded = (info) => {
      callFrom = '';
      callMedia = { audio: true, video: false };
      callRemoteStream = null;
      callLocalStream = null;
      callMuted = false;
      callCameraOff = false;
      if (info) callError = 'Appel ' + info + '.';
    };
  }

  async function startCall(video: boolean) {
    callError = '';
    if (callStatus !== 'off') {
      callError = 'Un appel est déjà en cours.';
      return;
    }
    if (!$remotePeerId.trim()) {
      callError = "Renseignez l'identifiant du pair distant (section P2P).";
      return;
    }
    if (!call) {
      call = new CallClient();
      wireCall(call);
    }
    try {
      await call.ensureConnected($signalBase.trim(), $peerId);
      await call.call($remotePeerId.trim(), { audio: true, video });
    } catch (e) {
      callError = 'Appel impossible : ' + (e as Error).message;
      call.disconnect();
    }
  }

  async function acceptCall() {
    if (!call) return;
    callError = '';
    try {
      await call.accept();
    } catch (e) {
      callError = "Impossible d'accepter : " + (e as Error).message;
      call.reject();
    }
  }

  function rejectCall() {
    call?.reject();
  }

  function hangupCall() {
    call?.hangup();
  }

  function toggleCallMute() {
    if (call) callMuted = call.toggleMute();
  }

  function toggleCallCamera() {
    if (call) callCameraOff = call.toggleCamera();
  }

  // ---- Transport BLE : Web Bluetooth, sans Internet -------------------------

  const bleLabels: Record<BleStatus, string> = {
    unsupported: 'Non supporté',
    disconnected: 'Déconnecté',
    connecting: 'Connexion…',
    connected: 'BLE connecté',
    error: 'BLE en échec'
  };

  function stopBlePolling() {
    if (bleTimer) clearInterval(bleTimer);
    bleTimer = null;
  }

  /** Pousser les envois dûs par le lien GATT (livraison locale). */
  async function syncBle() {
    if (!bridge || !engine || !ble || ble.status !== 'connected') return;
    for (const hex of bridge.due(engine)) {
      if (ble.sendEnvelope(hex)) {
        bridge.markSent(engine, envelopeIdFromHex(hex));
      }
    }
    refresh();
  }

  async function connectBle() {
    if (!bridge || !engine || bridge.kind !== 'wasm') return;
    stopBlePolling();
    ble?.disconnect();
    ble = new BleClient();
    ble.onStatus = (s) => {
      bleStatus = s;
    };
    ble.onEnvelope = (hex) => {
      if (!bridge || !engine) return;
      try {
        bridge.receive(engine, hex);
        refresh();
      } catch {
        // enveloppe invalide ou pas pour nous : ignorée
      }
    };
    try {
      await ble.connect();
      bleMtu = ble.mtu;
      bleTimer = setInterval(syncBle, 2000);
    } catch (e) {
      contactError = 'BLE impossible : ' + (e as Error).message;
    }
  }

  function disconnectBle() {
    stopBlePolling();
    ble?.disconnect();
    bleStatus = 'disconnected';
  }

  /** Ouvre ou ferme le panneau sécurité du fil visible (charge le safety number). */
  /** Annuaire du relais : publie notre bundle (les contacts peuvent
   * nous ajouter par identité, sans copier-coller). */
  async function publierAnnuaire() {
    if (!relay || !engine) return;
    try {
      const ok = await relay.putBundle(myIdentity, bundleJson);
      annuaireStatus = ok
        ? "Bundle publié dans l'annuaire : les contacts peuvent vous ajouter par identité."
        : 'Dépôt refusé par le relais.';
    } catch (e) {
      annuaireStatus = 'Erreur annuaire : ' + (e as Error).message;
    }
  }

  /** Annuaire du relais : récupère le bundle d'une identité et ajoute
   * le contact (les signatures du bundle restent vérifiées par le
   * moteur ; on exige en plus la correspondance de l'identité). */
  async function ajouterAnnuaire() {
    if (!relay) {
      annuaireStatus = "Connecte d'abord le relais.";
      return;
    }
    const id = annuaireIdentity.trim().toLowerCase();
    if (id.length !== 64) {
      annuaireStatus = 'Identité : 64 caractères hexadécimaux attendus.';
      return;
    }
    try {
      const json = await relay.getBundle(id);
      if (!json) {
        annuaireStatus = "Aucun bundle pour cette identité dans l'annuaire.";
        return;
      }
      const bundle = parseBundleJson(json);
      if (!bundle) {
        annuaireStatus = "Bundle de l'annuaire illisible.";
        return;
      }
      if (bundle.identity.toLowerCase() !== id) {
        annuaireStatus = "Le bundle reçu ne correspond pas à cette identité (annuaire falsifié ?).";
        return;
      }
      if (applyPayload(json)) {
        addContact();
        annuaireStatus = "Contact ajouté depuis l'annuaire.";
      }
    } catch (e) {
      annuaireStatus = 'Erreur annuaire : ' + (e as Error).message;
    }
  }

  function toggleSecurity() {
    securityOpen = !securityOpen;
    if (!securityOpen) return;
    safetyNumber = '';
    safetyError = '';
    if (!activeMls && !activeGroup && engine && activeContact && bridge?.safetyNumber) {
      try {
        safetyNumber = bridge.safetyNumber(engine, activeContact);
      } catch (e) {
        safetyError = (e as Error).message;
      }
    }
  }

  function send() {
    if (!bridge || !engine || !draft.trim()) return;
    const text = draft.trim();
    if (activeMls && bridge.mlsSend) {
      sendMlsMessage(text);
      return;
    }
    if (activeGroup && bridge.sendGroup) {
      sendGroupMessage(text);
      return;
    }
    if (!activeContact) return;
    try {
      const hex = bridge.send(engine, activeContact, text);
      draft = '';
      // Le message envoyé rejoint l'historique (le mailbox ne garde que
      // les messages reçus) ; l'identifiant vient de l'enveloppe réelle.
      let sentId = 0;
      try {
        sentId = envelopeIdFromHex(hex);
      } catch {
        sentId = history.length + 1; // mode démo
      }
      history = [...history, { id: sentId, sender: myIdentity, peer: activeContact, text }].slice(-HISTORY_LIMIT);
      void kvSet('history', history);
      // Synchro multi-appareils : copie chiffrée vers les appareils liés
      // (identifiant de copie pour la déduplication).
      mirrorToDevices(text, activeContact, 'out', 'out-' + sentId);
      // Réponses asynchrones (démo) et poussée immédiate sur les transports.
      setTimeout(refresh, 800);
      setTimeout(refresh, 2000);
      void syncRelay();
      void syncP2p();
    } catch (e) {
      contactError = 'Envoi impossible : ' + (e as Error).message;
    }
  }

  /** Envoi dans un groupe : fan-out pairwise, une enveloppe par membre. */
  function sendGroupMessage(text: string) {
    if (!bridge?.sendGroup || !engine || !activeGroup) return;
    try {
      bridge.sendGroup(engine, activeGroup, text);
      draft = '';
      history = [...history, { id: Date.now(), sender: myIdentity, peer: 'g:' + activeGroup, group: activeGroup, text }].slice(-HISTORY_LIMIT);
      void kvSet('history', history);
      setTimeout(refresh, 800);
      void syncRelay();
      void syncP2p();
      void syncBle();
    } catch (e) {
      contactError = 'Envoi groupe impossible : ' + (e as Error).message;
    }
  }

  // ----- MLS : chiffré de groupe à epochs (core/mls_group.rs) -----

  function refreshMls() {
    if (!bridge?.mlsGroups || !engine) return;
    try {
      mlsGroups = bridge.mlsGroups(engine);
      void kvSet('mls-groups', mlsGroups);
    } catch {
      // État MLS indisponible : la liste affichée est conservée.
    }
  }

  function copyMlsPackage() {
    if (!bridge?.mlsKeyPackage || !engine) return;
    contactError = '';
    try {
      const pkg = bridge.mlsKeyPackage(engine);
      if (navigator.clipboard) navigator.clipboard.writeText(pkg);
    } catch (e) {
      contactError = 'KeyPackage MLS impossible : ' + (e as Error).message;
    }
  }

  function addMlsPackage() {
    const pkg = mlsPackageInput.trim();
    if (!pkg) return;
    if (!mlsPackages.includes(pkg)) {
      mlsPackages = [...mlsPackages, pkg];
      void kvSet('mls-packages', mlsPackages);
    }
    mlsPackageInput = '';
  }

  function createMlsGroup() {
    contactError = '';
    if (!bridge?.mlsCreateGroup || !engine || mlsPackages.length === 0) return;
    try {
      const created = bridge.mlsCreateGroup(engine, mlsPackages);
      // Welcomes hors flux : chiffrés pairwise (sendFrame), les transports
      // existants les pompent comme les autres enveloppes.
      if (bridge.sendFrame) {
        for (const w of created.welcomes) {
          bridge.sendFrame(engine, w.to, w.welcome);
        }
      }
      activeMls = created.groupId;
      activeContact = '';
      activeGroup = '';
      refreshMls();
      void syncRelay();
      void syncP2p();
      void syncBle();
    } catch (e) {
      contactError = 'Groupe MLS impossible : ' + (e as Error).message;
    }
  }

  function inviteMls() {
    contactError = '';
    if (!bridge?.mlsAddMember || !engine || !activeMls) return;
    const pkg = mlsPackageInput.trim() || mlsPackages[mlsPackages.length - 1] || '';
    if (!pkg) {
      contactError = 'Collez le KeyPackage du nouvel invité';
      return;
    }
    try {
      bridge.mlsAddMember(engine, activeMls, pkg);
      if (!mlsPackages.includes(pkg)) {
        mlsPackages = [...mlsPackages, pkg];
        void kvSet('mls-packages', mlsPackages);
      }
      mlsPackageInput = '';
      refreshMls();
      void syncRelay();
      void syncP2p();
      void syncBle();
    } catch (e) {
      contactError = 'Invitation MLS impossible : ' + (e as Error).message;
    }
  }

  function renewMls() {
    contactError = '';
    if (!bridge?.mlsSelfUpdate || !engine || !activeMls) return;
    try {
      bridge.mlsSelfUpdate(engine, activeMls);
      refreshMls();
      void syncRelay();
      void syncP2p();
      void syncBle();
    } catch (e) {
      contactError = 'Renouvellement MLS impossible : ' + (e as Error).message;
    }
  }

  /** Envoi MLS : chiffré d'époque, une enveloppe par membre (outbox). */
  function sendMlsMessage(text: string) {
    if (!bridge?.mlsSend || !engine || !activeMls) return;
    try {
      bridge.mlsSend(engine, activeMls, text);
      draft = '';
      history = [...history, { id: Date.now(), sender: myIdentity, peer: 'm:' + activeMls, text }].slice(-HISTORY_LIMIT);
      void kvSet('history', history);
      setTimeout(refresh, 800);
      void syncRelay();
      void syncP2p();
      void syncBle();
    } catch (e) {
      contactError = 'Envoi MLS impossible : ' + (e as Error).message;
    }
  }

  function copyBundle() {
    if (navigator.clipboard) navigator.clipboard.writeText(bundleJson);
  }

  $: engineLabel = restored
    ? 'Moteur WASM (E2EE réel, identité restaurée)'
    : bridge?.kind === 'wasm'
      ? 'Moteur WASM (E2EE réel)'
      : 'Démonstration (WASM non compilé)';
</script>

<div class="app">
  <aside class="sidebar panel">
    <header>
      <h1>🔔 Dring</h1>
      <span class="badge" class:wasm={bridge?.kind === 'wasm'}>{engineLabel}</span>
    </header>

    <section>
      <h2>Mon identité</h2>
      <code class="identity">{myIdentity || 'initialisation…'}</code>
      <textarea
        class="bundle-share"
        rows="6"
        readonly
        value={bundleJson}
        aria-label="Mon bundle public (JSON)"
        style="width: 100%; resize: vertical; font-size: 0.72rem; font-family: monospace;"
      ></textarea>
      <button on:click={copyBundle}>Copier mon bundle (JSON)</button>
    </section>

    <section>
      <h2>Contacts</h2>
      <ul>
        {#each contacts as contact (contact.bundle.identity)}
          <li>
            <button
              class:active={contact.bundle.identity === activeContact}
              on:click={() => { activeContact = contact.bundle.identity; activeGroup = ''; refresh(); }}
            >
              {contact.label}
            </button>
          </li>
        {/each}
      </ul>
      <details>
        <summary>Ajouter un contact (bundle JSON)</summary>
        <textarea
          class="bundle-share"
          rows="6"
          placeholder="Coller le bundle JSON du contact (ou un payload dring:v1/v2)"
          bind:value={pastePayload}
          on:input={onPaste}
          style="width: 100%; resize: vertical; font-size: 0.72rem; font-family: monospace;"
        ></textarea>
        <input placeholder="identité Ed25519 (hex 64)" bind:value={contactIdentity} />
        <input placeholder="clé X25519 statique (hex 64)" bind:value={contactDh} />
        <input placeholder="signature (hex 128)" bind:value={contactSig} />
        <input placeholder="Signed PreKey (hex 64)" bind:value={contactSpk} />
        <input placeholder="signature du Signed PreKey (hex 128)" bind:value={contactSpkSig} />
        <input placeholder="One-Time PreKey (hex 64, optionnel)" bind:value={contactOpk} />
        <input placeholder="identifiant OPK (décimal, optionnel)" bind:value={contactOpkId} />
        {#if contactError}<p class="error">{contactError}</p>{/if}
        <button on:click={addContact}>Ajouter</button>
      </details>
    </section>

    <section>
      <h2>Mes appareils (synchro)</h2>
      {#if bridge?.kind === 'wasm'}
        <ul>
          {#each devices as device (device.bundle.identity)}
            <li><span class="badge">{device.label}</span></li>
          {/each}
        </ul>
        <details>
          <summary>Lier un appareil (son bundle)</summary>
          <textarea
            class="bundle-share"
            rows="6"
            placeholder="Coller le bundle JSON de l'appareil (ou un payload dring:v1/v2)"
            bind:value={devicePayload}
            on:input={onDevicePaste}
            style="width: 100%; resize: vertical; font-size: 0.72rem; font-family: monospace;"
          ></textarea>
          <button on:click={addDevice}>Lier</button>
        </details>
        <p class="muted-note">
          Chaque appareil lié reçoit une copie chiffrée de vos messages
          (Double Ratchet vers sa propre clé) : vos fils se retrouvent partout.
        </p>
      {:else}
        <p class="muted-note">Requiert le moteur WASM compilé.</p>
      {/if}
    </section>

    <section>
      <h2>Groupes</h2>
      {#if bridge?.kind === 'wasm' && bridge.createGroup}
        <ul>
          {#each groups as g (g.id)}
            <li>
              <button
                class:active={g.id === activeGroup}
                on:click={() => { activeGroup = g.id; activeContact = ''; refresh(); }}
              >
                {g.name} · {g.members.length}
              </button>
            </li>
          {/each}
        </ul>
        <details>
          <summary>Créer un groupe (parmi vos contacts)</summary>
          <input placeholder="Nom du groupe" bind:value={groupName} />
          {#each contacts as c (c.bundle.identity)}
            <label class="group-check">
              <input type="checkbox" value={c.bundle.identity} bind:group={groupMembers} />
              {c.label}
            </label>
          {/each}
          <button on:click={createGroup}>Créer</button>
        </details>
        <p class="muted-note">
          Fan-out pairwise : chaque message est chiffré séparément pour chaque
          membre (Double Ratchet, X3DH à la première session). Un membre
          découvre le groupe à la première réception ; ajoutez d'abord les
          participants comme contacts.
        </p>
      {:else}
        <p class="muted-note">Requiert le moteur WASM compilé.</p>
      {/if}
    </section>

    <section>
      <h2>Groupes MLS (epochs, invitation par KeyPackage)</h2>
      {#if bridge?.kind === 'wasm' && bridge.mlsCreateGroup}
        <button on:click={copyMlsPackage}>Copier mon KeyPackage MLS</button>
        <ul>
          {#each mlsGroups as g (g.groupId)}
            <li>
              <button
                class:active={g.groupId === activeMls}
                on:click={() => { activeMls = g.groupId; activeContact = ''; activeGroup = ''; refresh(); }}
              >
                MLS · {g.groupId.slice(0, 12)}… · époque {g.epoch}
              </button>
            </li>
          {/each}
        </ul>
        <details>
          <summary>Créer un groupe MLS (KeyPackages des invités)</summary>
          <input placeholder="Coller un KeyPackage MLS (hex)" bind:value={mlsPackageInput} />
          <button on:click={addMlsPackage}>+ paquet</button>
          <button on:click={createMlsGroup}>Créer ({mlsPackages.length} paquet(s))</button>
        </details>
        {#if activeMls}
          <details>
            <summary>Inviter / renouveler dans le groupe MLS actif</summary>
            <input placeholder="KeyPackage du nouvel invité (hex)" bind:value={mlsPackageInput} />
            <button on:click={inviteMls}>Inviter</button>
            <button on:click={renewMls}>Renouveler mes clés</button>
          </details>
        {/if}
        <p class="muted-note">
          MLS : chiffré de groupe à epochs (TreeKEM). Chacun publie son
          KeyPackage (« Copier mon KeyPackage MLS », transmettez-le au
          fondateur), qui crée le groupe avec ces paquets ; les welcomes
          partent chiffrés pairwise et le receive rejoint automatiquement.
          En v0, les messages MLS reçus s'affichent dans le fil du pair
          émetteur.
        </p>
      {:else}
        <p class="muted-note">Requiert le moteur WASM compilé (MLS).</p>
      {/if}
    </section>

    <section>
      <h2>Relais (messagerie distante)</h2>
      {#if bridge?.kind === 'wasm'}
        <input bind:value={$relayUrl} placeholder="wss://relais.exemple/ws/relay" />
        <input bind:value={$relayPubkey} placeholder="Clé du relais épinglée (hex 64, optionnel)" />
        <div class="relay-row">
          {#if relayStatus === 'connected'}
            <button on:click={disconnectRelay}>Déconnecter</button>
          {:else}
            <button on:click={connectRelay}>Connecter</button>
          {/if}
          <span class="badge" class:wasm={relayStatus === 'connected'}>
            {relayLabels[relayStatus]}{relay && relay.encrypted ? ' · Noise' : ''}{relay && relay.pinnedVerified ? ' · épinglé' : ''}
          </span>
        </div>
        <div class="relay-row">
          <input
            bind:value={annuaireIdentity}
            placeholder="Identité du contact (hex 64) — annuaire du relais"
            style="flex: 1"
          />
        </div>
        <div class="relay-row">
          <button on:click={publierAnnuaire}>Publier mon bundle (annuaire)</button>
          <button on:click={ajouterAnnuaire}>Ajouter ce contact (annuaire)</button>
        </div>
        {#if annuaireStatus}
          <p class="muted-note">{annuaireStatus}</p>
        {/if}
        <p class="muted-note">
          Store-and-forward : le relais range vos enveloppes chiffrées et les
          remet au destinataire. Canal Noise XX avec pseudonyme éphémère ;
          collez la clé du relais (GET /ws/relay/pubkey) pour l'épingler.
          wss:// en production.
        </p>
      {:else}
        <p class="muted-note">
          Compilez le moteur (wasm-pack) pour activer le relais, le P2P et la
          vraie messagerie distante.
        </p>
      {/if}
    </section>

    <section>
      <h2>P2P (WebRTC)</h2>
      {#if bridge?.kind === 'wasm'}
        <input bind:value={$signalBase} placeholder="ws://serveur-signalisation:3000" />
        <input bind:value={$remotePeerId} placeholder="Identifiant du pair distant" />
        <code class="identity">Mon ID P2P : {$peerId}</code>
        <div class="relay-row">
          {#if p2pStatus === 'connected'}
            <button on:click={disconnectP2p}>Déconnecter</button>
          {:else}
            <button on:click={connectP2p}>Connecter</button>
          {/if}
          <span class="badge" class:wasm={p2pStatus === 'connected'}>
            {p2pLabels[p2pStatus]}{p2pNoise ? ' · Noise' : ''}
          </span>
        </div>
        <p class="muted-note">
          Connexion directe entre navigateurs : la signalisation SDP passe par
          le serveur d'appels, le contenu ne transite jamais par lui. Canal
          DTLS + Noise (liaison Ed25519) + Double Ratchet.
        </p>
      {:else}
        <p class="muted-note">Requiert le moteur WASM compilé.</p>
      {/if}
    </section>

    <section>
      <h2>Appels (WebRTC, média direct)</h2>
      {#if bridge?.kind === 'wasm'}
        <div class="relay-row">
          <button on:click={() => startCall(false)} disabled={callStatus !== 'off'}>Appel audio</button>
          <button on:click={() => startCall(true)} disabled={callStatus !== 'off'}>Appel vidéo</button>
          <span class="badge" class:wasm={callStatus === 'active'}>{callLabels[callStatus]}</span>
        </div>
        {#if callStatus === 'ringing'}
          <p class="muted-note">
            Appel entrant ({callMedia.video ? 'vidéo' : 'audio'}) de {callFrom ? shortHex(callFrom) : '…'}
          </p>
          <div class="relay-row">
            <button on:click={acceptCall}>Accepter</button>
            <button on:click={rejectCall}>Refuser</button>
          </div>
        {/if}
        {#if callStatus === 'active'}
          <div class="relay-row">
            <button on:click={hangupCall}>Raccrocher</button>
            <button on:click={toggleCallMute}>{callMuted ? 'Réactiver le micro' : 'Couper le micro'}</button>
            {#if callMedia.video}
              <button on:click={toggleCallCamera}>{callCameraOff ? 'Réactiver la caméra' : 'Couper la caméra'}</button>
            {/if}
          </div>
          {#if callMedia.video}
            <video
              bind:this={callVideoEl}
              autoplay
              playsinline
              style="width: 100%; max-width: 480px; border-radius: 8px; background: #000;"
            ></video>
            <video
              bind:this={callLocalVideoEl}
              autoplay
              playsinline
              muted
              style="width: 160px; border-radius: 8px; background: #000;"
            ></video>
          {:else}
            <audio bind:this={callAudioEl} autoplay></audio>
          {/if}
        {/if}
        {#if callError}
          <p class="muted-note">{callError}</p>
        {/if}
        <p class="muted-note">
          L'appel réutilise l'identifiant de pair distant du transport P2P et
          un canal de signalisation dédié (suffixe -call). Audio/vidéo chiffrés
          DTLS-SRTP en direct entre navigateurs, jamais via le serveur.
        </p>
      {:else}
        <p class="muted-note">Requiert le moteur WASM compilé.</p>
      {/if}
    </section>

    <section>
      <h2>BLE (sans Internet)</h2>
      {#if bleSupported()}
        {#if bridge?.kind === 'wasm'}
          <div class="relay-row">
            {#if bleStatus === 'connected'}
              <button on:click={disconnectBle}>Déconnecter</button>
            {:else}
              <button on:click={connectBle}>Choisir un appareil</button>
            {/if}
            <span class="badge" class:wasm={bleStatus === 'connected'}>
              {bleLabels[bleStatus]}{bleStatus === 'connected' ? ' · MTU ' + bleMtu : ''}
            </span>
          </div>
          <p class="muted-note">
            Le navigateur devient central GATT : aucune installation. Même
            cadrage de tranches que le moteur natif ; MTU négocié via la
            caractéristique dédiée de l'appareil (repli 185 octets).
          </p>
        {:else}
          <p class="muted-note">Requiert le moteur WASM compilé.</p>
        {/if}
      {:else}
        <p class="muted-note">
          Web Bluetooth indisponible : navigateur non compatible (Chrome,
          Edge, Android requis) ou contexte non sécurisé (HTTPS requis).
        </p>
      {/if}
    </section>

    <section>
      <h2>Thème</h2>
      <div class="themes">
        {#each THEMES as t (t)}
          <button class:active={$theme === t} on:click={() => theme.set(t)}>{THEME_LABELS[t]}</button>
        {/each}
      </div>
      <h2>Mode</h2>
      <div class="modes">
        <button class:active={$mode === 'light'} on:click={() => setMode('light')}>Clair</button>
        <button class:active={$mode === 'dark'} on:click={() => setMode('dark')}>Sombre</button>
        <button class:active={$mode === 'system'} on:click={() => setMode('system')}>Système</button>
      </div>
    </section>
  </aside>

  <main class="chat panel">
    {#if activeContact || activeGroup || activeMls}
      <div class="thread-head">
        <button
          class="lock"
          title="Sécurité du fil : chiffrement, réseau, safety number"
          on:click={toggleSecurity}
        >{lockOn ? '🔒' : '🔓'}</button>
        {#if activeMls}
          <span class="thread-title">Groupe MLS</span>
        {:else if activeGroup}
          <span class="thread-title">{groups.find((g) => g.id === activeGroup)?.name ?? 'Groupe'}</span>
        {:else}
          <span class="thread-title">{activeContact.slice(0, 12)}…{activeContact.slice(-4)}{sessionOk ? '' : ' (session au 1er message)'}</span>
        {/if}
      </div>
      <div class="messages">
        {#each thread as m (m.sender + ':' + m.id)}
          <div class="bubble" class:out={m.sender === myIdentity}>
            {#if m.kind === 'voice' && m.dataUrl}
              <p class="attachment-title">🎙 {m.name ?? 'Note vocale'}</p>
              <audio controls preload="metadata" src={m.dataUrl}></audio>
            {:else if m.kind === 'file' && m.dataUrl}
              <a class="attachment" href={m.dataUrl} download={m.name ?? 'fichier'}>
                📎 {m.name ?? 'Fichier'}
              </a>
            {:else}
              <p>{m.text}</p>
            {/if}
          </div>
        {/each}
      </div>
      {#if securityOpen}
        <div class="security-panel">
          <p class="security-title">🔒 Chiffrement de bout en bout (non désactivable)</p>
          <p>Méthode : {activeMls ? 'MLS (RFC 9420), AES-256-GCM, secrets d\'époque' : activeGroup ? 'Double Ratchet pairwise (un chiffrement par membre)' : 'PQXDH (X3DH + ML-KEM-768) + Double Ratchet'}</p>
          <p>Réseau : {networkLabel}</p>
          {#if activeMls}
            <p>{mlsGroups.length} groupe(s) MLS connu(s) — époques visibles dans la section Groupes MLS.</p>
          {:else if activeGroup}
            <p>{groups.find((g) => g.id === activeGroup)?.members.length ?? 0} membre(s), messages chiffrés séparément pour chacun.</p>
          {:else if safetyNumber}
            <p class="muted-note">Safety number — comparez-le avec votre contact hors bande :</p>
            <code class="safety">{safetyNumber}</code>
          {:else}
            <p class="muted-note">La session s'établira au premier message échangé.</p>
          {/if}
          {#if safetyError}
            <p class="muted-note">Erreur : {safetyError}</p>
          {/if}
        </div>
      {/if}
      <form class="composer" on:submit|preventDefault={send}>
        {#if bridge?.sendFile && activeContact}
          <input
            type="file"
            hidden
            bind:this={fileInput}
            on:change={(e) => {
              const f = e.currentTarget.files?.[0];
              if (f) void sendFile(f);
              e.currentTarget.value = '';
            }}
          />
          <button type="button" title="Envoyer un fichier (chiffré)" on:click={() => fileInput?.click()}>📎</button>
          <button
            type="button"
            class:recording={recording}
            title={recording ? 'Arrêter et envoyer la note vocale' : 'Enregistrer une note vocale'}
            on:click={() => void toggleRecord()}
          >
            {recording ? '⏹' : '🎙'}
          </button>
        {/if}
        <input
          bind:value={draft}
          placeholder={relayStatus === 'connected'
            ? 'Message chiffré, envoyé via le relais…'
            : bridge?.kind === 'wasm'
              ? 'Message chiffré (aucun transport connecté : envoi différé)…'
              : 'Message de démonstration…'}
        />
        <button type="submit">Envoyer</button>
      </form>
    {:else}
      <p class="empty">Ajoutez un contact pour commencer à discuter.</p>
    {/if}
  </main>
</div>
