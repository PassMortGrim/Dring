<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import QRCode from 'qrcode';
  import { THEMES, THEME_LABELS, type Mode } from '$lib/themes';
  import { applyMode, mode, peerId, relayUrl, remotePeerId, signalBase, theme } from '$lib/stores';
  import { createDemoBridge } from '$lib/bridge/demo';
  import { createWasmBridge } from '$lib/bridge/wasm';
  import type { DringBridge, EngineHandle, PendingMessage } from '$lib/bridge/types';
  import { RelayClient, envelopeIdFromHex, type RelayStatus } from '$lib/transport/relay';
  import { P2PClient, type P2pStatus } from '$lib/transport/webrtc';
  import { bundleToPayload, parseBundlePayload } from '$lib/qr';

  let bridge: DringBridge | null = null;
  let engine: EngineHandle | null = null;
  let myIdentity = '';
  let bundleJson = '{}';
  let messages: PendingMessage[] = [];
  let draft = '';
  let activeContact = '';
  let contactError = '';
  let contactIdentity = '';
  let contactDh = '';
  let contactSig = '';
  let pastePayload = '';
  let contacts: { id: string; label: string }[] = [];

  // QR de mon bundle public.
  let qrDataUrl = '';
  let bundlePayload = '';

  // Transport relais (protocole 0x10-0x12, enveloppes E2EE).
  let relay: RelayClient | null = null;
  let relayStatus: RelayStatus = 'disconnected';
  let pollTimer: ReturnType<typeof setInterval> | null = null;

  // Transport P2P WebRTC (DataChannel direct, Noise par-dessus).
  let p2p: P2PClient | null = null;
  let p2pStatus: P2pStatus = 'disconnected';
  let p2pTimer: ReturnType<typeof setInterval> | null = null;
  let p2pNoise = false;

  // Scan de QR (API BarcodeDetector, Chrome/Edge/Android).
  let scanning = false;
  let videoEl: HTMLVideoElement | null = null;
  let scanStream: MediaStream | null = null;
  let scanTimer: ReturnType<typeof setInterval> | null = null;
  const scanSupported = typeof window !== 'undefined' && 'BarcodeDetector' in window;

  function refresh() {
    if (!bridge || !engine) return;
    messages = bridge.pending(engine);
    bundleJson = JSON.stringify(bridge.myBundle(engine));
  }

  function shortHex(hex: string): string {
    return hex.length > 10 ? hex.slice(0, 8) + '…' : hex;
  }

  onMount(async () => {
    // Moteur WASM réel s'il est compilé, sinon interface de démonstration.
    bridge = (await createWasmBridge()) ?? createDemoBridge();
    engine = bridge.createEngine();
    myIdentity = bridge.myIdentity(engine);
    if (bridge.kind === 'demo' && bridge.botIdentity) {
      contacts.push({ id: bridge.botIdentity(engine), label: 'Assistant (démo)' });
    }
    activeContact = contacts[0]?.id ?? '';
    if (!$peerId) peerId.set(crypto.randomUUID());
    refresh();
    applyMode($mode);
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    media.addEventListener('change', () => {
      if ($mode === 'system') applyMode('system');
    });
    // QR du bundle public (format dring:v1:).
    bundlePayload = bundleToPayload(bridge.myBundle(engine));
    qrDataUrl = await QRCode.toDataURL(bundlePayload, { width: 200, margin: 1 });
  });

  onDestroy(() => {
    stopScan();
    stopPolling();
    stopP2pPolling();
    relay?.disconnect();
    p2p?.disconnect();
  });

  function setMode(m: Mode) {
    mode.set(m);
    applyMode(m);
  }

  // ---- Ajout de contact (bundle collé ou scanné) ---------------------------

  function applyPayload(payload: string) {
    const bundle = parseBundlePayload(payload);
    if (!bundle) {
      contactError = 'Bundle invalide : payload dring:v1 attendu.';
      return false;
    }
    contactIdentity = bundle.identity;
    contactDh = bundle.dhStatic;
    contactSig = bundle.signature;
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
      bridge.addContact(engine, identity, contactDh.trim(), contactSig.trim());
      contacts.push({ id: identity, label: shortHex(identity) });
      activeContact = identity;
      contactIdentity = contactDh = contactSig = pastePayload = '';
    } catch (e) {
      contactError = 'Bundle invalide : ' + (e as Error).message;
    }
  }

  async function scanQR() {
    if (!scanSupported || !videoEl) return;
    try {
      scanStream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' }
      });
      videoEl.srcObject = scanStream;
      scanning = true;
      const detector = new (window as any).BarcodeDetector({ formats: ['qr_code'] });
      scanTimer = setInterval(async () => {
        if (!videoEl) return;
        try {
          const codes = await detector.detect(videoEl);
          if (codes.length > 0 && codes[0].rawValue) {
            const payload = codes[0].rawValue;
            stopScan();
            applyPayload(payload);
          }
        } catch {
          // image pas encore prête : image suivante
        }
      }, 300);
    } catch (e) {
      contactError = 'Caméra indisponible : ' + (e as Error).message;
    }
  }

  function stopScan() {
    if (scanTimer) clearInterval(scanTimer);
    scanTimer = null;
    scanning = false;
    if (scanStream) {
      scanStream.getTracks().forEach((track) => track.stop());
      scanStream = null;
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
    relay = new RelayClient($relayUrl.trim());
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

  function send() {
    if (!bridge || !engine || !draft.trim() || !activeContact) return;
    try {
      bridge.send(engine, activeContact, draft.trim());
      draft = '';
      refresh();
      // Réponses asynchrones (démo) et poussée immédiate sur les transports.
      setTimeout(refresh, 800);
      setTimeout(refresh, 2000);
      void syncRelay();
      void syncP2p();
    } catch (e) {
      contactError = 'Envoi impossible : ' + (e as Error).message;
    }
  }

  function copyBundle() {
    if (navigator.clipboard) navigator.clipboard.writeText(bundlePayload);
  }

  $: engineLabel = bridge?.kind === 'wasm' ? 'Moteur WASM (E2EE réel)' : 'Démonstration (WASM non compilé)';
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
      {#if qrDataUrl}
        <img class="qr" src={qrDataUrl} alt="QR code de mon bundle public Dring" />
      {/if}
      <button on:click={copyBundle}>Copier mon bundle (dring:v1)</button>
    </section>

    <section>
      <h2>Contacts</h2>
      <ul>
        {#each contacts as contact (contact.id)}
          <li>
            <button
              class:active={contact.id === activeContact}
              on:click={() => { activeContact = contact.id; refresh(); }}
            >
              {contact.label}
            </button>
          </li>
        {/each}
      </ul>
      <details>
        <summary>Ajouter un contact (QR ou bundle)</summary>
        <input
          placeholder="Coller un bundle dring:v1:…"
          bind:value={pastePayload}
          on:input={onPaste}
        />
        {#if scanSupported}
          <button on:click={scanQR}>Scanner un QR</button>
        {/if}
        {#if scanning}
          <video class="scanner" bind:this={videoEl} autoplay muted playsinline></video>
          <button on:click={stopScan}>Arrêter le scan</button>
        {/if}
        <input placeholder="identité Ed25519 (hex 64)" bind:value={contactIdentity} />
        <input placeholder="clé X25519 (hex 64)" bind:value={contactDh} />
        <input placeholder="signature (hex 128)" bind:value={contactSig} />
        {#if contactError}<p class="error">{contactError}</p>{/if}
        <button on:click={addContact}>Ajouter</button>
      </details>
    </section>

    <section>
      <h2>Relais (messagerie distante)</h2>
      {#if bridge?.kind === 'wasm'}
        <input bind:value={$relayUrl} placeholder="wss://relais.exemple/ws/relay" />
        <div class="relay-row">
          {#if relayStatus === 'connected'}
            <button on:click={disconnectRelay}>Déconnecter</button>
          {:else}
            <button on:click={connectRelay}>Connecter</button>
          {/if}
          <span class="badge" class:wasm={relayStatus === 'connected'}>{relayLabels[relayStatus]}</span>
        </div>
        <p class="muted-note">
          Store-and-forward : le relais range vos enveloppes chiffrées et les
          remet au destinataire. Il ne peut rien lire (Double Ratchet, sealed
          sender). wss:// en production.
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
    {#if activeContact}
      <div class="messages">
        {#each messages as m (m.id)}
          <div class="bubble" class:out={m.sender === myIdentity}>
            <p>{m.text}</p>
          </div>
        {/each}
      </div>
      <form class="composer" on:submit|preventDefault={send}>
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
