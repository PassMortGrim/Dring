<script lang="ts">
  import { onMount } from 'svelte';
  import { THEMES, THEME_LABELS, type Mode } from '$lib/themes';
  import { applyMode, mode, theme } from '$lib/stores';
  import { createDemoBridge } from '$lib/bridge/demo';
  import { createWasmBridge } from '$lib/bridge/wasm';
  import type { DringBridge, EngineHandle, PendingMessage } from '$lib/bridge/types';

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
  let contacts: { id: string; label: string }[] = [];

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
    refresh();
    applyMode($mode);
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    media.addEventListener('change', () => {
      if ($mode === 'system') applyMode('system');
    });
  });

  function setMode(m: Mode) {
    mode.set(m);
    applyMode(m);
  }

  function addContact() {
    contactError = '';
    if (!bridge || !engine) return;
    const identity = contactIdentity.trim();
    try {
      bridge.addContact(engine, identity, contactDh.trim(), contactSig.trim());
      contacts.push({ id: identity, label: shortHex(identity) });
      activeContact = identity;
      contactIdentity = contactDh = contactSig = '';
    } catch (e) {
      contactError = 'Bundle invalide : ' + (e as Error).message;
    }
  }

  function send() {
    if (!bridge || !engine || !draft.trim() || !activeContact) return;
    try {
      bridge.send(engine, activeContact, draft.trim());
      draft = '';
      refresh();
      // Réponses asynchrones (démo) : rafraîchissements différés.
      setTimeout(refresh, 800);
      setTimeout(refresh, 2000);
    } catch (e) {
      contactError = 'Envoi impossible : ' + (e as Error).message;
    }
  }

  function copyBundle() {
    if (navigator.clipboard) navigator.clipboard.writeText(bundleJson);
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
      <textarea readonly rows="3" value={bundleJson}></textarea>
      <button on:click={copyBundle}>Copier mon bundle</button>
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
        <summary>Ajouter un contact</summary>
        <input placeholder="identité Ed25519 (hex 64)" bind:value={contactIdentity} />
        <input placeholder="clé X25519 (hex 64)" bind:value={contactDh} />
        <input placeholder="signature (hex 128)" bind:value={contactSig} />
        {#if contactError}<p class="error">{contactError}</p>{/if}
        <button on:click={addContact}>Ajouter</button>
      </details>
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
          placeholder={bridge?.kind === 'wasm' ? 'Message chiffré de bout en bout…' : 'Message de démonstration…'}
        />
        <button type="submit">Envoyer</button>
      </form>
    {:else}
      <p class="empty">Ajoutez un contact pour commencer à discuter.</p>
    {/if}
  </main>
</div>
