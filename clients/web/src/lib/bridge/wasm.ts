// Pont réel vers le moteur Rust (dring-core) compilé en WASM.
//
// Compilation du moteur :
//   cargo install wasm-pack
//   wasm-pack build core/wasm --target web --out-dir ../../clients/web/src/lib/wasm
//
// Tant que ce dossier n'existe pas, createWasmBridge renvoie null et
// l'interface bascule en mode démonstration.

import type { DringBridge, EngineHandle, FileReceivedJson, FileSentJson, GroupInfo, IdentityBundleJson, MlsGroupCreatedJson, MlsGroupInfo, PendingMessage } from './types';

interface WasmEngineInfo {
  handle: number;
  identity: string;
  dhStatic: string;
  signature: string;
}

let wasm: any = null;

export async function createWasmBridge(): Promise<DringBridge | null> {
  try {
    const url = new URL('./wasm/dring_wasm.js', import.meta.url).href;
    wasm = await import(/* @vite-ignore */ url);
    if (typeof wasm?.engine_create !== 'function') return null;
  } catch {
    return null;
  }

  const bridge: DringBridge = {
    kind: 'wasm',

    createEngine(): EngineHandle {
      const info: WasmEngineInfo = JSON.parse(wasm.engine_create());
      return { id: info.handle };
    },

    myIdentity(handle) {
      return wasm.engine_identity(handle.id);
    },

    myBundle(handle): IdentityBundleJson {
      return JSON.parse(wasm.engine_bundle(handle.id));
    },

    addContact(
      handle,
      identity,
      dhStatic,
      signature,
      signedPrekey,
      signedPrekeySignature,
      oneTimePrekey,
      oneTimePrekeyId,
      kemSpk,
      mldsaPk,
      mldsaSignature,
      mldsaSpkSignature
    ) {
      wasm.engine_add_contact(
        handle.id,
        identity,
        dhStatic,
        signature,
        signedPrekey ?? null,
        signedPrekeySignature ?? null,
        oneTimePrekey ?? null,
        oneTimePrekeyId ?? null,
        kemSpk ?? null,
        mldsaPk ?? null,
        mldsaSignature ?? null,
        mldsaSpkSignature ?? null
      );
    },

    send(handle, peerIdentity, text) {
      return wasm.engine_send(handle.id, peerIdentity, text) as string;
    },

    receive(handle, envelopeHex) {
      wasm.engine_receive(handle.id, envelopeHex);
    },

    pending(handle): PendingMessage[] {
      return JSON.parse(wasm.engine_pending(handle.id)) as PendingMessage[];
    },

    acknowledge(handle, id) {
      wasm.engine_ack(handle.id, id);
    },

    due(handle) {
      return JSON.parse(wasm.engine_due(handle.id)) as string[];
    },

    markSent(handle, id) {
      wasm.engine_mark_sent(handle.id, id);
    },

    markFailed(handle, id) {
      wasm.engine_mark_failed(handle.id, id);
    },

    restoreGroup(handle, groupId, name, members) {
      wasm.engine_restore_group(handle.id, groupId, name, JSON.stringify(members));
    },

    createGroup(handle, name, members): string {
      const info = JSON.parse(
        wasm.engine_create_group(handle.id, name, JSON.stringify(members))
      ) as { groupId: string };
      return info.groupId;
    },

    groups(handle): GroupInfo[] {
      return JSON.parse(wasm.engine_groups(handle.id)) as GroupInfo[];
    },

    sendGroup(handle, groupId, text): string[] {
      return JSON.parse(wasm.engine_send_group(handle.id, groupId, text)) as string[];
    },

    sendFile(handle, peer, mime, name, data): FileSentJson {
      return JSON.parse(
        wasm.engine_send_file(handle.id, peer, mime, name, data)
      ) as FileSentJson;
    },

    takeFiles(handle): FileReceivedJson[] {
      return JSON.parse(wasm.engine_take_files(handle.id)) as FileReceivedJson[];
    },

    sendFrame(handle, peer, frameHex): string {
      return wasm.engine_send_frame(handle.id, peer, frameHex) as string;
    },

    mlsKeyPackage(handle): string {
      return wasm.engine_mls_key_package(handle.id) as string;
    },

    mlsCreateGroup(handle, memberPackages): MlsGroupCreatedJson {
      return JSON.parse(
        wasm.engine_mls_create_group(handle.id, JSON.stringify(memberPackages))
      ) as MlsGroupCreatedJson;
    },

    mlsJoin(handle, welcomeHex): string {
      return (
        JSON.parse(wasm.engine_mls_join(handle.id, welcomeHex)) as { groupId: string }
      ).groupId;
    },

    mlsAddMember(handle, groupId, packageHex): string[] {
      return JSON.parse(wasm.engine_mls_add_member(handle.id, groupId, packageHex)) as string[];
    },

    mlsSelfUpdate(handle, groupId): string[] {
      return JSON.parse(wasm.engine_mls_self_update(handle.id, groupId)) as string[];
    },

    mlsRemoveMember(handle, groupId, identity): string[] {
      return JSON.parse(wasm.engine_mls_remove_member(handle.id, groupId, identity)) as string[];
    },

    mlsSend(handle, groupId, text): string[] {
      return JSON.parse(wasm.engine_mls_send(handle.id, groupId, text)) as string[];
    },

    mlsGroups(handle): MlsGroupInfo[] {
      return JSON.parse(wasm.engine_mls_groups(handle.id)) as MlsGroupInfo[];
    },

    hasSession(handle, peer): boolean {
      return wasm.engine_has_session(handle.id, peer) as boolean;
    },

    safetyNumber(handle, peer): string {
      return wasm.engine_safety_number(handle.id, peer) as string;
    },

    engineSecrets(handle) {
      return {
        identitySecret: wasm.engine_identity_secret(handle.id),
        dhSecret: wasm.engine_dh_secret(handle.id)
      };
    },

    restoreEngine(identitySecret: string, dhSecret: string): EngineHandle | null {
      const info = JSON.parse(wasm.engine_restore(identitySecret, dhSecret)) as { handle: number };
      return { id: info.handle };
    },

    engineSnapshot(handle): string | null {
      if (typeof wasm.engine_snapshot !== 'function') return null;
      return wasm.engine_snapshot(handle.id) as string;
    },

    restoreSnapshot(snapshotHex: string): EngineHandle | null {
      if (typeof wasm.engine_restore_snapshot !== 'function') return null;
      const info = JSON.parse(wasm.engine_restore_snapshot(snapshotHex)) as { handle: number };
      return { id: info.handle };
    }
  };

  return bridge;
}
