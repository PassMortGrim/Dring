// Contrat du pont UI ↔ moteur Dring.
// Deux implémentations : WASM (chiffrement réel, dring-core) et démonstration.

export interface EngineHandle {
  id: number;
}

export interface PendingMessage {
  id: number;
  /** Identité Ed25519 de l'émetteur (hex). */
  sender: string;
  text: string;
}

export interface IdentityBundleJson {
  identity: string;
  dhStatic: string;
  signature: string;
}

export interface DringBridge {
  readonly kind: 'wasm' | 'demo';
  createEngine(): EngineHandle;
  myIdentity(handle: EngineHandle): string;
  myBundle(handle: EngineHandle): IdentityBundleJson;
  /** Identité du contact simulé (bridge de démonstration uniquement). */
  botIdentity?(handle: EngineHandle): string;
  addContact(handle: EngineHandle, identity: string, dhStatic: string, signature: string): void;
  /** Chiffre et met en file ; renvoie l'enveloppe (hex) à transmettre. */
  send(handle: EngineHandle, peerIdentity: string, text: string): string;
  /** Traite une enveloppe reçue du transport. */
  receive(handle: EngineHandle, envelopeHex: string): void;
  pending(handle: EngineHandle): PendingMessage[];
  acknowledge(handle: EngineHandle, id: number): void;
  /** Enveloppes dont l'envoi est dû (store-and-forward). */
  due(handle: EngineHandle): string[];
  markSent(handle: EngineHandle, id: number): void;
  markFailed(handle: EngineHandle, id: number): void;
}
