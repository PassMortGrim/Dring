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
  /** Message de groupe décodé par le moteur (fan-out pairwise). */
  group?: GroupMessageJson;
}

/** Message de groupe décodé par le moteur. */
export interface GroupMessageJson {
  /** Identifiant du groupe (hex). */
  groupId: string;
  /** Numéro de séquence émis par l'expéditeur dans ce groupe. */
  seq: number;
  /** Nom du groupe (vue de l'expéditeur). */
  name: string;
  /** Vue complète des membres, expéditeur inclus (hex). */
  members: string[];
}

/** Groupe connu du moteur. */
export interface GroupInfo {
  id: string;
  name: string;
  members: string[];
}

/** Résultat d'un envoi de fichier (chunks E2EE pairwise). */
export interface FileSentJson {
  /** Identifiant de transfert (hex). */
  transferId: string;
  /** Nombre de chunks émis (une enveloppe par chunk). */
  chunks: number;
}

/** Fichier complet reçu, réassemblé par le moteur. */
export interface FileReceivedJson {
  /** Identifiant de transfert (hex). */
  id: string;
  sender: string;
  mime: string;
  name: string;
  /** Contenu en base64. */
  data: string;
}

export interface IdentityBundleJson {
  identity: string;
  dhStatic: string;
  signature: string;
  /** Signed PreKey publique, signée par l'identité (format dring:v2). */
  signedPrekey?: string;
  signedPrekeySignature?: string;
  /** Clé d'encapsulation ML-KEM-768 associée à la Signed PreKey
   * (format dring:v3, PQXDH) ; absente d'un bundle classique. */
  kemSpk?: string | null;
  /** Clé ML-DSA-65 de l'identité + signatures hybrides (format dring:v4,
   * Ed25519 + ML-DSA) ; absentes d'un bundle classique. */
  mldsaPk?: string | null;
  mldsaSignature?: string | null;
  mldsaSpkSignature?: string | null;
  /** One-Time PreKey proposée (publique) + identifiant décimal (chaîne). */
  oneTimePrekey?: string | null;
  oneTimePrekeyId?: string | null;
}

/** Secrets de clés du moteur, à persister côté client uniquement. */
export interface EngineSecrets {
  identitySecret: string;
  dhSecret: string;
}

export interface DringBridge {
  readonly kind: 'wasm' | 'demo';
  createEngine(): EngineHandle;
  myIdentity(handle: EngineHandle): string;
  myBundle(handle: EngineHandle): IdentityBundleJson;
  /** Identité du contact simulé (bridge de démonstration uniquement). */
  botIdentity?(handle: EngineHandle): string;
  addContact(
    handle: EngineHandle,
    identity: string,
    dhStatic: string,
    signature: string,
    signedPrekey?: string | null,
    signedPrekeySignature?: string | null,
    oneTimePrekey?: string | null,
    oneTimePrekeyId?: string | null,
    kemSpk?: string | null,
    mldsaPk?: string | null,
    mldsaSignature?: string | null,
    mldsaSpkSignature?: string | null
  ): void;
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
  /** Réenregistre un groupe connu (restauration du moteur). */
  restoreGroup?(handle: EngineHandle, groupId: string, name: string, members: string[]): void;
  /** Crée un groupe local ; renvoie son identifiant (hex). */
  createGroup?(handle: EngineHandle, name: string, members: string[]): string;
  /** Groupes connus du moteur. */
  groups?(handle: EngineHandle): GroupInfo[];
  /** Chiffre un message de groupe pour chaque membre (fan-out pairwise). */
  sendGroup?(handle: EngineHandle, groupId: string, text: string): string[];
  /** Envoie un fichier en chunks E2EE pairwise (max 8 Mio). */
  sendFile?(handle: EngineHandle, peer: string, mime: string, name: string, data: Uint8Array): FileSentJson;
  /** Fichiers complets reçus (une seule prise). */
  takeFiles?(handle: EngineHandle): FileReceivedJson[];
  /** Secrets de clés à persister (IndexedDB) ; null en mode démo. */
  engineSecrets?(handle: EngineHandle): EngineSecrets | null;
  /** Restaure un moteur depuis des clés persistées ; null si indisponible. */
  restoreEngine?(identitySecret: string, dhSecret: string): EngineHandle | null;
}
