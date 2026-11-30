// Partage de bundle public par QR code.
//
// Format v2 (X3DH complet, spéc Signal) :
//   dring:v2:<identity 64><dh_static 64><signature 128>
//            <signed_prekey 64><signed_prekey_sig 128>
//            <one_time_prekey 64><one_time_prekey_id 16>
//   (hexadécimal ; one_time_prekey = 64 zéros si le lot est épuisé,
//    identifiant OPK en hexadécimal 16 caractères)
// Format v1 (ancien, sans prekeys) : encore lisible, sans Signed PreKey.

import type { IdentityBundleJson } from './bridge/types';

export const BUNDLE_PREFIX = 'dring:v2:';
const V1_PREFIX = 'dring:v1:';

export function bundleToPayload(bundle: IdentityBundleJson): string {
  if (!bundle.signedPrekey || !bundle.signedPrekeySignature) {
    // Ancien bundle sans prekeys : format v1.
    return V1_PREFIX + bundle.identity + bundle.dhStatic + bundle.signature;
  }
  const opk = bundle.oneTimePrekey ?? '0'.repeat(64);
  const opkId = BigInt(bundle.oneTimePrekeyId ?? '0').toString(16).padStart(16, '0');
  return (
    BUNDLE_PREFIX +
    bundle.identity +
    bundle.dhStatic +
    bundle.signature +
    bundle.signedPrekey +
    bundle.signedPrekeySignature +
    opk +
    opkId
  );
}

export function parseBundlePayload(payload: string): IdentityBundleJson | null {
  const trimmed = payload.trim();
  if (trimmed.startsWith(V1_PREFIX)) {
    const hex = trimmed.slice(V1_PREFIX.length).toLowerCase();
    if (!/^[0-9a-f]+$/.test(hex) || hex.length !== 256) return null;
    return {
      identity: hex.slice(0, 64),
      dhStatic: hex.slice(64, 128),
      signature: hex.slice(128, 256)
    };
  }
  if (!trimmed.startsWith(BUNDLE_PREFIX)) return null;
  const hex = trimmed.slice(BUNDLE_PREFIX.length).toLowerCase();
  // 64+64+128+64+128+64+16 = 528 caractères hexadécimaux.
  if (!/^[0-9a-f]+$/.test(hex) || hex.length !== 528) return null;
  const opkHex = hex.slice(448, 512);
  const opkIdHex = hex.slice(512, 528);
  const hasOpk = !/^0+$/.test(opkHex);
  return {
    identity: hex.slice(0, 64),
    dhStatic: hex.slice(64, 128),
    signature: hex.slice(128, 256),
    signedPrekey: hex.slice(256, 320),
    signedPrekeySignature: hex.slice(320, 448),
    oneTimePrekey: hasOpk ? opkHex : null,
    oneTimePrekeyId: hasOpk ? BigInt('0x' + opkIdHex).toString() : null
  };
}
