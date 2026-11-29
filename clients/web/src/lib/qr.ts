// Partage de bundle public par QR code.
//
// Format compact, vérifiable hors bande (safety number) :
//   dring:v1:<identity 32o hex><dh_static 32o hex><signature 64o hex>

import type { IdentityBundleJson } from './bridge/types';

export const BUNDLE_PREFIX = 'dring:v1:';

export function bundleToPayload(bundle: IdentityBundleJson): string {
  return BUNDLE_PREFIX + bundle.identity + bundle.dhStatic + bundle.signature;
}

export function parseBundlePayload(payload: string): IdentityBundleJson | null {
  const trimmed = payload.trim();
  if (!trimmed.startsWith(BUNDLE_PREFIX)) return null;
  const hex = trimmed.slice(BUNDLE_PREFIX.length).toLowerCase();
  if (!/^[0-9a-f]+$/.test(hex)) return null;
  const identity = hex.slice(0, 64);
  const dhStatic = hex.slice(64, 128);
  const signature = hex.slice(128, 256);
  if (identity.length !== 64 || dhStatic.length !== 64 || signature.length !== 128) {
    return null;
  }
  return { identity, dhStatic, signature };
}
