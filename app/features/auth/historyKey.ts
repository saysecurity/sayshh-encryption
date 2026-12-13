// The history key encrypts the user's message archive. It is made on the
// device at sign-up and stored on the server only wrapped (encrypted) with a
// key derived from the OPAQUE export key, which never leaves the device. So
// only someone who knows the password can unwrap it.
//
// Wrap: HKDF-SHA-256(exportKey, info "secure-chat history-key wrap v1") →
// AES-256-GCM. Blob = version (1) || nonce (12) || ciphertext+tag (48).

import { b64u } from '@/lib/base64';

export { b64u };

const INFO = new TextEncoder().encode('secure-chat history-key wrap v1');
const VERSION = 1;


async function wrappingKey(exportKey: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', b64u.decode(exportKey), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: INFO }, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export function newHistoryKey(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

export async function wrap(historyKey: Uint8Array, exportKey: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await wrappingKey(exportKey), new Uint8Array(historyKey)));
  const out = new Uint8Array(1 + iv.length + ct.length);
  out.set([VERSION]); out.set(iv, 1); out.set(ct, 13);
  return b64u.encode(out);
}

export async function unwrap(blob: string, exportKey: string): Promise<Uint8Array> {
  const raw = b64u.decode(blob);
  if (raw[0] !== VERSION || raw.length !== 1 + 12 + 48) throw new Error('history key: unknown format');
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(1, 13) }, await wrappingKey(exportKey), raw.slice(13)));
}
