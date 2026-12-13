// Recovery key: for accounts without a password, the way to open message
// history on a new device when no other device is at hand. It is made on the
// device at sign-up, shown once, and never sent anywhere: the server keeps
// only the history key wrapped with it.
//
// Key: 20 random bytes (160 bits), shown as 32 Crockford base32 characters in
// groups of four. So much randomness needs no slow stretching: nobody can
// guess it, even with the wrapped copy in hand.
// Wrap: HKDF-SHA-256(key, salt 32 zero bytes, info "sayshh history-key recovery v1")
// → AES-256-GCM. Blob = version (1) || nonce (12) || ciphertext+tag (48), the
// same shape as the password-wrapped copy.

import { b64u } from '@/lib/base64';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford: no I, L, O, U
const BYTES = 20;
const INFO = new TextEncoder().encode('sayshh history-key recovery v1');
const VERSION = 1;

/** A new recovery key, formatted for showing: "ABCD-EFGH-…" (8 groups). */
export function newRecoveryKey(): string {
  return format(crypto.getRandomValues(new Uint8Array(BYTES)));
}

function format(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  return out.match(/.{4}/g)!.join('-');
}

/** The key's bytes from what the person typed (any case, spaces or dashes, O for 0, I or L for 1), or null. */
export function parseRecoveryKey(input: string): Uint8Array | null {
  const s = input.toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (s.length !== 32) return null;
  const out = new Uint8Array(BYTES);
  let bits = 0, value = 0, i = 0;
  for (const ch of s) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) return null;
    value = ((value << 5) | v) & 0xffff; bits += 5;
    if (bits >= 8) { out[i++] = (value >>> (bits - 8)) & 0xff; bits -= 8; }
  }
  return out;
}

async function wrappingKey(key: Uint8Array): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', new Uint8Array(key), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: INFO }, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** The history key wrapped with the recovery key (what the server stores). */
export async function wrapWithRecovery(historyKey: Uint8Array, recoveryKey: string): Promise<string> {
  const key = parseRecoveryKey(recoveryKey);
  if (!key) throw new Error('recovery key: bad format');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await wrappingKey(key), new Uint8Array(historyKey)));
  const out = new Uint8Array(1 + iv.length + ct.length);
  out.set([VERSION]); out.set(iv, 1); out.set(ct, 13);
  return b64u.encode(out);
}

/** The history key, or null if the recovery key is not the right one. */
export async function unwrapWithRecovery(blob: string, recoveryKey: string): Promise<Uint8Array | null> {
  const key = parseRecoveryKey(recoveryKey);
  if (!key) return null;
  const raw = b64u.decode(blob);
  if (raw[0] !== VERSION || raw.length !== 1 + 12 + 48) return null;
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(1, 13) }, await wrappingKey(key), raw.slice(13)));
  } catch {
    return null;
  }
}
