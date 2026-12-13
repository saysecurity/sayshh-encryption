// Profile encryption. Each stored part (name, bio, a photo) is
//   1 || salt (16) || nonce (12) || AES-256-GCM(key, data, aad = user + part)
// The owner's key is HKDF(history key, salt, part), so any of the owner's
// devices can open it while the server cannot; a new salt means a new key.
// Others get the 32-byte key itself, inside an encrypted chat message.

const enc = new TextEncoder();
const bs = (u: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(u);
export type Part = 'name' | 'bio' | 'photo';

const aad = (userId: string, part: Part) => bs(enc.encode(`secure-chat profile v1 ${userId} ${part}`));

/** The key for a part, from the owner's history key and the blob's salt. */
export async function ownKey(historyKey: Uint8Array, salt: Uint8Array, part: Part): Promise<Uint8Array> {
  const ikm = await crypto.subtle.importKey('raw', bs(historyKey), 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: bs(salt), info: bs(enc.encode(`secure-chat profile key v1 ${part}`)) }, ikm, 256);
  return new Uint8Array(bits);
}

export function saltOf(blob: Uint8Array): Uint8Array {
  if (blob[0] !== 1 || blob.length < 1 + 16 + 12 + 16) throw new Error('profile: unknown format');
  return blob.slice(1, 17);
}

export async function seal(historyKey: Uint8Array, userId: string, part: Part, data: Uint8Array): Promise<{ blob: Uint8Array; key: Uint8Array }> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await ownKey(historyKey, salt, part);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const k = await crypto.subtle.importKey('raw', bs(key), 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(userId, part) }, k, bs(data)));
  const blob = new Uint8Array(1 + 16 + 12 + ct.length);
  blob.set([1]); blob.set(salt, 1); blob.set(iv, 17); blob.set(ct, 29);
  return { blob, key };
}

export async function open(key: Uint8Array, userId: string, part: Part, blob: Uint8Array): Promise<Uint8Array> {
  saltOf(blob);
  const k = await crypto.subtle.importKey('raw', bs(key), 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bs(blob.subarray(17, 29)), additionalData: aad(userId, part) }, k, bs(blob.subarray(29))));
}
