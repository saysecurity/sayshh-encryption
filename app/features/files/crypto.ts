// File encryption, on the device. Every file gets its own random 256-bit
// key. The file is cut into chunks of CHUNK plaintext bytes; each becomes
// AES-256-GCM(key, nonce = chunk index, aad = file ID + index + "last?").
// So chunks cannot be swapped, reordered, moved to another file, or cut off
// at the end without the receiver noticing.

export const TAG = 16;
/** Ciphertext chunk size on the server (the API default). */
export const CHUNK = 4 * 1024 * 1024;
export const PLAIN_CHUNK = CHUNK - TAG;
// The largest file any plan may allow (4 GiB); each member's own limit is
// their max_file_bytes value (Premium).
export const MAX_FILE = 4 * 1024 * 1024 * 1024;

const bs = (u: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(u);

function nonce(index: number): Uint8Array<ArrayBuffer> {
  const n = new Uint8Array(12);
  new DataView(n.buffer).setBigUint64(4, BigInt(index));
  return n;
}

function aad(fileId: string, index: number, last: boolean): Uint8Array<ArrayBuffer> {
  return bs(new TextEncoder().encode(`secure-chat file v1 ${fileId} ${index} ${last ? 'last' : 'more'}`));
}

export const newFileKey = () => crypto.getRandomValues(new Uint8Array(32));

const importKey = (raw: Uint8Array, use: KeyUsage) => crypto.subtle.importKey('raw', bs(raw), 'AES-GCM', false, [use]);

/** Number of chunks and the ciphertext size for a plaintext of `size` bytes. */
export function layout(size: number): { chunks: number; cipherSize: number } {
  const chunks = Math.max(1, Math.ceil(size / PLAIN_CHUNK));
  return { chunks, cipherSize: size + chunks * TAG };
}

export async function encryptChunk(key: Uint8Array, fileId: string, index: number, last: boolean, plain: Uint8Array): Promise<Uint8Array> {
  const k = await importKey(key, 'encrypt');
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce(index), additionalData: aad(fileId, index, last) }, k, bs(plain)));
}

export async function decryptChunk(key: Uint8Array, fileId: string, index: number, last: boolean, cipher: Uint8Array): Promise<Uint8Array> {
  const k = await importKey(key, 'decrypt');
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce(index), additionalData: aad(fileId, index, last) }, k, bs(cipher)));
}

/**
 * The ID of a file sent in one request: worked out from your account, the chat
 * and a random value, so nobody else can ever put another file under it. The
 * server checks it.
 */
export async function wholeFileId(userId: string, chatId: string, nonce: Uint8Array): Promise<string> {
  const raw = (id: string) => Uint8Array.from(id.replace(/-/g, '').match(/../g) ?? [], (h) => parseInt(h, 16));
  const parts = [new TextEncoder().encode('sayshh whole file v1'), raw(userId), raw(chatId), nonce];
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { all.set(p, at); at += p.length; }
  const id = new Uint8Array(await crypto.subtle.digest('SHA-256', all)).subarray(0, 16);
  id[6] = ((id[6] ?? 0) & 0x0f) | 0x40;
  id[8] = ((id[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(id, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
