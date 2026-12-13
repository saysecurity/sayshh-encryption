// The passcode: a 4-digit PIN or a longer passcode. Argon2id turns it into
// the key that wraps the vault's store key, so the vault cannot be opened
// without it. Wrong tries are slowed down; the optional wipe is in vault.ts.
import { argon2idAsync } from '@noble/hashes/argon2.js';

/** Argon2id parameters, stored with each vault so they can be raised later. */
export const KDF = { t: 3, m: 65536, p: 1 } as const;
export type KdfParams = { t: number; m: number; p: number };

export function validPasscode(p: string): boolean {
  return /^\d{4,}$/.test(p) || p.length >= 6;
}

export async function passcodeKey(passcode: string, salt: Uint8Array, kdf: KdfParams = KDF): Promise<CryptoKey> {
  const raw = await argon2idAsync(passcode.normalize('NFKC'), salt, { ...kdf, dkLen: 32 });
  try {
    return await crypto.subtle.importKey('raw', new Uint8Array(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
  } finally {
    raw.fill(0);
  }
}

/** Seconds to wait before the next try, after `failures` wrong ones in a row. */
export function delayAfter(failures: number): number {
  if (failures < 3) return 0;
  return Math.min(30 * 2 ** (failures - 3), 3600); // 30 s, 1 min, 2 min … up to 1 hour
}

export const WIPE_AFTER = 10;
