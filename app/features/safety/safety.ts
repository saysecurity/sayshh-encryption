// Safety numbers: compare them in person (or over a channel you trust) to be
// sure no one sits between you. Like Signal's, adapted to several devices:
// each person's half is SHA-512, iterated 5200 times, over their user ID and
// every device's signature key (sorted); 30 digits each, the two halves in
// a fixed order, 60 digits in 12 groups. A new device of either person
// gives a new number, and the app warns about the change.
import { ok } from '@/api/client';
import { b64u } from '@/lib/base64';
import { getApi, withSession } from '@/features/session/session';
import { vault, withVaultLock } from '@/features/vault/vault';

const ITERATIONS = 5200;
const enc = new TextEncoder();

function concat(parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { out.set(p, i); i += p.length; }
  return out;
}

const compare = (a: Uint8Array, b: Uint8Array) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return (a[i] ?? 0) - (b[i] ?? 0);
  return a.length - b.length;
};

/** One person's 30 digits. */
export async function half(userId: string, keys: Uint8Array[]): Promise<string> {
  const id = enc.encode(userId);
  const sorted = [...keys].sort(compare);
  const keyBytes = concat(sorted);
  let hash: Uint8Array = concat([new Uint8Array([0, 1]), keyBytes, id]);
  for (let i = 0; i < ITERATIONS; i++) hash = new Uint8Array(await crypto.subtle.digest('SHA-512', concat([hash, keyBytes])));
  let digits = '';
  for (let c = 0; c < 6; c++) {
    const v = hash.subarray(c * 5, c * 5 + 5).reduce((n, b) => n * 256 + b, 0);
    digits += String(v % 100000).padStart(5, '0');
  }
  return digits;
}

/** The shared 60-digit number (the same on both sides). */
export async function safetyNumber(a: { userId: string; keys: Uint8Array[] }, b: { userId: string; keys: Uint8Array[] }): Promise<string> {
  const [x, y] = await Promise.all([half(a.userId, a.keys), half(b.userId, b.keys)]);
  return a.userId < b.userId ? x + y : y + x;
}

export const groups = (n: string) => n.match(/.{5}/g) ?? [];

async function keysOf(userId: string): Promise<Uint8Array[]> {
  const r = await withSession(() => ok(getApi().GET('/v1/devices/of/{userId}', { params: { path: { userId } } })));
  return (r.devices ?? []).map((d) => b64u.decode(d.signatureKey ?? ''));
}

export interface SafetyState { number: string; verified: boolean; changed: boolean }

/** The current number with someone, noting when it changed since last seen (which clears "verified"). */
export async function check(me: string, peer: string): Promise<SafetyState> {
  const number = await safetyNumber({ userId: me, keys: await keysOf(me) }, { userId: peer, keys: await keysOf(peer) });
  return withVaultLock(async () => {
    const c = await vault().read();
    const old = c.safety[peer];
    const next = !old ? { seen: number, verified: false, changed: false }
      : old.seen === number ? old
      : { seen: number, verified: false, changed: true };
    if (next !== old) await vault().write({ ...c, safety: { ...c.safety, [peer]: next } });
    return { number, verified: next.verified, changed: next.changed };
  });
}

/** The last check of this person on this device (no network), or null. */
export async function lastSafety(peer: string): Promise<SafetyState | null> {
  const old = (await vault().read()).safety[peer];
  return old ? { number: old.seen, verified: old.verified, changed: old.changed } : null;
}

/** You compared the number and it matched (or you saw the change and moved on). */
export async function setVerified(peer: string, number: string, verified: boolean) {
  await withVaultLock(async () => {
    const c = await vault().read();
    await vault().write({ ...c, safety: { ...c.safety, [peer]: { seen: number, verified, changed: false } } });
  });
}
