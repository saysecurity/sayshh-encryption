// The vault: everything secret this device keeps (its MLS state, the
// history key, its device ID), encrypted at rest.
//
// A random 32-byte store key encrypts the contents (AES-256-GCM, bound to
// the user's ID). The store key itself is kept only wrapped:
//  - no passcode: by a non-extractable browser key (stops other code and
//    casual reads of the browser's files; not a determined attacker with the
//    disk); in the desktop app, by a random key kept in the system keychain
//    (macOS Keychain, Windows Credential Manager, Linux Secret Service), or
//  - passcode: by a key from Argon2id(passcode). Nothing is readable while
//    locked; the store key exists only in memory while unlocked.
import { delayAfter, KDF, passcodeKey, WIPE_AFTER, type KdfParams } from './passcode';
import { indexedDbStorage, type VaultStorage } from './storage';
import { b64 as base64 } from '@/lib/base64';
import { DESKTOP } from '@/platform';
import { cache } from '@/features/messaging/cache';

const VERSION = 1;

interface Meta {
  v: number;
  userId: string;
  mode: 'device' | 'passcode';
  kek?: CryptoKey;            // mode device: the non-extractable wrapping key
  keychain?: boolean;         // mode device, desktop app: the wrapping key is in the system keychain
  salt?: Uint8Array;          // mode passcode
  kdf?: KdfParams;            // mode passcode
  wrapped: Uint8Array;        // nonce || AES-GCM(store key)
  failures: number;           // wrong passcodes in a row
  lastFailure: number;        // ms since epoch
  autoLock: number;           // seconds of inactivity; 0 = when the tab is hidden
  wipeAfterFailures: boolean;
}

export interface Contents {
  historyKey: Uint8Array | null;
  deviceId: string | null;
  deviceState: Uint8Array | null;
  lastResortUploaded: boolean;
  /** Inbox items up to this sequence number are already applied to deviceState. */
  inboxSeq: number;
  /** Per chat: I have read up to `read`; the other person has read up to `peerRead` (ms). */
  marks: Record<string, { read?: number; peerRead?: number; peerDelivered?: number }>;
  /** Unsent text per chat (kept only here, encrypted). */
  drafts: Record<string, string>;
  /** History entries (already sealed with the history key) not yet stored on the server. */
  pendingArchive: { chatId: string; messageId: string; blob: string }[];
  /** This device's preferences. */
  /** since: when this device started (messages older than that count as read here). */
  prefs: { autoPhotos?: boolean; inApp?: boolean; reactions?: boolean; badgeMuted?: boolean; sound?: string; since?: number };
  /** Profile keys others shared with this user, by their user ID (base64url keys). */
  profileKeys: Record<string, ProfileKeys>;
  /** Per chat: what this user's profile keys looked like when last shared there. */
  profileShared: Record<string, string>;
  /** Per person: the safety number last seen, whether you verified it, and whether it changed since. */
  safety: Record<string, { seen: string; verified: boolean; changed: boolean }>;
  /** Each anonymous profile's own device keys and messaging state (see PersonaVault). */
  personas: Record<string, PersonaState>;
  /** People's names as last opened here (shown at once at the next start, then refreshed). */
  peerNames?: Record<string, { name?: string; first?: string; last?: string }>;
  /** Messages pinned only for me, by chat (kept on this device; never sent to anyone). */
  myPins?: Record<string, string[]>;
  /** Who each chat is with, as first seen here (null: only you). The server can never change it. */
  chatPeers?: Record<string, string | null>;
}

/** What an anonymous profile keeps apart from the account: its own device and messaging state. */
export type PersonaState = Omit<Contents, 'historyKey' | 'prefs' | 'personas' | 'peerNames' | 'myPins' | 'chatPeers'>;
const EMPTY_PERSONA: PersonaState = { deviceId: null, deviceState: null, lastResortUploaded: false, inboxSeq: 0, marks: {}, profileKeys: {}, profileShared: {}, safety: {}, drafts: {}, pendingArchive: [] };

export interface ProfileKeys { name?: string; bio?: string; photo?: { id: string; key: string } }

const EMPTY: Contents = { historyKey: null, deviceId: null, deviceState: null, lastResortUploaded: false, inboxSeq: 0, marks: {}, profileKeys: {}, profileShared: {}, safety: {}, drafts: {}, pendingArchive: [], prefs: {}, personas: {} };

export type VaultStatus = 'missing' | 'locked' | 'unlocked';
export type AutoLock = 60 | 300 | 3600 | 18000 | 0;
export const DEFAULT_AUTO_LOCK: AutoLock = 3600;

export class WrongPasscode extends Error {
  constructor(public failures: number, public waitSeconds: number) { super('The passcode is not correct.'); this.name = 'WrongPasscode'; }
}
export class TooSoon extends Error {
  constructor(public waitSeconds: number) { super(`Try again in ${waitSeconds} s.`); this.name = 'TooSoon'; }
}
export class Wiped extends Error {
  constructor() { super('Too many wrong passcodes. This device was signed out.'); this.name = 'Wiped'; }
}

const enc = new TextEncoder();
const aad = (userId: string, what: string) => enc.encode(`secure-chat vault v${VERSION} ${what} ${userId}`);

/** A copy backed by a plain ArrayBuffer, as Web Crypto's types require. */
const bs = (u: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(u);

async function seal(key: CryptoKey, data: Uint8Array, ad: Uint8Array): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: bs(ad) }, key, bs(data)));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv);
  out.set(ct, 12);
  return out;
}

async function open(key: CryptoKey, blob: Uint8Array, ad: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bs(blob.subarray(0, 12)), additionalData: bs(ad) }, key, bs(blob.subarray(12))));
}

const aes = (raw: Uint8Array) => crypto.subtle.importKey('raw', new Uint8Array(raw), 'AES-GCM', false, ['encrypt', 'decrypt']);
const newKek = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

/** The desktop app's wrapping key: 32 random bytes kept in the system keychain (made on first use). */
async function keychainKek(): Promise<CryptoKey> {
  const { invoke } = await import('@tauri-apps/api/core');
  const raw = base64.decode(await invoke<string>('vault_key'));
  try { return await aes(raw); } finally { raw.fill(0); }
}

/** The no-passcode wrapping: the keychain in the desktop app, a browser key on the web. */
async function deviceWrap(): Promise<{ kek: CryptoKey; field: Pick<Meta, 'kek' | 'keychain'> }> {
  if (DESKTOP) return { kek: await keychainKek(), field: { keychain: true } };
  const kek = await newKek();
  return { kek, field: { kek } };
}

// Contents are encoded as JSON with base64 byte fields.
const b64 = (b: Uint8Array) => base64.encode(b);
const unb64 = (s: string) => base64.decode(s);
type EncodedState = { d: string | null; s: string | null; l: boolean; q?: number; m?: Contents['marks']; p?: Contents['profileKeys']; ps?: Contents['profileShared']; sf?: Contents['safety']; dr?: Contents['drafts']; pa?: Contents['pendingArchive'] };
const encodeState = (c: PersonaState): EncodedState => ({ d: c.deviceId, s: c.deviceState && b64(c.deviceState), l: c.lastResortUploaded, q: c.inboxSeq, m: c.marks, p: c.profileKeys, ps: c.profileShared, sf: c.safety, dr: c.drafts, pa: c.pendingArchive });
const decodeState = (o: EncodedState): PersonaState => ({ deviceId: o.d, deviceState: o.s ? unb64(o.s) : null, lastResortUploaded: !!o.l, inboxSeq: o.q ?? 0, marks: o.m ?? {}, profileKeys: o.p ?? {}, profileShared: o.ps ?? {}, safety: o.sf ?? {}, drafts: o.dr ?? {}, pendingArchive: o.pa ?? [] });

function encode(c: Contents): Uint8Array {
  return enc.encode(JSON.stringify({
    ...encodeState(c), h: c.historyKey && b64(c.historyKey), pf: c.prefs, pn: c.peerNames, mp: c.myPins, cp: c.chatPeers,
    an: Object.fromEntries(Object.entries(c.personas ?? {}).map(([id, st]) => [id, encodeState(st)])),
  }));
}
function decode(b: Uint8Array): Contents {
  const o = JSON.parse(new TextDecoder().decode(b)) as EncodedState & { h: string | null; pf?: Contents['prefs']; an?: Record<string, EncodedState>; pn?: Contents['peerNames']; mp?: Contents['myPins']; cp?: Contents['chatPeers'] };
  return {
    ...decodeState(o), historyKey: o.h ? unb64(o.h) : null, prefs: o.pf ?? {}, peerNames: o.pn ?? {}, myPins: o.mp ?? {}, ...(o.cp ? { chatPeers: o.cp } : {}),
    personas: Object.fromEntries(Object.entries(o.an ?? {}).map(([id, st]) => [id, decodeState(st)])),
  };
}

/** One vault per browser profile and origin, for the signed-in user. */
export class Vault {
  private storeKey: CryptoKey | null = null;
  private rawStoreKey: Uint8Array | null = null;
  private meta: Meta | null = null;
  private channel: BroadcastChannel | null = null;
  private listeners = new Set<(s: VaultStatus) => void>();

  constructor(private storage: VaultStorage = indexedDbStorage) {
    if (typeof BroadcastChannel !== 'undefined') {
      this.channel = new BroadcastChannel('sc-vault');
      // Locking or wiping in one tab locks or wipes every tab.
      this.channel.onmessage = (e: MessageEvent<string>) => {
        if (e.data === 'lock' || e.data === 'wiped') this.forget(e.data === 'wiped' ? 'missing' : 'locked');
      };
    }
  }

  onChange(fn: (s: VaultStatus) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private forget(status: VaultStatus) {
    this.rawStoreKey?.fill(0);
    this.rawStoreKey = null;
    this.storeKey = null;
    if (status === 'missing') this.meta = null;
    this.listeners.forEach((fn) => fn(status));
  }

  get status(): VaultStatus {
    return this.storeKey ? 'unlocked' : this.meta ? 'locked' : 'missing';
  }

  get hasPasscode(): boolean { return this.meta?.mode === 'passcode'; }
  get autoLock(): number { return this.meta?.autoLock ?? DEFAULT_AUTO_LOCK; }
  get wipeAfterFailures(): boolean { return !!this.meta?.wipeAfterFailures; }

  /** At login: a new, empty vault for this user (any older one is wiped). */
  async create(userId: string, historyKey: Uint8Array | null): Promise<void> {
    await this.storage.clear();
    if (typeof indexedDB !== 'undefined') await cache.clear();
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const { kek, field } = await deviceWrap();
    this.meta = {
      v: VERSION, userId, mode: 'device', ...field, wrapped: await seal(kek, raw, aad(userId, 'store-key')),
      failures: 0, lastFailure: 0, autoLock: DEFAULT_AUTO_LOCK, wipeAfterFailures: false,
    };
    this.rawStoreKey = raw;
    this.storeKey = await aes(raw);
    await this.storage.put('meta', this.meta);
    await this.write({ ...EMPTY, historyKey });
  }

  /** Opens the vault for this user: unlocked if there is no passcode, otherwise locked. */
  async open(userId: string): Promise<VaultStatus> {
    const meta = await this.storage.get<Meta>('meta');
    if (!meta || meta.v !== VERSION || meta.userId !== userId) {
      this.meta = null;
      return 'missing';
    }
    this.meta = meta;
    if (meta.mode === 'device' && (meta.kek || meta.keychain) && !this.storeKey) {
      const kek = meta.kek ?? await keychainKek();
      const raw = await open(kek, meta.wrapped, aad(userId, 'store-key'));
      this.rawStoreKey = raw;
      this.storeKey = await aes(raw);
    }
    return this.status;
  }

  /** Seconds until another passcode try is allowed (0 = now). */
  waitSeconds(now = Date.now()): number {
    if (!this.meta) return 0;
    const wait = delayAfter(this.meta.failures) - Math.floor((now - this.meta.lastFailure) / 1000);
    return Math.max(0, wait);
  }

  async unlock(passcode: string): Promise<void> {
    // One count of wrong tries for every tab: read it fresh under the lock.
    return withVaultLock(() => this.tryUnlock(passcode));
  }

  private async tryUnlock(passcode: string): Promise<void> {
    const fresh = await this.storage.get<Meta>('meta');
    if (!fresh) throw new Wiped();
    this.meta = fresh;
    const meta = fresh;
    if (meta.mode !== 'passcode' || !meta.salt) throw new Error('vault: no passcode set');
    const wait = this.waitSeconds();
    if (wait > 0) throw new TooSoon(wait);
    let raw: Uint8Array;
    try {
      raw = await open(await passcodeKey(passcode, meta.salt, meta.kdf), meta.wrapped, aad(meta.userId, 'store-key'));
    } catch {
      meta.failures += 1;
      meta.lastFailure = Date.now();
      if (meta.wipeAfterFailures && meta.failures >= WIPE_AFTER) {
        await this.wipeNow();
        throw new Wiped();
      }
      await this.storage.put('meta', meta);
      throw new WrongPasscode(meta.failures, delayAfter(meta.failures));
    }
    meta.failures = 0;
    meta.lastFailure = 0;
    await this.storage.put('meta', meta);
    this.rawStoreKey = raw;
    this.storeKey = await aes(raw);
    this.listeners.forEach((fn) => fn('unlocked'));
  }

  /** Locks this and every other tab (only meaningful with a passcode). */
  lock(): void {
    if (!this.hasPasscode) return;
    this.forget('locked');
    this.channel?.postMessage('lock');
  }

  private unlocked(): { key: CryptoKey; raw: Uint8Array; meta: Meta } {
    if (!this.storeKey || !this.rawStoreKey || !this.meta) throw new Error('vault: locked');
    return { key: this.storeKey, raw: this.rawStoreKey, meta: this.meta };
  }

  async setPasscode(passcode: string): Promise<void> {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await passcodeKey(passcode, salt); // slow on purpose: before taking the lock
    await withVaultLock(async () => {
      const { meta } = this.unlocked();
      const contents = await this.read();
      // A new store key: the old one was wrapped without a passcode, and a
      // deleted copy of that may linger on the disk. It opens nothing written
      // from now on (lingering copies from before still open with it).
      const raw = crypto.getRandomValues(new Uint8Array(32));
      const wrapped = await seal(key, raw, aad(meta.userId, 'store-key'));
      const next: Meta = { ...meta, mode: 'passcode', salt, kdf: { ...KDF }, wrapped, failures: 0, lastFailure: 0 };
      delete next.kek;
      delete next.keychain;
      const storeKey = await aes(raw);
      const data = await seal(storeKey, encode(contents), aad(meta.userId, 'contents'));
      await this.storage.putAll({ meta: next, data });
      this.meta = next;
      this.rawStoreKey?.fill(0);
      this.rawStoreKey = raw;
      this.storeKey = storeKey;
    });
    // Other tabs still hold the old key: they lock, and open with the passcode.
    this.channel?.postMessage('lock');
  }

  async removePasscode(): Promise<void> {
    const { raw, meta } = this.unlocked();
    const { kek, field } = await deviceWrap();
    this.meta = { v: meta.v, userId: meta.userId, mode: 'device', ...field, wrapped: await seal(kek, raw, aad(meta.userId, 'store-key')),
      failures: 0, lastFailure: 0, autoLock: meta.autoLock, wipeAfterFailures: false };
    await this.storage.put('meta', this.meta);
  }

  async setOptions(o: { autoLock?: AutoLock; wipeAfterFailures?: boolean }): Promise<void> {
    const { meta } = this.unlocked();
    if (o.autoLock !== undefined) meta.autoLock = o.autoLock;
    if (o.wipeAfterFailures !== undefined) meta.wipeAfterFailures = o.wipeAfterFailures;
    await this.storage.put('meta', meta);
  }

  async read(): Promise<Contents> {
    const { key, meta } = this.unlocked();
    const blob = await this.storage.get<Uint8Array>('data');
    if (!blob) return { ...EMPTY };
    return decode(await open(key, blob, aad(meta.userId, 'contents')));
  }

  async write(c: Contents): Promise<void> {
    const { key, meta } = this.unlocked();
    await this.storage.put('data', await seal(key, encode(c), aad(meta.userId, 'contents')));
  }

  /** Read, change and write back, one change at a time across all tabs. */
  async update<T>(fn: (c: Contents) => Promise<{ contents: Contents; result: T }>): Promise<T> {
    const run = async () => {
      const { contents, result } = await fn(await this.read());
      await this.write(contents);
      return result;
    };
    return withVaultLock(run);
  }

  /** Deletes everything on this device (logout, forgotten passcode, too many wrong tries). */
  async wipe(): Promise<void> { return this.wipeNow(); }

  private async wipeNow(): Promise<void> {
    this.forget('missing');
    await this.storage.clear();
    if (typeof indexedDB !== 'undefined') await cache.clear(); // the message cache goes with it
    this.channel?.postMessage('wiped');
  }
}

/**
 * The one lock for every read-change-write of the vault's contents, in all
 * tabs. Never take it twice (Web Locks are not re-entrant).
 */
export function withVaultLock<T>(fn: () => Promise<T>): Promise<T> {
  if (typeof navigator !== 'undefined' && navigator.locks) return navigator.locks.request('sc-vault-write', fn) as Promise<T>;
  return fn();
}

let shared: Vault | undefined;
/** The browser's vault (one per tab, kept in step with the others). */
export function vault(): Vault {
  shared ??= new Vault();
  return shared;
}

/** What the messaging code needs from a vault. */
export type VaultLike = Pick<Vault, 'read' | 'write' | 'update'>;

/**
 * An anonymous profile's slot inside the account's vault: the same
 * encrypted storage and lock, its own device keys and messaging state, the
 * account's history key (history is sealed by this person either way).
 * Callers write only while holding the vault lock, as with the vault itself.
 */
export class PersonaVault implements VaultLike {
  constructor(private readonly id: string, private readonly main: Vault = vault()) {}

  async read(): Promise<Contents> {
    const c = await this.main.read();
    return { ...EMPTY_PERSONA, ...(c.personas[this.id] ?? {}), historyKey: c.historyKey, prefs: c.prefs, personas: {} };
  }

  async write(x: Contents): Promise<void> {
    const c = await this.main.read();
    const { historyKey: _h, prefs: _p, personas: _a, ...state } = x;
    await this.main.write({ ...c, personas: { ...c.personas, [this.id]: state } });
  }

  async update<T>(fn: (c: Contents) => Promise<{ contents: Contents; result: T }>): Promise<T> {
    return withVaultLock(async () => {
      const { contents, result } = await fn(await this.read());
      await this.write(contents);
      return result;
    });
  }
}
