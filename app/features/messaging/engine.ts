// The messaging engine: chats, sending, the inbox and history. The server
// only relays MLS bytes; everything readable happens here, on this device.
//
// Inbox rule: an item is decrypted, stored in the user's encrypted history,
// then this device's MLS state is saved together with "applied up to item
// N" in one vault write, and only then acknowledged. A crash at any point
// neither loses a message nor applies one twice.
import { ApiError, ok } from '@/api/client';
import type { Device } from '@/crypto/core';
import { b64u } from '@/lib/base64';
import { getApi, withSession } from '@/features/session/session';
import { PersonaVault, vault, withVaultLock, type Contents, type VaultLike } from '@/features/vault/vault';
import { download, fileOwner, upload, type Attachment } from '@/features/files/transfer';
import type { Prepared } from '@/features/files/prepare';
import { bytesUuid, decodeContent, encodeContent, fold, MAX_EMOJI_REFS, MAX_FILES, MAX_TEXT, type EmojiRef, type Op, type Quote, openEntry, sealEntry, uuidBytes, type Content, type Entry } from './content';
import { forgetKeys, type LiveItem } from './live';
import { allowedKeys, forgetProfile, markShared, myProfile, onPeerRefreshed } from '@/features/profile/profile';
import type { ProfileKeys } from '@/features/vault/vault';
import { readDevice, saveNow, TryLater, withDevice } from './mls';
import { refreshSharing, sharing, sharingNow } from './privacy';
import { t } from '@/i18n';
import type { Badges } from '@/ui/Badges';
import { cache } from './cache';

export interface ChatSummary {
  id: string;
  /** The identity this chat is yours as: null for you, or one of your anonymous profiles' IDs. */
  as: string | null;
  /** Your user ID in this chat (yours, or the anonymous profile's). */
  me: string;
  kind: 'direct' | 'self' | 'group';
  peer: { id: string; username: string; badges?: Badges } | null;
  epoch: number;
  autoDeleteSeconds: number;
  pinned: boolean;
  archived: boolean;
  mutedUntil: string | null;
  /** You marked it as unread (cleared when you open it). */
  markedUnread: boolean;
  devices: { deviceId: string; userId: string }[];
  /** The chat's join details for its current epoch are published (for members' new devices). */
  joinInfo: boolean;
}

/** A message request between you and the other person of a chat. */
export interface PendingRequest { id: string; userId: string; direction: 'incoming' | 'outgoing' }

interface Me { userId: string; deviceId: string }
let me: Me | null = null;

/** Called once the device is registered (see e2ee/device.ts). */
export function startMessaging(user: Me) {
  if (me?.userId !== user.userId) { chatPeers.clear(); peersReady = null; }
  me = user;
  void sharing().catch(() => undefined);
}

// ---- Identities: you, and your anonymous profiles ----
//
// An anonymous profile is a separate identity with its own device keys (kept
// in its own slot of the vault) and its own inbox; the server lets this login
// act as it only on conversation routes. `as` is null for you, or the
// profile's ID. Each chat remembers whose it is, so every call about it
// acts as the right identity.
type As = string | null;
const personas = new Map<string, Me>();
const personaVaults = new Map<string, PersonaVault>();
const chatOwner = new Map<string, string>();

/** Starts messaging as one of your anonymous profiles (its device is registered). */
export function addPersona(id: string, deviceId: string) {
  personas.set(id, { userId: id, deviceId });
}
/** The anonymous profiles messaging runs as on this device. */
export const personaIds = () => [...personas.keys()];
/** Whether this user ID is you or one of your anonymous profiles. */
export const isMine = (userId: string) => userId === me?.userId || personas.has(userId);

function self(as: As = null): Me {
  if (as) {
    const p = personas.get(as);
    if (!p) throw new Error('anonymous profile not started');
    return p;
  }
  if (!me) throw new Error('messaging not started');
  return me;
}
const api = (as: As = null) => getApi(as);
function vaultFor(as: As = null): VaultLike {
  if (!as) return vault();
  let v = personaVaults.get(as);
  if (!v) { v = new PersonaVault(as); personaVaults.set(as, v); }
  return v;
}
/** Whose a chat is (asked by calls that only have its ID). */
const asOf = (chatId: string): As => chatOwner.get(chatId) ?? null;
const identities = (): As[] => [null, ...personas.keys()];
/** Remembers that an anonymous profile's entries' files are fetched as that profile. */
function ownFiles(entries: Entry[], as: As) {
  if (as) for (const e of entries) for (const f of e.files ?? []) fileOwner.set(f.fileId, as);
}

// ---- Events for the screens ----

type Events = {
  message: Entry;
  revoked: { chatId: string; messageId: string };
  cleared: { chatId: string };
  read: { chatId: string; upTo: number };
  profile: { userId: string };
  chats: undefined;
};
const bus = new EventTarget();
export function on<K extends keyof Events>(type: K, fn: (detail: Events[K]) => void): () => void {
  const h = (e: Event) => fn((e as CustomEvent<Events[K]>).detail);
  bus.addEventListener(type, h);
  return () => bus.removeEventListener(type, h);
}
const emit = <K extends keyof Events>(type: K, detail: Events[K]) => bus.dispatchEvent(new CustomEvent(type, { detail }));

// ---- Chats ----

type ApiChat = { id?: string; kind?: string; epoch?: number; autoDeleteSeconds?: number; pinned?: boolean; archived?: boolean; mutedUntil?: string | null; markedUnread?: boolean; members?: { id?: string; username?: string; badges?: Badges }[]; devices?: { deviceId?: string; userId?: string }[]; joinInfo?: boolean };

// ---- Who each chat is with ----
//
// Kept on this device from the first time a chat is seen, in the vault. The
// server only says what is new: it can never swap the person in a chat you
// have, nor add a third one (see belongs): nobody else's device is encrypted
// to, and nothing from anybody else is shown.
const chatPeers = new Map<string, string | null>();
let peersReady: Promise<void> | null = null;

/** Loads the pins (once); a device from before them takes them from its own saved chat list. */
function loadPeers(): Promise<void> {
  peersReady ??= (async () => {
    const c = await vault().read();
    for (const [id, p] of Object.entries(c.chatPeers ?? {})) chatPeers.set(id, p);
    if (c.chatPeers || !c.historyKey) return;
    for (const x of (await cache.readList<ChatSummary>(c.historyKey).catch(() => null)) ?? []) {
      if (x.kind === 'self') pinPeer(x.id, null); else if (x.peer?.id) pinPeer(x.id, x.peer.id);
    }
  })().catch((e: unknown) => { peersReady = null; throw e; });
  return peersReady;
}

let savingPeers = false;
function pinPeer(chatId: string, peer: string | null) {
  if (chatPeers.has(chatId)) return;
  chatPeers.set(chatId, peer);
  if (savingPeers) return;
  savingPeers = true;
  void withVaultLock(async () => {
    savingPeers = false;
    const c = await vault().read();
    // What was saved first wins (another tab may have pinned meanwhile).
    const all = { ...Object.fromEntries(chatPeers), ...c.chatPeers };
    for (const [id, p] of Object.entries(all)) chatPeers.set(id, p);
    await vault().write({ ...c, chatPeers: all });
  }).catch(() => { savingPeers = false; });
}

/** Whether this person is in the chat: you (as its identity) or the one it is with. */
async function belongs(chatId: string, userId: string, as: As): Promise<boolean> {
  if (userId === self(as).userId) return true;
  await loadPeers();
  if (!chatPeers.has(chatId)) {
    try { await getChat(chatId, as); } catch (e) { if (gone(e)) return false; throw new TryLater(e); }
  }
  return !!userId && chatPeers.get(chatId) === userId;
}

/** The server answered that it isn't there for you (anything else may work later). */
const gone = (e: unknown) => e instanceof ApiError && [403, 404, 410].includes(e.status);

/** Needs loadPeers() first. */
function summary(c: ApiChat, as: As = null): ChatSummary {
  const mine = self(as).userId;
  const said = c.kind === 'self' ? undefined : c.members?.find((m) => m.id !== mine);
  if (c.id && c.kind === 'self') pinPeer(c.id, null);
  else if (c.id && said?.id) pinPeer(c.id, said.id);
  const pinned = c.id ? chatPeers.get(c.id) : undefined;
  const peer = !pinned ? undefined : said?.id === pinned ? said : { id: pinned, username: '' };
  if (as && c.id) chatOwner.set(c.id, as);
  return {
    id: c.id ?? '', as, me: mine, kind: pinned === null ? 'self' : pinned ? 'direct' : (c.kind ?? 'direct') as ChatSummary['kind'], epoch: c.epoch ?? 0, autoDeleteSeconds: c.autoDeleteSeconds ?? 0,
    pinned: !!c.pinned, archived: !!c.archived, mutedUntil: c.mutedUntil ?? null, markedUnread: !!c.markedUnread,
    peer: !peer ? null : { id: peer.id ?? '', username: peer.username ?? '', badges: peer.badges },
    devices: (c.devices ?? []).map((d) => ({ deviceId: d.deviceId ?? '', userId: d.userId ?? '' })),
    joinInfo: !!c.joinInfo,
  };
}

/** Saved Messages' chat ID (your own devices only): read positions are shared through it. */
let savedChatId: string | null = null;

/** Your chats, and those of your anonymous profiles (each marked with `as`). */
/** The chat list as last seen on this device (instant; null when none). */
export async function cachedChats(): Promise<ChatSummary[] | null> {
  const { historyKey } = await vault().read().catch(() => ({ historyKey: null }));
  if (!historyKey) return null;
  const list = await cache.readList<ChatSummary>(historyKey);
  // Only identities still on this login (an anonymous profile may be gone).
  const ids = new Set(identities());
  const out = list?.filter((c) => ids.has(c.as)) ?? null;
  for (const c of out ?? []) if (c.as) chatOwner.set(c.id, c.as);
  return out;
}

// Cache writes one after another, so two arrivals never overwrite each other.
let cacheQueue: Promise<unknown> = Promise.resolve();
const cacheStep = (fn: (historyKey: Uint8Array) => Promise<void>) => {
  cacheQueue = cacheQueue.then(async () => { const { historyKey } = await vault().read(); if (historyKey) await fn(historyKey); }).catch(() => undefined);
  return cacheQueue;
};

/** A message that just arrived joins its chat's cached copy (if there is one). */
function addToCache(e: Entry) {
  return cacheStep(async (k) => {
    const cur = await cache.readChat<Entry>(k, e.chatId);
    if (!cur || cur.some((x) => x.messageId === e.messageId)) return;
    await cache.writeChat(k, e.chatId, [...cur, e].sort((x, y) => x.at - y.at));
  });
}

/** The open chat's messages as shown (after sending, editing, reacting). */
export function rememberChat(chatId: string, entries: Entry[]) {
  return cacheStep((k) => cache.writeChat(k, chatId, entries.filter((e) => !e.pending)));
}

/** A chat's newest messages as last seen on this device (instant; null when none). */
export async function cachedHistory(chatId: string): Promise<Entry[] | null> {
  const { historyKey } = await vault().read().catch(() => ({ historyKey: null }));
  if (!historyKey) return null;
  const now = Date.now();
  const entries = (await cache.readChat<Entry>(historyKey, chatId))?.filter((e) => !e.exp || e.exp > now) ?? null;
  if (entries) ownFiles(entries, asOf(chatId));
  return entries;
}

export async function listChats(): Promise<ChatSummary[]> {
  await loadPeers();
  const out: ChatSummary[] = [];
  for (const as of identities()) {
    try {
      const r = await withSession(() => ok(api(as).GET('/v1/chats')));
      const list = (r.chats ?? []).map((c) => summary(c, as));
      out.push(...list);
      if (!as) savedChatId = list.find((c) => c.kind === 'self')?.id ?? savedChatId;
    } catch (e) {
      if (!as) throw e; // an anonymous profile's trouble never hides your own chats
    }
  }
  void vault().read().then(({ historyKey }) => historyKey && cache.writeList(historyKey, out), () => undefined);
  return out;
}

export async function getChat(chatId: string, as: As = asOf(chatId)): Promise<ChatSummary> {
  await loadPeers();
  return summary(await withSession(() => ok(api(as).GET('/v1/chats/{chatId}', { params: { path: { chatId } } }))), as);
}

/** Finds someone by exact username and opens (or creates) your chat with them. */
export async function openChatWith(username: string): Promise<ChatSummary> {
  const user = await withSession(() => ok(getApi().POST('/v1/users/resolve', { body: { username } })));
  return openDirect(user.id ?? '', null);
}

/** Opens (or creates) a direct chat with someone, as you or as an anonymous profile. */
export async function openDirect(userId: string, as: As): Promise<ChatSummary> {
  await loadPeers();
  const created = await withSession(() => ok(api(as).POST('/v1/chats/direct', { body: { userId } })));
  const chat = summary(created, as);
  // The chat opens at once; its encryption group is set up meanwhile (the
  // chat screen syncs it too, and sending waits for it).
  void syncMembers(chat).then(() => emit('chats', undefined), () => undefined);
  emit('chats', undefined);
  return chat;
}

/** Saved Messages: a chat with only your own devices. */
export async function openSavedMessages(): Promise<ChatSummary> {
  await loadPeers();
  const created = await withSession(() => ok(getApi().POST('/v1/chats/self')));
  await syncMembers(summary(created));
  emit('chats', undefined);
  return getChat(created.id ?? '');
}

/** Pending message requests (yours, or an anonymous profile's), keyed by the other person's user ID. */
export async function requests(as: As = null): Promise<Map<string, PendingRequest>> {
  const r = await withSession(() => ok(api(as).GET('/v1/contacts/requests')));
  const out = new Map<string, PendingRequest>();
  for (const q of r.incoming ?? []) if (q.user?.id) out.set(q.user.id, { id: q.id ?? '', userId: q.user.id, direction: 'incoming' });
  for (const q of r.outgoing ?? []) if (q.user?.id) out.set(q.user.id, { id: q.id ?? '', userId: q.user.id, direction: 'outgoing' });
  return out;
}

/** The key of a request in allRequests: the other person, per identity. */
export const reqKey = (as: As, peer: string) => (as ? `${as}:${peer}` : peer);

/** Requests of every identity (yours and your anonymous profiles'), keyed by reqKey. */
export async function allRequests(): Promise<Map<string, PendingRequest>> {
  const out = new Map<string, PendingRequest>();
  for (const as of identities()) {
    try {
      for (const [peer, r] of await requests(as)) out.set(reqKey(as, peer), r);
    } catch (e) { if (!as) throw e; }
  }
  return out;
}

export async function acceptRequest(id: string): Promise<void> {
  await withSession(() => ok(getApi().POST('/v1/contacts/requests/{id}/accept', { params: { path: { id } } })));
  relationships.clear(); // now connected: "delivered" receipts may go
  emit('chats', undefined);
}

/** Declining removes the request and hides the chat until a new message comes. */
export async function declineRequest(id: string, chatId: string): Promise<void> {
  await withSession(() => ok(getApi().POST('/v1/contacts/requests/{id}/decline', { params: { path: { id } } })));
  await withSession(() => ok(getApi().PUT('/v1/chats/{chatId}/prefs', { params: { path: { chatId } }, body: { hidden: true } })));
  emit('chats', undefined);
}

/**
 * Your own settings for a chat: pinned, archived, muted until a time (null =
 * not muted), marked as unread, hidden. Only the fields given change.
 */
export async function setChatPrefs(chatId: string, prefs: { pinned?: boolean; archived?: boolean; mutedUntil?: string | null; markedUnread?: boolean; hidden?: boolean }): Promise<void> {
  await withSession(() => ok(api(asOf(chatId)).PUT('/v1/chats/{chatId}/prefs', { params: { path: { chatId } }, body: prefs })));
  emit('chats', undefined);
}

/**
 * Deletes a chat from your list: clears its history (for you, or for both
 * people in a one-to-one chat) and hides it until a new message arrives.
 */
/**
 * Deletes a chat like Telegram: wipes your copy on every device and takes it
 * off your list, or (one-to-one only) wipes every copy and takes it off both
 * lists. A new message brings it back.
 */
export async function deleteChat(chat: ChatSummary, forEveryone: boolean): Promise<void> {
  await withSession(() => ok(api(chat.as).POST('/v1/messages/clear', { body: { chatId: chat.id, forEveryone: forEveryone && chat.kind === 'direct', removeChat: true } })));
  emit('cleared', { chatId: chat.id });
}

export const isMuted = (c: ChatSummary, now = Date.now()) => !!c.mutedUntil && new Date(c.mutedUntil).getTime() > now;

/** All of a chat's history (for searching it on this device). */
export async function fullHistory(chatId: string): Promise<Entry[]> {
  const out: Entry[] = [];
  let before: number | undefined;
  for (let page = 0; page < 200; page++) {
    const h = await history(chatId, before);
    out.unshift(...h.entries);
    if (!h.next) break;
    before = h.next;
  }
  return out;
}

/** The chat's auto-delete timer for messages sent from now on (0 = off). */
export async function setAutoDelete(chatId: string, seconds: number): Promise<void> {
  await withSession(() => ok(api(asOf(chatId)).PUT('/v1/chats/{chatId}/settings', { params: { path: { chatId } }, body: { autoDeleteSeconds: seconds } })));
}

export class NotInChatYet extends Error {
  constructor() { super(t('This device hasn’t been added to this chat yet.')); this.name = 'NotInChatYet'; }
}

/** The group holds someone who isn't in this chat, or a device that isn't theirs: nothing is sent. */
export class UnknownDevice extends Error {
  constructor() { super(t('An unknown device is in this chat, so nothing was sent. Try again in a moment.')); this.name = 'UnknownDevice'; }
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Brings the chat's MLS group in line with the members' current devices:
 * the first device starts the group, missing devices (a new login) are
 * added, and devices that no longer exist (a logout, a session ended from
 * elsewhere) are removed so they can read nothing sent afterwards.
 */
const memberSyncs = new Map<string, Promise<void>>();
// Chats whose group changed (a commit arrived): their members are checked after the inbox is read.
const recheck = new Set<string>();
// Chats this device fell out of step with: it rejoins them by itself.
const resync = new Set<string>();
// Chats whose group moved on without this device: nothing is sent into them
// until it caught up (nobody could open it).
const behind = new Set<string>();
/** When each identity's inbox was last read to its end (ms). */
const drained = new Map<As, number>();
/** When each chat's devices were last brought up to date (ms). */
const lastSynced = new Map<string, number>();
/** How long a device check stays fresh before sending checks again. */
const SYNC_FRESH_MS = 20_000;

export function syncMembers(chat: ChatSummary): Promise<void> {
  // One update per chat at a time; sending waits for it (see sendText).
  const running = memberSyncs.get(chat.id);
  if (running) return running;
  const p = doSyncMembers(chat).then(() => { lastSynced.set(chat.id, Date.now()); }).finally(() => memberSyncs.delete(chat.id));
  memberSyncs.set(chat.id, p);
  return p;
}

async function doSyncMembers(chatRef: ChatSummary, rejoined = false, looks = 0): Promise<void> {
  const as = chatRef.as;
  const { userId, deviceId } = self(as);
  const v = vaultFor(as);
  // Lists and the create answer leave devices out: always read the chat fresh.
  let chat = await getChat(chatRef.id, as);
  if (!chat.devices.some((d) => d.deviceId === deviceId) && chat.devices.length > 0) {
    // A new device of a member joins by itself from the chat's published
    // join details; no other device needs to be online.
    await joinByItself(chat, as, v);
    chat = await getChat(chatRef.id, as);
    if (!chat.devices.some((d) => d.deviceId === deviceId)) throw new NotInChatYet();
  }
  if (!chat.devices.some((d) => d.deviceId === deviceId)) {
    // No device is left in the chat (all logged out): this device re-founds
    // it, starting a fresh group as when the chat was created (the history
    // stays in the encrypted archive), then adds everyone's devices below.
    try {
      await withSession(() => ok(api(as).POST('/v1/chats/{chatId}/refound', { params: { path: { chatId: chat.id } } })));
    } catch { throw new NotInChatYet(); } // another device re-founded it first: it adds this one
    await withDevice(async (device) => { device.forgetGroup(uuidBytes(chat.id)); return { result: undefined }; }, v);
    chat = await getChat(chatRef.id, as);
  }
  const users = [userId, ...(chat.peer ? [chat.peer.id] : [])];
  const inChat = new Set(chat.devices.map((d) => d.deviceId));
  // Each registered device: who owns it and its signature key.
  const current: { userId: string; deviceId: string; key: Uint8Array }[] = [];
  const missingUsers: string[] = [];
  const lists = await Promise.all(users.map((u) => withSession(() => ok(api(as).GET('/v1/devices/of/{userId}', { params: { path: { userId: u } } }))).then((r) => ({ u, r }))));
  for (const { u, r } of lists) {
    registered.set(u, (r.devices ?? []).map((d) => b64u.decode(d.signatureKey ?? '')));
    keysFetched.set(u, Date.now());
    for (const d of r.devices ?? []) {
      if (d.signatureKey && d.deviceId) current.push({ userId: u, deviceId: d.deviceId, key: b64u.decode(d.signatureKey) });
      if (d.deviceId && !inChat.has(d.deviceId) && !missingUsers.includes(u)) missingUsers.push(u);
    }
  }
  const text = new TextDecoder();
  const groupId = uuidBytes(chat.id);
  const claimed: { deviceId: string; userId: string; keyPackage: Uint8Array }[] = [];
  const claims = await Promise.all(missingUsers.map((u) => withSession(() => ok(api(as).POST('/v1/devices/claim', { body: { userId: u } }))).then((r) => ({ u, r }))));
  for (const { u, r } of claims) {
    for (const d of r.devices ?? []) {
      if (d.deviceId && d.keyPackage && !inChat.has(d.deviceId)) claimed.push({ deviceId: d.deviceId, userId: u, keyPackage: b64u.decode(d.keyPackage) });
    }
  }
  const outcome = await withDevice<'rejoin' | 'behind' | undefined>(async (device) => {
    let hasGroup = true;
    try {
      // Behind the chat (a change not read yet, or one whose answer never
      // reached this device): what it sent now, nobody could open.
      if (device.epoch(groupId) < chat.epoch) { behind.add(chat.id); return { result: 'behind' as const }; }
      behind.delete(chat.id);
    } catch { hasGroup = false; }
    if (!hasGroup) {
      // Only the device that created the chat starts its group, at epoch 0;
      // any other device in the chat without its copy rejoins by itself (below).
      if (chat.epoch !== 0 || chat.devices.length !== 1) return { result: 'rejoin' as const };
      device.createGroup(groupId);
      behind.delete(chat.id);
    }
    // A member leaf stays only if its (identity, key) is a registered device of that person.
    const gone = device.memberKeys(groupId)
      .filter(([who, key]) => !current.some((c) => c.userId === text.decode(who) && sameBytes(c.key, key)))
      .map(([, key]) => key);
    // A claimed key package must name the person it was claimed for and carry that device's registered key.
    const valid = claimed.filter((c) => {
      try {
        const [who, key] = device.keyPackageOwner(c.keyPackage);
        const ok = text.decode(who) === c.userId && current.some((d) => d.deviceId === c.deviceId && d.userId === c.userId && sameBytes(d.key, key));
        if (!ok) console.warn('key package refused: it does not match the device it was claimed for');
        return ok;
      } catch { return false; }
    });
    if (gone.length > 0) {
      await commit(as, device, chat.id, groupId, () => device.removeMembers(groupId, gone), {});
    }
    // Join details missing or out of date (a chat from before, or a lost
    // upload): publish them, so members' new devices can join by themselves.
    if (!chat.joinInfo && gone.length === 0 && valid.length === 0) publishJoinInfo(as, device, chat.id, groupId);
    if (valid.length > 0) {
      let welcome: Uint8Array = new Uint8Array();
      await commit(as, device, chat.id, groupId, () => {
        const r = device.addMembers(groupId, valid.map((c) => c.keyPackage));
        welcome = r.welcome;
        return r.commit;
      }, () => ({
        addDevices: valid.map((c) => c.deviceId),
        welcomes: valid.map((c) => ({ deviceId: c.deviceId, payload: b64u.encode(welcome) })),
      }));
    }
    return { result: undefined };
  }, v);
  // In the chat on the server but without its copy here (lost, or out of
  // step): rejoin by itself, then bring the members up to date.
  if (outcome === 'behind') {
    // Usually the change is waiting in the inbox: read all of it first (also
    // the messages from before the change, which rejoining would lose).
    const from = Date.now();
    await sync();
    if ((drained.get(as) ?? 0) < from) throw new TryLater(new Error('inbox not read yet'));
    const at = await readDevice((d) => { try { return d.epoch(groupId); } catch { return -1; } }, v);
    if (at >= chat.epoch && looks < 3) return doSyncMembers(chatRef, rejoined, looks + 1);
  }
  if (outcome === 'rejoin' || outcome === 'behind') {
    // Once per check: two devices must never keep undoing each other. The next check goes on.
    if (rejoined || looks >= 3) throw new NotInChatYet();
    if (chat.devices.length === 1 && chat.devices[0]?.deviceId === deviceId) {
      // The only device left: nobody can let it back in, so it starts the
      // group again (the history stays in the encrypted archive).
      await withSession(() => ok(api(as).POST('/v1/chats/{chatId}/refound', { params: { path: { chatId: chat.id } } })));
      await withDevice(async (device) => { device.forgetGroup(groupId); return { result: undefined }; }, v);
    } else await joinByItself(chat, as, v, true);
    return doSyncMembers(chatRef, true, looks);
  }
}

/** Sends one commit; merges it if the server accepts, drops it if another commit won the epoch. */
async function commit(as: As, device: Device, chatId: string, groupId: Uint8Array, make: () => Uint8Array, extra: object | (() => object)) {
  const epoch = device.epoch(groupId);
  const payload = make();
  try {
    await withSession(() => ok(api(as).POST('/v1/messages/commit', {
      body: { chatId, epoch, payload: b64u.encode(payload), ...(typeof extra === 'function' ? extra() : extra) },
    })));
  } catch (e) {
    device.discardPendingCommit(groupId);
    // No clear answer: the server may have taken it. Look before sending anything.
    if (!(e instanceof ApiError) || e.status >= 500) { behind.add(chatId); lastSynced.delete(chatId); }
    throw e;
  }
  device.mergePendingCommit(groupId);
  forgetKeys(); // a new epoch: new typing key
  publishJoinInfo(as, device, chatId, groupId);
}

/** Publishes the chat's join details for this device's current epoch (in the background). */
function publishJoinInfo(as: As, device: Device, chatId: string, groupId: Uint8Array) {
  let body: { chatId: string; epoch: number; groupInfo: string };
  try {
    body = { chatId, epoch: device.epoch(groupId), groupInfo: b64u.encode(device.groupInfo(groupId)) };
  } catch { return; }
  void withSession(() => ok(api(as).POST('/v1/messages/group-info', { body }))).catch(() => undefined);
}

/**
 * Joins a chat by itself (MLS external commit) from its published join
 * details. Before joining, every device in the group must be a registered
 * device of the chat's members, so nobody (not even the server) can lead this
 * device into a fake group. Throws NotInChatYet while no details are published.
 */
async function joinByItself(chat: ChatSummary, as: As, v: VaultLike, rejoin = false): Promise<void> {
  const { userId } = self(as);
  const users = [userId, ...(chat.peer ? [chat.peer.id] : [])];
  const groupId = uuidBytes(chat.id);
  const text = new TextDecoder();
  const { deviceId } = self(as);
  for (let attempt = 0; attempt < 3; attempt++) {
    // Another device may have added this one meanwhile (its welcome is on the way).
    if (!rejoin && attempt > 0 && (await getChat(chat.id, as)).devices.some((d) => d.deviceId === deviceId)) return;
    let info: { epoch?: number; groupInfo?: string };
    try {
      info = await withSession(() => ok(api(as).GET('/v1/messages/group-info', { params: { query: { chatId: chat.id } } })));
    } catch (e) {
      if (e instanceof ApiError && e.code === 'no_join_info') throw new NotInChatYet();
      throw e;
    }
    const lists = await Promise.all(users.map((u) => withSession(() => ok(api(as).GET('/v1/devices/of/{userId}', { params: { path: { userId: u } } }))).then((r) => ({ u, r }))));
    const registered = lists.flatMap(({ u, r }) => (r.devices ?? []).map((d) => ({ u, key: b64u.decode(d.signatureKey ?? '') })));
    const joined = await withDevice(async (device) => {
      device.forgetGroup(groupId);
      const [gid, commitMsg] = device.joinExternal(b64u.decode(info.groupInfo ?? ''));
      const fake = bytesUuid(gid) !== chat.id || device.memberKeys(groupId).some(([who, key]) => !registered.some((r) => r.u === text.decode(who) && sameBytes(r.key, key)));
      if (fake) {
        device.forgetGroup(groupId);
        throw new Error('join details hold a device not registered to this chat’s members');
      }
      try {
        await withSession(() => ok(api(as).POST('/v1/messages/join', { body: { chatId: chat.id, epoch: info.epoch ?? 0, payload: b64u.encode(commitMsg) } })));
      } catch (e) {
        device.forgetGroup(groupId);
        if (e instanceof ApiError && e.code === 'epoch_conflict') return { result: false };
        throw e;
      }
      device.mergePendingCommit(groupId);
      forgetKeys();
      publishJoinInfo(as, device, chat.id, groupId);
      return { result: true };
    }, v);
    if (joined) { emit('chats', undefined); return; }
  }
  throw new NotInChatYet();
}

/** Brings every chat up to date in the background (one at a time): new devices of
 * yours or theirs are added, ended ones removed, and on a new device of yours it
 * joins each chat by itself. Chats checked in the last minute are skipped. */
export async function syncAllChats(chats: ChatSummary[]): Promise<void> {
  for (const c of chats) {
    if (Date.now() - (lastSynced.get(c.id) ?? 0) < 60_000) continue;
    await syncMembers(c).catch(() => undefined);
  }
}

// ---- Sending ----

/**
 * Whether a send should skip the push wake-up. Only messages a person would
 * want to hear about ring: new messages (unless sent silently) and a reaction
 * to the recipient's own message. Receipts, profile keys, edits and pins are
 * delivered quietly. The server learns only "don't ring".
 */
function quietFor(content: Content, ring: boolean): boolean {
  if (content.t === 'text') return !!content.silent;
  if (content.t === 'op') return !(content.op.kind === 'react' && content.op.on && ring);
  return true;
}

/**
 * Every device the chat's group encrypts to must belong to you or the person
 * the chat is with, and be registered to them. A hacked server could slip its own device into the
 * group (an external join) and refuse the commit that removes it: then
 * nothing is sent until the member check removes it.
 */
async function checkMembers(device: Device, chatId: string): Promise<void> {
  const as = asOf(chatId);
  const text = new TextDecoder();
  for (const [who, key] of device.memberKeys(uuidBytes(chatId))) {
    const user = text.decode(who);
    if (!(await belongs(chatId, user, as)) || !(await verifySender(user, key, as))) {
      recheck.add(chatId);
      throw new UnknownDevice();
    }
  }
}

/** Sends; if a device not registered to its person is in the group, checks the members (removing it) and tries once more. */
async function afterCheck<T>(chat: ChatSummary, send: () => Promise<T>): Promise<T> {
  try { return await send(); } catch (e) {
    if (!(e instanceof UnknownDevice)) throw e;
    lastSynced.delete(chat.id);
    await syncMembers(chat);
    return send();
  }
}

async function sendContent(device: Device, chatId: string, content: Content, deleteTokenHash: Uint8Array, fileIds: string[] = [], ring = false) {
  if (behind.has(chatId)) throw new NotInChatYet();
  await checkMembers(device, chatId);
  const ct = device.encrypt(uuidBytes(chatId), encodeContent(content));
  await saveNow(device);
  const quiet = quietFor(content, ring);
  await withSession(() => ok(api(asOf(chatId)).POST('/v1/messages/send', {
    body: { chatId, messageId: content.id, payload: b64u.encode(ct), deleteTokenHash: b64u.encode(deleteTokenHash), ...(fileIds.length ? { fileIds } : {}), ...(quiet ? { quiet } : {}) },
  })));
}

/**
 * The custom emoji a message carries: only those its text uses, at most 30,
 * and in an anonymous chat only official ones (a pack of your own would link
 * the anonymous profile to you).
 */
export function usableEmoji(chat: Pick<ChatSummary, 'as'>, text: string, refs: EmojiRef[] = []): EmojiRef[] {
  const out: EmojiRef[] = [];
  for (const r of refs) {
    if (chat.as && r.k) continue;
    if (!text.includes(`:${r.c}:`) || out.some((x) => x.c === r.c)) continue;
    out.push(r);
    if (out.length >= MAX_EMOJI_REFS) break;
  }
  return out;
}

/** Whether forwards of your messages in this chat may show your name (your "forwards" privacy). */
async function forwardsAllowed(chat: ChatSummary): Promise<boolean> {
  if (chat.as) return false; // an anonymous profile never lends a name to forwards
  const { forwards } = await sharing().catch(() => ({ forwards: 'nobody' as const }));
  if (forwards === 'everyone') return true;
  if (forwards === 'connections' && chat.peer) return connected(chat.peer.id).catch(() => false);
  return false;
}

/** How far another device's clock may be ahead before its times are ignored. */
const CLOCK_SLACK_MS = 5 * 60_000;

/**
 * A new message is always later than what the other person already received
 * or read. Without this, a message from a device whose clock runs behind your
 * other device's would show as "seen" the moment it is sent.
 */
export function afterReceipts(e: Pick<Entry, 'at' | 'exp'>, mark?: { peerRead?: number; peerDelivered?: number }): void {
  const known = Math.max(mark?.peerRead ?? 0, mark?.peerDelivered ?? 0);
  if (e.at > known || known > Date.now() + CLOCK_SLACK_MS) return;
  if (e.exp) e.exp += known + 1 - e.at;
  e.at = known + 1;
}

export async function sendText(chat: ChatSummary, text: string): Promise<Entry> {
  return sendMessage(chat, text, []);
}

/**
 * Sends text and/or files. Each file is encrypted and uploaded first; its
 * key goes inside the encrypted message, never to the server in the clear.
 */
export async function sendMessage(chat: ChatSummary, text: string, files: Prepared[], onProgress?: (done: number, total: number) => void,
  extra: { reply?: Quote; fwd?: boolean; fwdName?: string; silent?: boolean; emoji?: EmojiRef[]; messageId?: string } = {}): Promise<Entry> {
  const body = text.trim();
  if (body.length > MAX_TEXT) throw new Error(t('Messages can be up to 4096 characters.'));
  if (!body && files.length === 0) throw new Error(t('Write a message or add a file.'));
  if (files.length > MAX_FILES) throw new Error(t('Up to 10 files per message.'));
  const { userId } = self(chat.as);
  // A member update in progress (a new device being added) goes first, so
  // the message is encrypted for everyone who should read it; and if the
  // devices weren't checked lately (a new login since?), check them now.
  if (behind.has(chat.id) || Date.now() - (lastSynced.get(chat.id) ?? 0) > SYNC_FRESH_MS) await syncMembers(chat).catch(() => undefined);
  await memberSyncs.get(chat.id)?.catch(() => undefined);
  const total = files.reduce((n, f) => n + f.size, 0);
  let sent = 0;
  const attachments: Attachment[] = [];
  for (const f of files) {
    const up = await upload(chat.id, userId, f.data, (done, all) => onProgress?.(sent + (f.size * done) / all, total), chat.as);
    sent += f.size;
    const photo = f.kind.startsWith('image/');
    attachments.push({
      fileId: up.fileId, key: b64u.encode(up.key), kind: f.kind, name: f.name, size: f.size, ...(f.w && f.h ? { w: f.w, h: f.h } : {}),
      ...(photo && f.spoiler ? { spoiler: true } : {}), ...(photo && f.once ? { once: true } : {}),
      ...(f.voice && f.kind.startsWith('audio/') ? { voice: true as const, dur: f.dur, wave: f.wave } : {}),
    });
  }
  // The chat screen may pick the ID first, to show the message at once.
  const messageId = extra.messageId && /^[0-9a-f-]{36}$/.test(extra.messageId) ? extra.messageId : crypto.randomUUID();
  const at = Date.now();
  const exp = chat.autoDeleteSeconds > 0 ? at + chat.autoDeleteSeconds * 1000 : undefined;
  const deleteToken = crypto.getRandomValues(new Uint8Array(32));
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', deleteToken));
  const fa = await forwardsAllowed(chat);
  const emoji = usableEmoji(chat, body, extra.emoji);
  const withFiles = {
    ...(attachments.length ? { files: attachments } : {}), ...(extra.reply ? { reply: extra.reply } : {}),
    // No name at all into an anonymous chat: yours, or a friend's, would tell who you are.
    ...(extra.fwd ? { fwd: true as const, ...(extra.fwdName && !chat.as ? { fwdName: extra.fwdName.slice(0, 130) } : {}) } : {}),
    ...(extra.silent ? { silent: true as const } : {}), ...(fa ? { fa: true as const } : {}), ...(emoji.length ? { emoji } : {}),
  };
  const entry: Entry = { messageId, chatId: chat.id, from: userId, at, text: body, ...(exp ? { exp } : {}), deleteToken: b64u.encode(deleteToken), ...withFiles };
  await afterCheck(chat, () => withDevice(async (device, c) => {
    afterReceipts(entry, c.marks[chat.id]);
    // The sender cannot decrypt its own message, so it keeps the plaintext
    // copy (with the delete token) in its history: sealed now, uploaded in
    // the background (it waits in the vault until the server has it).
    await keptWhileSending(c, entry, () =>
      sendContent(device, chat.id, { v: 1, id: messageId, t: 'text', text: body, at: entry.at, ...(entry.exp ? { exp: entry.exp } : {}), ...withFiles }, hash, attachments.map((a) => a.fileId)));
    return { result: undefined };
  }, vaultFor(chat.as)));
  ownFiles([entry], chat.as);
  void addToCache(entry);
  emit('message', entry);
  void flushArchive(chat.as).catch(() => undefined);
  return entry;
}

/**
 * Changes an earlier message (edit your own, react, pin). Sent as an
 * encrypted message of its own and kept in history, like any message.
 */
export async function sendOp(chat: ChatSummary, op: Op, ring = false): Promise<Entry> {
  const { userId } = self(chat.as);
  // An anonymous chat never carries your own packs (see usableEmoji).
  if (chat.as && op.kind === 'react' && op.ref?.k) throw new Error(t('Your own emoji can’t be used in an anonymous chat.'));
  if (op.kind === 'edit' && op.emoji) op = { ...op, emoji: usableEmoji(chat, op.text, op.emoji) };
  const messageId = crypto.randomUUID();
  const at = Date.now();
  const exp = chat.autoDeleteSeconds > 0 ? at + chat.autoDeleteSeconds * 1000 : undefined;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', crypto.getRandomValues(new Uint8Array(32))));
  const entry: Entry = { messageId, chatId: chat.id, from: userId, at, text: '', op, ...(exp ? { exp } : {}) };
  await afterCheck(chat, () => withDevice(async (device, c) => {
    await keptWhileSending(c, entry, () => sendContent(device, chat.id, { v: 1, id: messageId, t: 'op', op, at, ...(exp ? { exp } : {}) }, hash, [], ring));
    return { result: undefined };
  }, vaultFor(chat.as)));
  void addToCache(entry);
  emit('message', entry);
  void flushArchive(chat.as).catch(() => undefined);
  return entry;
}

/**
 * Forwards a message into another chat, marked "Forwarded". It shows the
 * original author's name only when the author allowed it (their "forwards"
 * privacy, carried in the message) and the forwarder didn't hide it; a
 * forward of a forward keeps the first author. Files are fetched, decrypted
 * and sent again under new keys, since a file can only be read by members
 * of the chat it was sent in.
 */
export function forwardName(entry: Entry, authorName: string): string | undefined {
  if (entry.fwd) return entry.fwdName;
  // Your own messages: only as you (an anonymous profile's name never travels).
  return entry.from === self().userId || entry.fa ? authorName : undefined;
}

export async function forward(entry: Entry, target: ChatSummary, name?: string): Promise<Entry> {
  const files: Prepared[] = [];
  for (const a of entry.files ?? []) {
    const data = await download(a);
    files.push({ kind: a.kind, name: a.name, data, size: data.size, ...(a.w && a.h ? { w: a.w, h: a.h } : {}) });
  }
  return sendMessage(target, entry.text, files, undefined, { fwd: true, ...(name ? { fwdName: name } : {}), ...(entry.emoji ? { emoji: entry.emoji } : {}) });
}

/** Drafts are kept only in this device's encrypted vault. */
export async function draft(chatId: string): Promise<string> {
  return (await vaultFor(asOf(chatId)).read()).drafts[chatId] ?? '';
}
export async function saveDraft(chatId: string, text: string): Promise<void> {
  const v = vaultFor(asOf(chatId));
  await withVaultLock(async () => {
    const c = await v.read();
    const drafts = { ...c.drafts };
    if (text.trim()) drafts[chatId] = text.slice(0, MAX_TEXT); else delete drafts[chatId];
    await v.write({ ...c, drafts });
  });
}

/** Deletes your message for everyone: its delete token proves you sent it. */
export async function deleteForEveryone(entry: Entry): Promise<void> {
  if (!entry.deleteToken) throw new Error(t('Only your own messages can be deleted for everyone.'));
  await withSession(() => ok(api(asOf(entry.chatId)).POST('/v1/messages/revoke', { body: { chatId: entry.chatId, messageId: entry.messageId, deleteToken: entry.deleteToken ?? '' } })));
  await cache.dropChat(entry.chatId);
  emit('revoked', { chatId: entry.chatId, messageId: entry.messageId });
}

/** Removes messages from your own history only. */
export async function deleteForMe(chatId: string, messageIds: string[]): Promise<void> {
  await withSession(() => ok(api(asOf(chatId)).POST('/v1/archive/delete', { body: { chatId, messageIds } })));
  await cache.dropChat(chatId);
  for (const messageId of messageIds) emit('revoked', { chatId, messageId });
}

// ---- Read state ----

/** Read marks of every chat: yours and your anonymous profiles'. */
/**
 * When this device started: a chat it has no read position for counts as read
 * up to then (history from before this device existed isn't "new" here).
 * Set on first use; devices from before this was added get it now, once.
 */
export async function readSince(): Promise<number> {
  return withVaultLock(async () => {
    const c = await vault().read();
    if (c.prefs.since) return c.prefs.since;
    const since = Date.now();
    await vault().write({ ...c, prefs: { ...c.prefs, since } });
    return since;
  });
}

export async function marks(): Promise<Record<string, { read?: number; peerRead?: number; peerDelivered?: number }>> {
  const c = await vault().read();
  let out = c.marks;
  for (const p of personas.keys()) out = { ...out, ...(c.personas[p]?.marks ?? {}) };
  return out;
}

async function setMark(chatId: string, change: { read?: number; peerRead?: number; peerDelivered?: number }) {
  const v = vaultFor(asOf(chatId));
  await withVaultLock(async () => {
    const c = await v.read();
    const old = c.marks[chatId] ?? {};
    const next = {
      ...(Math.max(old.read ?? 0, change.read ?? 0) ? { read: Math.max(old.read ?? 0, change.read ?? 0) } : {}),
      ...(Math.max(old.peerRead ?? 0, change.peerRead ?? 0) ? { peerRead: Math.max(old.peerRead ?? 0, change.peerRead ?? 0) } : {}),
      ...(Math.max(old.peerDelivered ?? 0, change.peerDelivered ?? 0) ? { peerDelivered: Math.max(old.peerDelivered ?? 0, change.peerDelivered ?? 0) } : {}),
    };
    await v.write({ ...c, marks: { ...c.marks, [chatId]: next } });
  });
}

/**
 * Marks a chat read up to a time. If read receipts are on (and the chat is
 * a direct chat with an accepted person), the other person is told, as an
 * encrypted message the server cannot tell apart from any other.
 */
export async function markRead(chat: ChatSummary, upTo: number, mayTell: boolean, msg?: string): Promise<void> {
  const before = (await marks())[chat.id]?.read ?? 0;
  if (upTo <= before) return;
  await setMark(chat.id, { read: upTo });
  // Your other devices: told through Saved Messages (only your devices are in
  // it), so they show the same unread state. Never for anonymous profiles.
  if (!chat.as && savedChatId && chat.id !== savedChatId) {
    const saved = savedChatId;
    void withDevice(async (device) => {
      const h = new Uint8Array(await crypto.subtle.digest('SHA-256', crypto.getRandomValues(new Uint8Array(32))));
      await sendContent(device, saved, { v: 1, id: crypto.randomUUID(), t: 'receipt', upTo, at: Date.now(), chat: chat.id }, h);
      return { result: undefined };
    }).catch(() => undefined);
  }
  // Never from an anonymous profile, and only to a connection: any message
  // into a request someone made to you would accept it for you.
  if (!mayTell || chat.as || !chat.peer || chat.kind !== 'direct') return;
  // In the background: what's read shows as read at once, also offline.
  void tellRead(chat, chat.peer.id, upTo, msg).catch(() => undefined);
}

async function tellRead(chat: ChatSummary, peerId: string, upTo: number, msg?: string): Promise<void> {
  await refreshSharing(); // turned off on another device?
  if (!sharingNow().readReceipts || !(await connected(peerId))) return;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', crypto.getRandomValues(new Uint8Array(32))));
  await withDevice(async (device) => {
    await sendContent(device, chat.id, { v: 1, id: crypto.randomUUID(), t: 'receipt', upTo, at: Date.now(), ...(msg ? { msg } : {}) }, hash);
    return { result: undefined };
  });
}

// ---- History ----

/**
 * Stores entries in the user's history. Called inside withDevice with its
 * contents: if the server can't be reached, the sealed entries wait in the
 * vault (saved with the state) and go up later, so nothing is lost.
 */
/** Your own copy is saved with the state before the message goes out, and dropped if it didn't. */
async function keptWhileSending(c: Contents, entry: Entry, send: () => Promise<void>): Promise<void> {
  await queueArchive(c, [entry]);
  try { await send(); } catch (e) {
    c.pendingArchive = c.pendingArchive.filter((x) => x.messageId !== entry.messageId);
    throw e;
  }
}

/** Seals entries into the vault's upload queue (sent by flushArchive, in one batch). */
async function queueArchive(c: Contents, entries: Entry[]): Promise<void> {
  if (!c.historyKey) return;
  const hk = c.historyKey;
  const sealed = await Promise.all(entries.map(async (e) => ({ chatId: e.chatId, messageId: e.messageId, blob: b64u.encode(await sealEntry(hk, e)) })));
  c.pendingArchive = [...c.pendingArchive, ...sealed];
}

async function archive(c: Contents, entries: Entry[], as: As = null): Promise<void> {
  if (!c.historyKey) return;
  const hk = c.historyKey;
  const sealed = await Promise.all(entries.map(async (e) => ({ chatId: e.chatId, messageId: e.messageId, blob: b64u.encode(await sealEntry(hk, e)) })));
  try {
    await withSession(() => ok(api(as).POST('/v1/archive', { body: { entries: sealed } })));
  } catch {
    c.pendingArchive = [...c.pendingArchive, ...sealed];
  }
}

/** Sends history entries that could not be stored earlier (yours, and each anonymous profile's). */
/**
 * Uploads the history copies waiting in the vault. One upload at a time per
 * identity; the vault lock is held only to remove what was sent, never during
 * the network call (so sending the next message never waits for it). The
 * server ignores a copy it already has.
 */
const flushing = new Map<string, Promise<void>>();
export function flushArchive(only?: As): Promise<void> {
  return Promise.all((only === undefined ? identities() : [only]).map((as) => {
    const k = as ?? '';
    const next = (flushing.get(k) ?? Promise.resolve()).catch(() => undefined).then(() => flushOne(as));
    flushing.set(k, next);
    void next.finally(() => { if (flushing.get(k) === next) flushing.delete(k); }).catch(() => undefined);
    return next;
  })).then(() => undefined);
}

async function flushOne(as: As): Promise<void> {
  const v = vaultFor(as);
  // Under the lock: a message on its way holds it, and the server takes no
  // history copy of a message it doesn't have yet.
  const batch = await withVaultLock(async () => (await v.read()).pendingArchive);
  if (batch.length === 0) return;
  for (let i = 0; i < batch.length; i += 100) {
    await withSession(() => ok(api(as).POST('/v1/archive', { body: { entries: batch.slice(i, i + 100) } })));
  }
  const sent = new Set(batch.map((e) => `${e.chatId}|${e.messageId}`));
  await withVaultLock(async () => {
    const c = await v.read();
    await v.write({ ...c, pendingArchive: c.pendingArchive.filter((e) => !sent.has(`${e.chatId}|${e.messageId}`)) });
  });
}

export async function history(chatId: string, before?: number): Promise<{ entries: Entry[]; next: number | null }> {
  const as = asOf(chatId);
  const { historyKey } = await vault().read();
  if (!historyKey) return { entries: [], next: null };
  // History copies still waiting to go up (sent or received a moment ago) go first.
  await flushArchive(as).catch(() => undefined);
  const r = await withSession(() => ok(api(as).GET('/v1/archive', { params: { query: { chatId, limit: 50, ...(before ? { before } : {}) } } })));
  const now = Date.now();
  const entries: Entry[] = [];
  for (const e of r.entries ?? []) {
    try {
      const entry = await openEntry(historyKey, chatId, e.messageId ?? '', b64u.decode(e.blob ?? ''));
      if (!entry.exp || entry.exp > now) entries.push(entry);
    } catch {
      // An entry that does not open with this user's key is skipped, never shown.
    }
  }
  ownFiles(entries, as);
  entries.reverse();
  if (!before) void rememberChat(chatId, entries);
  return { entries, next: r.nextCursor ?? null };
}

// ---- Inbox ----

let syncing: Promise<void> | null = null;
let again = false;
let liveItems: LiveItem[] = [];

/**
 * Applies everything waiting in this device's inbox. Safe to call any time.
 * A live notice may bring the new item along: it is applied without fetching
 * when it follows straight on from what this device has applied already.
 */
export function sync(live?: LiveItem): Promise<void> {
  if (live) liveItems = [...liveItems.slice(-99), live];
  if (syncing) { again = true; return syncing; }
  syncing = (async () => {
    do {
      again = false;
      for (const as of identities()) {
        try { await drain(as); } catch (e) { if (!as) throw e; } // an anonymous profile's trouble never stops your own inbox
      }
    } while (again);
  })().finally(() => { syncing = null; });
  return syncing;
}

type Outcome =
  | { kind: 'message'; entry: Entry }
  | { kind: 'revoked'; chatId: string; messageId: string }
  | { kind: 'cleared'; chatId: string }
  | { kind: 'read'; chatId: string; upTo: number; msg?: string }
  | { kind: 'delivered'; chatId: string; upTo: number; msg?: string }
  | { kind: 'profile'; userId: string; keys: ProfileKeys }
  | { kind: 'myread'; chatId: string; upTo: number }
  | { kind: 'myprofiles'; keys: Record<string, ProfileKeys> }
  | null;

/**
 * The live items for this device that continue its inbox with no gap (each
 * one's prev already applied), or null to fetch the inbox instead.
 */
function takeLive(as: As, inboxSeq: number): LiveItem['item'][] | null {
  const mine = self(as).deviceId;
  const own = liveItems.filter((l) => l.item.device === mine && l.item.seq > inboxSeq).sort((a, b) => a.item.seq - b.item.seq);
  const out: LiveItem['item'][] = [];
  let upTo = inboxSeq;
  for (const l of own) {
    if (l.prev > upTo) break;
    out.push(l.item);
    upTo = l.item.seq;
  }
  liveItems = liveItems.filter((l) => l.item.device !== mine || l.item.seq > upTo);
  return out.length ? out : null;
}

async function drain(as: As): Promise<void> {
  const v = vaultFor(as);
  void flushArchive(as).catch(() => undefined); // anything that couldn't be stored before (in the background)
  for (;;) {
    const { inboxSeq } = await v.read();
    const live = takeLive(as, inboxSeq);
    const r = live ? { items: live } : await withSession(() => ok(api(as).GET('/v1/messages/inbox', { params: { query: { after: inboxSeq, limit: 100 } } })));
    const items = (r.items ?? []).sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
    if (items.length === 0) {
      for (const id of resync) {
        recheck.delete(id);
        void withDevice(async (device) => { device.forgetGroup(uuidBytes(id)); return { result: undefined }; }, v)
          .then(() => getChat(id, as)).then((c) => { lastSynced.delete(id); return syncMembers(c); }).catch(() => undefined);
      }
      resync.clear();
      drained.set(as, Date.now());
      for (const id of recheck) void getChat(id, as).then((c) => { lastSynced.delete(id); return syncMembers(c); }).catch(() => undefined);
      recheck.clear();
      return;
    }
    if (as) for (const i of items) if (i.chatId) chatOwner.set(i.chatId, as);
    await loadRegisteredKeys(items.map((i) => i.chatId ?? ''), as);
    let last = inboxSeq;
    for (const item of items) {
      const seq = item.seq ?? 0;
      const out: Outcome = await withDevice(async (device, c) => {
        if (seq <= c.inboxSeq) return { result: null, inboxSeq: c.inboxSeq };
        const result = await apply(device, c, item, as);
        if (result?.kind === 'profile') c.profileKeys = { ...c.profileKeys, [result.userId]: result.keys };
        // Keys another of your devices knows: added where this one has none.
        if (result?.kind === 'myprofiles') {
          const add = Object.fromEntries(Object.entries(result.keys).filter(([id]) => id !== self(as).userId && !c.profileKeys[id]));
          c.profileKeys = { ...c.profileKeys, ...add };
        }
        if (result?.kind === 'myread') {
          const old = c.marks[result.chatId] ?? {};
          c.marks = { ...c.marks, [result.chatId]: { ...old, read: Math.max(old.read ?? 0, result.upTo) } };
        }
        if (result?.kind === 'read' || result?.kind === 'delivered') {
          const old = c.marks[result.chatId] ?? {};
          const field = result.kind === 'read' ? 'peerRead' : 'peerDelivered';
          // The message it names, at the time this account gave it: their
          // device may have noted another time (clocks differ).
          const named = result.msg && c.historyKey
            ? (await cache.readChat<Entry>(c.historyKey, result.chatId).catch(() => null))?.find((e) => e.messageId === result.msg && e.from === self(as).userId) : undefined;
          if (named) result.upTo = Math.max(result.upTo, named.at);
          c.marks = { ...c.marks, [result.chatId]: { ...old, [field]: Math.max(old[field] ?? 0, result.upTo) } };
        }
        return { result, inboxSeq: seq };
      }, v);
      if (out?.kind === 'message') {
        // Saved on the device before it shows, so closing the app right away keeps it.
        await addToCache(out.entry);
        emit('message', out.entry);
        if (out.entry.from !== self(as).userId && !out.entry.op) {
          const before = delivered.get(out.entry.chatId);
          if (!before || out.entry.at >= before.upTo) delivered.set(out.entry.chatId, { upTo: out.entry.at, from: out.entry.from, msg: out.entry.messageId });
        }
      }
      else if (out?.kind === 'revoked') { void cache.dropChat(out.chatId); emit('revoked', out); }
      else if (out?.kind === 'cleared') { void cache.dropChat(out.chatId); emit('cleared', out); }
      else if (out?.kind === 'read' || out?.kind === 'delivered' || out?.kind === 'myread') emit('read', out);
      else if (out?.kind === 'myprofiles') {
        for (const id of Object.keys(out.keys)) { forgetProfile(id); emit('profile', { userId: id }); }
      }
      else if (out?.kind === 'profile') {
        forgetProfile(out.userId);
        relationships.delete(out.userId); // keys often come with a new connection
        emit('profile', { userId: out.userId });
      }
      last = seq;
    }
    const ack = withSession(() => ok(api(as).POST('/v1/messages/inbox/ack', { body: { upTo: last } })));
    // Live items came with nothing waiting before them, and anything newer
    // brings its own notice: no need to wait for the ack or look again (a
    // failed ack is retried by the next one, which covers these too).
    if (live) void ack.catch(() => undefined);
    else await ack;
    void flushArchive(as).catch(() => undefined); // this batch's history copies
    // Tell senders their messages arrived (one receipt per chat, after the batch).
    for (const [chatId, d] of delivered) void sendDelivered(chatId, d.from, d.upTo, d.msg, as).catch(() => undefined);
    delivered.clear();
    if (live && resync.size === 0 && recheck.size === 0 && !liveItems.length) return;
  }
}

const delivered = new Map<string, { upTo: number; from: string; msg: string }>();

// ---- Who owns which device ----

/** Signature keys of each person's registered devices (as the server lists them). */
const registered = new Map<string, Uint8Array[]>();

/** Refreshes the registered devices of everyone in these chats (before an inbox batch). */
/**
 * Which device keys belong to whom, from the server. Kept for 30 seconds and
 * fetched in parallel (each fetch is a round trip). A message from a key we
 * don't know triggers a fresh fetch for that person before it is refused
 * (see verifySender), so a brand-new device is never wrongly rejected.
 */
const KEYS_FRESH_MS = 30_000;
const keysFetched = new Map<string, number>();
const chatMembers = new Map<string, string[]>(); // a chat's members never change (1:1 chats)

async function fetchKeys(u: string, as: As): Promise<void> {
  const r = await withSession(() => ok(api(as).GET('/v1/devices/of/{userId}', { params: { path: { userId: u } } })));
  registered.set(u, (r.devices ?? []).map((d) => b64u.decode(d.signatureKey ?? '')));
  keysFetched.set(u, Date.now());
}

async function loadRegisteredKeys(chatIds: string[], as: As = null) {
  const users = new Set<string>([self(as).userId]);
  await Promise.all([...new Set(chatIds.filter(Boolean))].map(async (id) => {
    let members = chatMembers.get(id);
    if (!members) {
      try {
        const chat = await getChat(id, as);
        members = [...new Set([...(chat.peer ? [chat.peer.id] : []), ...chat.devices.map((d) => d.userId)])];
        if (chat.kind !== 'group') chatMembers.set(id, members);
      } catch { return; /* a chat we can't see: its items fail the check below */ }
    }
    members.forEach((u) => users.add(u));
  }));
  const now = Date.now();
  await Promise.all([...users].filter((u) => now - (keysFetched.get(u) ?? 0) > KEYS_FRESH_MS)
    .map((u) => fetchKeys(u, as).catch(() => undefined /* blocked or gone: nothing from them is accepted */)));
}

/** True if the key is a registered device of userId, checking the server again once if not. */
async function verifySender(userId: string, key: Uint8Array, as: As): Promise<boolean> {
  if (isRegistered(userId, key)) return true;
  // Not reachable right now is not "not registered": the message waits.
  try { await fetchKeys(userId, as); } catch (e) { if (gone(e)) return false; throw new TryLater(e); }
  return isRegistered(userId, key);
}

function isRegistered(userId: string, key: Uint8Array): boolean {
  return key.length > 0 && (registered.get(userId) ?? []).some((k) => sameBytes(k, key));
}
const relationships = new Map<string, { at: number; connected: boolean }>();

/** Whether you (or your anonymous profile) and this person are connected (cached for a minute). */
async function connected(userId: string, as: As = null): Promise<boolean> {
  const key = `${as ?? ''}|${userId}`;
  const hit = relationships.get(key);
  // "Not yet" is asked again soon: accepting a request changes it.
  if (hit && Date.now() - hit.at < (hit.connected ? 60_000 : 2_000)) return hit.connected;
  const card = await withSession(() => ok(api(as).GET('/v1/users/{userId}', { params: { path: { userId } } })));
  const yes = card.relationship === 'connected';
  relationships.set(key, { at: Date.now(), connected: yes });
  return yes;
}

/**
 * "Delivered" receipts go only to connections: any message into a request
 * someone made to you would accept it for you.
 */
async function sendDelivered(chatId: string, from: string, upTo: number, msg: string, as: As = null) {
  if (!(await connected(from, as))) return;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', crypto.getRandomValues(new Uint8Array(32))));
  await withDevice(async (device) => {
    await sendContent(device, chatId, { v: 1, id: crypto.randomUUID(), t: 'receipt', kind: 'delivered', upTo, at: Date.now(), msg }, hash);
    return { result: undefined };
  }, vaultFor(as));
}

type Item = { seq?: number; chatId?: string; messageId?: string; kind?: string; payload?: string };

async function apply(device: Device, c: Contents, item: Item, as: As = null): Promise<Outcome> {
  const chatId = item.chatId ?? '';
  try {
    switch (item.kind) {
      case 'welcome': {
        const gid = bytesUuid(device.join(b64u.decode(item.payload ?? '')));
        if (gid !== chatId) {
          device.forgetGroup(uuidBytes(gid));
          resync.add(gid);
          throw new Error('welcome for another chat');
        }
        // Only a group of the chat's own people and their registered devices: a
        // welcome made by the server into a group of its own is dropped.
        try { await checkMembers(device, chatId); } catch (e) { device.forgetGroup(uuidBytes(chatId)); throw e; }
        forgetKeys();
        emit('chats', undefined);
        return null;
      }
      case 'commit':
      {
        const r = device.process(b64u.decode(item.payload ?? ''));
        forgetKeys(); // a new epoch: new typing key
        // Whichever chat it really changed is the one to check.
        const gid = bytesUuid(r.groupId);
        if (gid !== chatId) recheck.add(gid);
        // A device may have joined by itself: check the group soon (only
        // registered devices of the chat's members stay).
        recheck.add(chatId);
        return null;
      }
      case 'app': {
        const r = device.process(b64u.decode(item.payload ?? ''));
        if (r.kind !== 'application' || bytesUuid(r.groupId) !== chatId) throw new Error('not a message for this chat');
        // The sending device must be one the server lists for the person it
        // claims to be: no one can make a message look like it came from
        // someone else (or from you).
        const claimed = new TextDecoder().decode(r.sender);
        if (!(await belongs(chatId, claimed, as))) throw new Error('message from someone who is not in this chat');
        if (!(await verifySender(claimed, r.senderKey, as))) throw new Error('message from a device not registered to its sender');
        const content = decodeContent(r.plaintext, item.messageId ?? '');
        if (content.t === 'profile') {
          const from = new TextDecoder().decode(r.sender);
          // Only from the other person of a direct chat, about themselves.
          return from && from !== self(as).userId ? { kind: 'profile', userId: from, keys: content.keys } : null;
        }
        if (content.t === 'receipt') {
          // Receipts from your own other devices say nothing about the other person;
          // one in Saved Messages naming a chat is where you read up to on that device.
          if (claimed === self(as).userId) {
            if (as) return null;
            if (content.profiles) return { kind: 'myprofiles', keys: content.profiles };
            return content.chat && content.kind !== 'delivered' ? { kind: 'myread', chatId: content.chat, upTo: content.upTo } : null;
          }
          // "Delivered" always; "read" only if this user shares read receipts too (both ways).
          // Never about messages not written yet (a time far ahead would mark
          // everything sent later as seen).
          const upTo = Math.min(content.upTo, Date.now() + CLOCK_SLACK_MS);
          const msg = content.msg ? { msg: content.msg } : {};
          if (content.kind === 'delivered') return { kind: 'delivered', chatId, upTo, ...msg };
          return !as && sharingNow().readReceipts ? { kind: 'read', chatId, upTo, ...msg } : null;
        }
        const from = claimed;
        // A sender's clock is not trusted to be ahead of ours (a time far in
        // the future would hide unread messages or reorder history).
        if (content.at > Date.now() + CLOCK_SLACK_MS) content.at = Date.now();
        const entry: Entry = content.t === 'unknown'
          ? { messageId: content.id, chatId, from, at: content.at, text: '', unsupported: true }
          : content.t === 'op'
          ? { messageId: content.id, chatId, from, at: content.at, text: '', op: content.op, ...(content.exp ? { exp: content.exp } : {}) }
          : {
            messageId: content.id, chatId, from, at: content.at, text: content.text,
            ...(content.exp ? { exp: content.exp } : {}), ...(content.files ? { files: content.files } : {}),
            ...(content.reply ? { reply: content.reply } : {}), ...(content.fwd ? { fwd: true, ...(content.fwdName ? { fwdName: content.fwdName } : {}) } : {}),
            ...(content.silent ? { silent: true } : {}), ...(content.fa ? { fa: true } : {}), ...(content.emoji ? { emoji: content.emoji } : {}),
          };
        await queueArchive(c, [entry]);
        ownFiles([entry], as);
        return { kind: 'message', entry };
      }
      case 'revoke':
        return { kind: 'revoked', chatId, messageId: item.messageId ?? '' };
      case 'clear':
        // History not yet stored must not bring the wiped chat back.
        c.pendingArchive = c.pendingArchive.filter((e) => e.chatId !== chatId);
        if (chatId in c.drafts) { c.drafts = { ...c.drafts }; delete c.drafts[chatId]; }
        return { kind: 'cleared', chatId };
      default:
        return null;
    }
  } catch (e) {
    if (e instanceof ApiError || e instanceof TryLater) throw e; // network or server trouble: retry later, nothing applied
    // A broken or unreadable item is skipped (never shown) so it cannot block the queue.
    console.warn('inbox item skipped:', item.kind, e instanceof Error ? e.message : String(e));
    // A group change this device couldn't apply means it fell out of step
    // with the chat: it rejoins by itself (after the inbox is read).
    if (item.kind === 'commit' && chatId) resync.add(chatId);
    // A message it couldn't open may mean the same: checked after the inbox.
    if (item.kind === 'app' && chatId) recheck.add(chatId);
    return null;
  }
}

/** Clears a chat's history for you, or for both people in a one-to-one chat. */
export async function clearChat(chatId: string, forEveryone: boolean): Promise<void> {
  await withSession(() => ok(api(asOf(chatId)).POST('/v1/messages/clear', { body: { chatId, forEveryone } })));
  await cache.dropChat(chatId);
  emit('cleared', { chatId });
}

// ---- Profile keys ----

let myKeys: Promise<{ keys: ProfileKeys; photo: string; bio: string }> | null = null;

/** Call after changing your profile or who may see it. */
// A saved name shown at start was replaced by the fresh profile: screens reload it.
onPeerRefreshed((userId) => emit('profile', { userId }));

export function profileChanged() { myKeys = null; }

function mine() {
  myKeys ??= (async () => {
    const [p, priv] = await Promise.all([myProfile(self().userId), withSession(() => ok(getApi().GET('/v1/privacy', { params: { query: { v: 2 } } })))]);
    return { keys: p.keys, photo: priv.photo ?? 'connections', bio: priv.bio ?? 'connections' };
  })();
  myKeys.catch(() => { myKeys = null; });
  return myKeys;
}

/**
 * Gives the other person of a direct chat the profile keys they may have,
 * when anything changed since last time (keys, connection, their devices).
 * Only once you are connected or wrote first: sending into a request they
 * made would accept it on your behalf.
 */
export async function shareProfile(chatRef: ChatSummary): Promise<void> {
  // An anonymous profile has no profile to share: never your name or photo.
  if (chatRef.as || chatRef.kind !== 'direct' || !chatRef.peer) return;
  const peer = chatRef.peer.id;
  const card = await withSession(() => ok(getApi().GET('/v1/users/{userId}', { params: { path: { userId: peer } } })));
  if (card.relationship !== 'connected' && card.relationship !== 'request_sent') return;
  const [chat, my] = await Promise.all([getChat(chatRef.id), mine()]);
  const keys = allowedKeys(my.keys, my.photo as 'everyone', my.bio as 'everyone', card.relationship === 'connected');
  const signature = JSON.stringify({ keys, devices: chat.devices.map((d) => d.deviceId).sort() });
  if ((await vault().read()).profileShared[chat.id] === signature) return;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', crypto.getRandomValues(new Uint8Array(32))));
  await withDevice(async (device) => {
    await sendContent(device, chat.id, { v: 1, id: crypto.randomUUID(), t: 'profile', keys, at: Date.now() }, hash);
    return { result: undefined };
  });
  await markShared(chat.id, signature);
}

/**
 * Keeps your own devices in step, through Saved Messages (only your devices
 * are in it): adds a newly signed-in device to it, then gives it the profile
 * keys other people shared with you, so their names and photos show there
 * too. Runs at start and every minute; sends only when your devices changed.
 */
export async function syncMyDevices(): Promise<void> {
  if (!savedChatId) return;
  const saved = await getChat(savedChatId);
  await syncMembers(saved).catch(() => undefined);
  const fresh = await getChat(savedChatId);
  const c = await vault().read();
  if (!fresh.devices.some((d) => d.deviceId === self().deviceId)) return;
  const keys = c.profileKeys;
  if (Object.keys(keys).length === 0 || fresh.devices.length < 2) return;
  const signature = JSON.stringify({ people: Object.keys(keys).sort(), devices: fresh.devices.map((d) => d.deviceId).sort() });
  if (c.profileShared[fresh.id] === signature) return;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', crypto.getRandomValues(new Uint8Array(32))));
  await withDevice(async (device) => {
    await sendContent(device, fresh.id, { v: 1, id: crypto.randomUUID(), t: 'receipt', upTo: 0, at: Date.now(), kind: 'read', profiles: keys }, hash);
    return { result: undefined };
  });
  await markShared(fresh.id, signature);
}

/** Shares updated keys in every direct chat (after a profile or privacy change). */
export async function shareProfileEverywhere(): Promise<void> {
  profileChanged();
  for (const c of (await listChats()).filter((x) => !x.as)) {
    await shareProfile(c).catch(() => undefined);
  }
}

// ---- Search ----

/** People by username: exact always, prefix (3+ characters) among those who allow it. */
export async function searchUsers(query: string): Promise<{ id: string; username: string; badges?: Badges }[]> {
  const r = await withSession(() => ok(getApi().POST('/v1/users/search', { body: { query } })));
  return (r.results ?? []).map((u) => ({ id: u.id ?? '', username: u.username ?? '', badges: u.badges })).filter((u) => u.id && u.id !== self().userId);
}

const searchCache = new Map<string, Entry[]>();
/** Drops the decrypted messages kept for searching (the app locked). */
export const forgetSearch = () => searchCache.clear();
on('message', (e) => { const l = searchCache.get(e.chatId); if (l) l.push(e); });
on('revoked', (r) => { const l = searchCache.get(r.chatId); if (l) searchCache.set(r.chatId, l.filter((x) => x.messageId !== r.messageId)); });
on('cleared', (c) => { searchCache.delete(c.chatId); });

/** Messages containing the words, across every chat, searched on this device. */
export async function searchMessages(chats: ChatSummary[], query: string, limit = 40): Promise<Entry[]> {
  const q = query.trim().toLowerCase();
  if (q.length < 2) return [];
  const out: Entry[] = [];
  for (const c of chats) {
    let list = searchCache.get(c.id);
    if (!list) { list = await fullHistory(c.id).catch(() => []); searchCache.set(c.id, list); }
    const { messages } = fold(list);
    for (const e of messages) if (e.text.toLowerCase().includes(q)) out.push(e);
  }
  return out.sort((a, b) => b.at - a.at).slice(0, limit);
}

// ---- Last seen ----

export type LastSeen = 'online' | 'recently' | 'within_week' | 'within_month' | 'long_ago' | 'hidden';

/** Approximate last-seen statuses, as each person's privacy setting allows. */
export async function lastSeen(userIds: string[]): Promise<Record<string, LastSeen>> {
  if (userIds.length === 0) return {};
  const r = await withSession(() => ok(getApi().POST('/v1/presence/query', { body: { userIds: userIds.slice(0, 100) } })));
  return (r.statuses ?? {}) as Record<string, LastSeen>;
}

// Getters, so each read is in the current language.
export const lastSeenLabel: Record<LastSeen, string> = {
  get online() { return t('online'); }, get recently() { return t('last seen recently'); }, get within_week() { return t('last seen within a week'); },
  get within_month() { return t('last seen within a month'); }, get long_ago() { return t('last seen a long time ago'); }, hidden: '',
};
