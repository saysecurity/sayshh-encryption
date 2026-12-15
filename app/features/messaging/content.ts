import { MAX_FILE } from '@/features/files/crypto';
import { MAX_VIDEO, MAX_VOICE, MAX_VOICE_SECONDS, safeName, type Kind } from '@/features/files/checks';
import type { Attachment } from '@/features/files/transfer';
import type { ProfileKeys } from '@/features/vault/vault';

// What travels inside MLS (the server never sees it) and what is stored in
// the history archive (encrypted with the history key).

export const uuidBytes = (id: string): Uint8Array => {
  const hex = id.replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/i.test(hex)) throw new Error('bad uuid');
  return Uint8Array.from(hex.match(/../g) ?? [], (h) => parseInt(h, 16));
};

export const bytesUuid = (b: Uint8Array): string => {
  const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
};

/**
 * An application message. `id` repeats the server's message ID so it cannot
 * be swapped. `exp` (ms) is when it disappears under the chat's auto-delete
 * timer. A receipt says "I have read your messages up to this time".
 */
export type Content =
  | {
    v: 1; id: string; t: 'text'; text: string; at: number; exp?: number; files?: Attachment[]; reply?: Quote;
    /** Forwarded; `fwdName` is the original author's name, when they allow it. */
    fwd?: boolean; fwdName?: string;
    /** Sent without sound: the recipient isn't notified. */
    silent?: boolean;
    /** The author lets forwards of this message show their name (their "forwards" privacy). */
    fa?: boolean;
    /** Custom emoji used in the text as :code: (with each pack's key, so the recipient can see them). */
    emoji?: EmojiRef[];
  }
  /** chat: sent in Saved Messages to your own other devices, "I read this chat up to upTo" (they keep the same unread state). */
  /** profiles: sent in Saved Messages to your own new devices: the profile keys others shared with you (so names and photos show there too). */
  | { v: 1; id: string; t: 'receipt'; upTo: number; at: number; kind?: 'read' | 'delivered'; chat?: string; profiles?: Record<string, ProfileKeys>; /** The newest message it covers. */ msg?: string }
  | { v: 1; id: string; t: 'profile'; keys: ProfileKeys; at: number }
  | { v: 1; id: string; t: 'op'; op: Op; at: number; exp?: number }
  /** A kind of message this version doesn't know (sent by a newer app). */
  | { v: 1; id: string; t: 'unknown'; at: number };

/** A reply's quote of the message it answers: its start, or (part) the words chosen. */
export interface Quote { id: string; from: string; text: string; part?: boolean }
export const MAX_QUOTE = 1024;

/**
 * Changes to earlier messages, sent as messages of their own (the server
 * can't tell them apart) and kept in history, then folded in on loading:
 * an edit (own messages only), a reaction on or off, a pin on or off.
 */
export type Op =
  | { kind: 'edit'; target: string; text: string; emoji?: EmojiRef[] }
  | { kind: 'react'; target: string; emoji: string; on: boolean; ref?: EmojiRef }
  /** A pin: for both (default), or only for the person who pinned it (`me`). */
  | { kind: 'pin'; target: string; on: boolean; me?: true };

export const REACTIONS = ['👍', '❤️', '😂', '😮', '😢', '🙏'] as const;
export type Reaction = (typeof REACTIONS)[number];

/**
 * A custom emoji: its :code: in the text, its pack and image, and (for a
 * member's pack, sealed) the pack's key. Official packs need no key.
 */
export interface EmojiRef { c: string; p: string; i: string; k?: string }
export const EMOJI_CODE = /^[a-z0-9_]{2,32}$/;
export const MAX_EMOJI_REFS = 30;
/** A custom-emoji reaction is written as its :code:. */
export const CUSTOM_REACTION = /^:[a-z0-9_]{2,32}:$/;

export const MAX_TEXT = 4096;
export const MAX_FILES = 10;

const KINDS: Kind[] = ['image/jpeg', 'image/png', 'image/webp', 'video/mp4', 'video/quicktime', 'video/webm', 'audio/webm', 'audio/mp4', 'application/pdf', 'application/zip'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const KEY = /^[A-Za-z0-9_-]{43}$/;

/** Profile keys as received: only well-formed 32-byte keys are kept. */
/** Profile keys by user ID (at most 5000 people); anything malformed is dropped. */
function profileMap(v: unknown): Record<string, ProfileKeys> {
  const out: Record<string, ProfileKeys> = {};
  for (const [id, keys] of Object.entries(v as Record<string, unknown>).slice(0, 5000)) {
    if (!UUID.test(id)) continue;
    try { out[id] = profileKeys(keys); } catch { /* skip */ }
  }
  return out;
}

function profileKeys(v: unknown): ProfileKeys {
  if (!v || typeof v !== 'object') throw new Error('message: bad profile keys');
  const o = v as Record<string, unknown>;
  const photo = o.photo as Record<string, unknown> | undefined;
  return {
    ...(typeof o.name === 'string' && KEY.test(o.name) ? { name: o.name } : {}),
    ...(typeof o.bio === 'string' && KEY.test(o.bio) ? { bio: o.bio } : {}),
    ...(photo && typeof photo.id === 'string' && UUID.test(photo.id) && typeof photo.key === 'string' && KEY.test(photo.key) ? { photo: { id: photo.id, key: photo.key } } : {}),
  };
}

/** Attachments as received: every field checked, the name cleaned again. */
function attachments(v: unknown): Attachment[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v) || v.length > MAX_FILES) throw new Error('message: bad attachments');
  return v.map((x: Record<string, unknown>) => {
    const kind = x.kind as Kind;
    if (typeof x.fileId !== 'string' || !UUID.test(x.fileId) || typeof x.key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(x.key)
      || !KINDS.includes(kind) || typeof x.name !== 'string' || typeof x.size !== 'number' || x.size < 1 || x.size > MAX_FILE
      || (kind.startsWith('video/') && x.size > MAX_VIDEO) || (kind.startsWith('audio/') && x.size > MAX_VOICE)) {
      throw new Error('message: bad attachment');
    }
    const dim = (n: unknown) => (typeof n === 'number' && n > 0 && n <= 8192 ? n : undefined);
    const w = dim(x.w);
    const h = dim(x.h);
    const photo = kind.startsWith('image/');
    // A voice message: its length and waveform, both checked (the waveform is 64 levels).
    const voice = kind.startsWith('audio/') && x.voice === true && typeof x.dur === 'number' && x.dur > 0 && x.dur <= MAX_VOICE_SECONDS
      && typeof x.wave === 'string' && /^[A-Za-z0-9_-]{86}$/.test(x.wave);
    return {
      fileId: x.fileId, key: x.key, kind, name: safeName(x.name, kind), size: x.size, ...(w && h ? { w, h } : {}),
      ...(photo && x.spoiler === true ? { spoiler: true } : {}), ...(photo && x.once === true ? { once: true } : {}),
      ...(voice ? { voice: true as const, dur: Math.round((x.dur as number) * 10) / 10, wave: x.wave as string } : {}),
    };
  });
}

/** Custom emoji references as received: every field checked. */
export function emojiRefs(v: unknown): EmojiRef[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v) || v.length > MAX_EMOJI_REFS) throw new Error('message: bad emoji');
  return v.map((x: Record<string, unknown>) => emojiRef(x));
}
function emojiRef(x: unknown): EmojiRef {
  const o = x as Record<string, unknown>;
  if (!o || typeof o.c !== 'string' || !EMOJI_CODE.test(o.c) || typeof o.p !== 'string' || !UUID.test(o.p) || typeof o.i !== 'string' || !UUID.test(o.i)
    || (o.k !== undefined && (typeof o.k !== 'string' || !KEY.test(o.k)))) throw new Error('message: bad emoji');
  return { c: o.c, p: o.p, i: o.i, ...(typeof o.k === 'string' ? { k: o.k } : {}) };
}

function quote(v: unknown): Quote | undefined {
  if (v === undefined) return undefined;
  const o = v as Record<string, unknown>;
  if (!o || typeof o.id !== 'string' || !UUID.test(o.id) || typeof o.from !== 'string' || o.from.length > 64 || typeof o.text !== 'string') throw new Error('message: bad reply');
  const part = o.part === true;
  return { id: o.id, from: o.from, text: o.text.slice(0, part ? MAX_QUOTE : 200), ...(part ? { part } : {}) };
}

function op(v: unknown): Op {
  const o = v as Record<string, unknown>;
  if (!o || typeof o.target !== 'string' || !UUID.test(o.target)) throw new Error('message: bad change');
  if (o.kind === 'edit' && typeof o.text === 'string' && o.text.length > 0 && o.text.length <= MAX_TEXT) {
    const emoji = emojiRefs(o.emoji);
    return { kind: 'edit', target: o.target, text: o.text, ...(emoji?.length ? { emoji } : {}) };
  }
  if (o.kind === 'react' && REACTIONS.includes(o.emoji as Reaction) && typeof o.on === 'boolean') return { kind: 'react', target: o.target, emoji: o.emoji as Reaction, on: o.on };
  if (o.kind === 'react' && typeof o.emoji === 'string' && CUSTOM_REACTION.test(o.emoji) && typeof o.on === 'boolean') {
    const ref = emojiRef(o.ref);
    if (`:${ref.c}:` !== o.emoji) throw new Error('message: bad emoji');
    return { kind: 'react', target: o.target, emoji: o.emoji, on: o.on, ref };
  }
  if (o.kind === 'pin' && typeof o.on === 'boolean') return { kind: 'pin', target: o.target, on: o.on, ...(o.me === true ? { me: true as const } : {}) };
  throw new Error('message: bad change');
}

const fwdName = (v: unknown) => (typeof v === 'string' && v.trim() && v.length <= 130 ? { fwdName: v.trim() } : {});

export function encodeContent(c: Content): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(c));
}

export function decodeContent(b: Uint8Array, messageId: string): Content {
  const o = JSON.parse(new TextDecoder().decode(b)) as Record<string, unknown>;
  if (o.v !== 1 || o.id !== messageId || typeof o.at !== 'number') throw new Error('message: unknown or mismatched content');
  if (o.t === 'text' && typeof o.text === 'string' && o.text.length <= MAX_TEXT && (o.exp === undefined || typeof o.exp === 'number')) {
    const files = attachments(o.files);
    if (!o.text && !files?.length) throw new Error('message: empty');
    const reply = quote(o.reply);
    const emoji = emojiRefs(o.emoji);
    return {
      v: 1, id: messageId, t: 'text', text: o.text, at: o.at, ...(typeof o.exp === 'number' ? { exp: o.exp } : {}), ...(files?.length ? { files } : {}),
      ...(reply ? { reply } : {}), ...(o.fwd === true ? { fwd: true } : {}), ...(o.fwd === true ? fwdName(o.fwdName) : {}),
      ...(o.silent === true ? { silent: true } : {}), ...(o.fa === true ? { fa: true } : {}), ...(emoji?.length ? { emoji } : {}),
    };
  }
  if (o.t === 'receipt' && typeof o.upTo === 'number') return { v: 1, id: messageId, t: 'receipt', upTo: o.upTo, at: o.at, kind: o.kind === 'delivered' ? 'delivered' : 'read', ...(typeof o.msg === 'string' && UUID.test(o.msg) ? { msg: o.msg } : {}), ...(typeof o.chat === 'string' && /^[0-9a-f-]{36}$/.test(o.chat) ? { chat: o.chat } : {}), ...(o.profiles && typeof o.profiles === 'object' ? { profiles: profileMap(o.profiles) } : {}) };
  if (o.t === 'op') return { v: 1, id: messageId, t: 'op', op: op(o.op), at: o.at, ...(typeof o.exp === 'number' ? { exp: o.exp } : {}) };
  if (o.t === 'profile') return { v: 1, id: messageId, t: 'profile', keys: profileKeys(o.keys), at: o.at };
  if (typeof o.t === 'string' && o.t.length <= 32) return { v: 1, id: messageId, t: 'unknown', at: o.at };
  throw new Error('message: unknown content');
}

/**
 * One message as this user keeps it in their history. `deleteToken` (own
 * messages only) deletes it for everyone; `exp` is its auto-delete time.
 */
export interface Entry {
  messageId: string; chatId: string; from: string; at: number; text: string; exp?: number; deleteToken?: string; files?: Attachment[];
  /** Shown at once while it is still being sent (only in the sender's open chat). */
  pending?: boolean;
  /** While sending: this device's own copies of the photos/files (never sent; previews are blob: URLs). */
  local?: { url: string | null; kind: string; name: string; w?: number; h?: number }[];
  reply?: Quote; fwd?: boolean; fwdName?: string; silent?: boolean; fa?: boolean;
  /** Custom emoji in the text (see EmojiRef). */
  emoji?: EmojiRef[];
  /** A message this version can't show ("update to see this"). */
  unsupported?: boolean;
  /** Set on change entries (see Op); these are folded into their target, not shown. */
  op?: Op;
  /** Filled in by folding: when it was last edited, and who reacted with what. */
  edited?: number; reactions?: Record<string, string[]>;
  /** For custom-emoji reactions: the emoji behind each :code:. */
  reactionRefs?: Record<string, EmojiRef>;
}

/**
 * History as shown: change entries applied to their targets (an edit only
 * from the message's own author), plus the chat's pinned messages.
 */
export function fold(list: Entry[], viewer?: string): { messages: Entry[]; pinned: string[]; pinNotes: { at: number; from: string; target: string; id: string }[] } {
  const byId = new Map<string, Entry>();
  const messages: Entry[] = [];
  let pinned: string[] = [];
  // Shared pins as they happened, for "… pinned a message" notes in the chat.
  const pinNotes: { at: number; from: string; target: string; id: string }[] = [];
  for (const e of [...list].sort((a, b) => a.at - b.at)) {
    if (!e.op) {
      const copy = { ...e };
      byId.set(e.messageId, copy);
      messages.push(copy);
      continue;
    }
    const target = byId.get(e.op.target);
    if (e.op.kind === 'pin') {
      // A pin only for its maker counts only on their own devices.
      if (e.op.me && viewer !== undefined && e.from !== viewer) continue;
      pinned = pinned.filter((id) => id !== e.op?.target);
      if (e.op.on && target) pinned.push(e.op.target);
      if (e.op.on && target && !e.op.me) pinNotes.push({ at: e.at, from: e.from, target: e.op.target, id: e.messageId });
      continue;
    }
    if (!target) continue;
    if (e.op.kind === 'edit' && e.from === target.from) {
      target.text = e.op.text;
      target.edited = e.at;
      if (e.op.emoji) target.emoji = e.op.emoji; else delete target.emoji;
    }
    if (e.op.kind === 'react') {
      const r: Record<string, string[]> = {};
      for (const [k, users] of Object.entries(target.reactions ?? {})) {
        const left = users.filter((u) => u !== e.from); // one reaction per person
        if (left.length) r[k] = left;
      }
      if (e.op.on) {
        r[e.op.emoji] = [...(r[e.op.emoji] ?? []), e.from];
        if (e.op.ref) target.reactionRefs = { ...(target.reactionRefs ?? {}), [e.op.emoji]: e.op.ref };
      }
      target.reactions = r;
    }
  }
  return { messages, pinned, pinNotes };
}

const enc = new TextEncoder();
const bs = (u: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(u);
const aad = (chatId: string, messageId: string) => enc.encode(`secure-chat archive v1 ${chatId} ${messageId}`);

async function key(historyKey: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', bs(historyKey), 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function sealEntry(historyKey: Uint8Array, e: Entry): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = enc.encode(JSON.stringify({ v: 1, f: e.from, a: e.at, t: e.text, x: e.exp, d: e.deleteToken, k: e.files, r: e.reply, w: e.fwd, wn: e.fwdName, s: e.silent, fa: e.fa, o: e.op, n: e.unsupported, em: e.emoji }));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(e.chatId, e.messageId) }, await key(historyKey), body));
  const out = new Uint8Array(1 + 12 + ct.length);
  out.set([1]); out.set(iv, 1); out.set(ct, 13);
  return out;
}

export async function openEntry(historyKey: Uint8Array, chatId: string, messageId: string, blob: Uint8Array): Promise<Entry> {
  if (blob[0] !== 1) throw new Error('archive: unknown format');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bs(blob.subarray(1, 13)), additionalData: aad(chatId, messageId) }, await key(historyKey), bs(blob.subarray(13)));
  const o = JSON.parse(new TextDecoder().decode(pt)) as { v: number; f: string; a: number; t: string; x?: number; d?: string; k?: unknown; r?: unknown; w?: boolean; wn?: unknown; s?: boolean; fa?: boolean; o?: unknown; n?: boolean; em?: unknown };
  const files = attachments(o.k);
  const reply = quote(o.r);
  let emoji: EmojiRef[] | undefined;
  try { emoji = emojiRefs(o.em); } catch { emoji = undefined; }
  return {
    messageId, chatId, from: o.f, at: o.a, text: o.t, ...(o.x ? { exp: o.x } : {}), ...(o.d ? { deleteToken: o.d } : {}), ...(files?.length ? { files } : {}),
    ...(reply ? { reply } : {}), ...(o.w ? { fwd: true, ...fwdName(o.wn) } : {}), ...(o.s ? { silent: true } : {}), ...(o.fa ? { fa: true } : {}),
    ...(o.o ? { op: op(o.o) } : {}), ...(o.n ? { unsupported: true } : {}), ...(emoji?.length ? { emoji } : {}),
  };
}
