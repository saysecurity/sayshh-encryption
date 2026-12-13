// The encryption core (Rust + OpenMLS, compiled to WebAssembly) as typed
// functions. Everything here runs on this device; the server only ever sees
// the bytes these functions return. Built by crypto/scripts/build-web.sh.
import init, { Device as RawDevice, initSync } from './pkg/sc_core.js';
import { WASM_PATH, WASM_SHA256 } from './pkg/location';

export type Incoming =
  | { kind: 'application'; groupId: Uint8Array; plaintext: Uint8Array; sender: Uint8Array; senderKey: Uint8Array }
  | { kind: 'commit'; groupId: Uint8Array; epoch: number }
  | { kind: 'proposal'; groupId: Uint8Array };

const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');

let ready: Promise<void> | undefined;

/** Throws unless the bytes are exactly the module recorded at build time. */
export async function verifyModule(wasm: BufferSource): Promise<void> {
  if (hex(await crypto.subtle.digest('SHA-256', wasm)) !== WASM_SHA256) throw new Error('The encryption module failed its integrity check.');
}

/** Loads the core once. The file is checked against the hash recorded at build time before it runs. */
export function loadCore(bytes?: BufferSource): Promise<void> {
  ready ??= (async () => {
    const wasm = bytes ?? (await (await fetch(WASM_PATH, { credentials: 'omit', cache: 'force-cache' })).arrayBuffer());
    await verifyModule(wasm);
    if (bytes) initSync({ module: wasm });
    else await init({ module_or_path: wasm });
  })();
  ready.catch(() => { ready = undefined; });
  return ready;
}

/** This device's MLS state: signing key, chats, key packages. Call `free()` when done. */
export class Device {
  private constructor(private raw: RawDevice) {}

  static create(identity: Uint8Array) { return new Device(RawDevice.create(identity)); }
  static restore(state: Uint8Array) { return new Device(RawDevice.restore(state)); }

  /** Full state to save, encrypted, on this device. */
  exportState(): Uint8Array { return this.raw.exportState(); }
  signatureKey(): Uint8Array { return this.raw.signatureKey(); }
  credential(): Uint8Array { return this.raw.credential(); }
  keyPackages(count: number): Uint8Array[] { return this.raw.keyPackages(count) as Uint8Array[]; }
  lastResortKeyPackage(): Uint8Array { return this.raw.lastResortKeyPackage(); }

  createGroup(groupId: Uint8Array) { this.raw.createGroup(groupId); }
  /** Drops this device's copy of a group (to start it afresh). */
  forgetGroup(groupId: Uint8Array) { this.raw.forgetGroup(groupId); }
  addMembers(groupId: Uint8Array, keyPackages: Uint8Array[]): { commit: Uint8Array; welcome: Uint8Array } {
    return this.raw.addMembers(groupId, keyPackages) as { commit: Uint8Array; welcome: Uint8Array };
  }
  /** [identity, signature key] inside a key package, after checking its signature. */
  keyPackageOwner(keyPackage: Uint8Array): [Uint8Array, Uint8Array] { return this.raw.keyPackageOwner(keyPackage) as unknown as [Uint8Array, Uint8Array]; }
  /** Every member device as [identity, signature key]. */
  memberKeys(groupId: Uint8Array): [Uint8Array, Uint8Array][] { return (this.raw.memberKeys(groupId) as unknown as Uint8Array[][]).map((p) => [p[0] ?? new Uint8Array(), p[1] ?? new Uint8Array()]); }
  memberSignatureKeys(groupId: Uint8Array): Uint8Array[] { return this.raw.memberSignatureKeys(groupId) as Uint8Array[]; }
  /** Removes devices by signature key; the commit is pending until merged or discarded. */
  removeMembers(groupId: Uint8Array, signatureKeys: Uint8Array[]): Uint8Array { return this.raw.removeMembers(groupId, signatureKeys); }
  mergePendingCommit(groupId: Uint8Array): number { return this.raw.mergePendingCommit(groupId); }
  discardPendingCommit(groupId: Uint8Array) { this.raw.discardPendingCommit(groupId); }
  join(welcome: Uint8Array): Uint8Array { return this.raw.join(welcome); }
  /** The chat's join details for its current epoch (published for members' new devices). */
  groupInfo(groupId: Uint8Array): Uint8Array { return this.raw.groupInfo(groupId); }
  /** Joins a chat by itself from its join details: [groupId, commit] (commit pending). */
  joinExternal(groupInfo: Uint8Array): [Uint8Array, Uint8Array] { return this.raw.joinExternal(groupInfo) as unknown as [Uint8Array, Uint8Array]; }

  encrypt(groupId: Uint8Array, plaintext: Uint8Array): Uint8Array { return this.raw.encrypt(groupId, plaintext); }
  process(message: Uint8Array): Incoming { return this.raw.process(message) as Incoming; }
  epoch(groupId: Uint8Array): number { return this.raw.epoch(groupId); }
  /** A per-epoch secret all current members share (MLS exporter). */
  exportSecret(groupId: Uint8Array, label: string, length: number): Uint8Array { return this.raw.exportSecret(groupId, label, length); }
  members(groupId: Uint8Array): Uint8Array[] { return this.raw.members(groupId) as Uint8Array[]; }

  free() { this.raw.free(); }
}
