// This device's end-to-end encryption identity: created on first use after
// login, registered with the server (public keys only) and kept stocked with
// key packages so others can add it to chats. The private side lives only in
// the vault.
//
// Rule: the new state is saved in the vault before anything is sent, so the
// server never holds a key package whose private key this device lost.
import { ApiError, ok } from '@/api/client';
import { Device, loadCore } from '@/crypto/core';
import { b64u } from '@/lib/base64';
import { getApi, withSession } from '@/features/session/session';
import type { VaultLike } from '@/features/vault/vault';
import type { Api } from '@/api/client';

/** Top up when fewer than this many one-time key packages are left on the server. */
const LOW = 50;
/** One upload's worth (the server keeps at most 200). */
const BATCH = 100;

/** The server holds other keys for this login than the ones on this device: only a new login fixes it. */
export class DeviceKeysLost extends Error {
  constructor() { super('This device’s keys are missing. Log in again.'); this.name = 'DeviceKeysLost'; }
}

export interface ReadyDevice { deviceId: string; keyPackagesLeft: number }

/**
 * Makes sure this identity has a registered device with key packages on the
 * server. userId names whose device it is (the account, or one of its
 * anonymous profiles, each with keys of its own); api acts as that identity.
 */
export async function ensureDevice(vault: VaultLike, userId: string, api: Api = getApi(), batchSize = BATCH, low = LOW): Promise<ReadyDevice> {
  await loadCore();

  // 1. Keys: made once, saved before registration.
  const registered = await vault.update(async (c) => {
    const device = c.deviceState ? Device.restore(c.deviceState) : Device.create(new TextEncoder().encode(userId));
    try {
      const contents = { ...c, deviceState: c.deviceState ?? device.exportState() };
      return { contents, result: { deviceId: c.deviceId, signatureKey: device.signatureKey(), credential: device.credential() } };
    } finally {
      device.free();
    }
  });

  // 2. Registration (a retry with the same keys is answered with the same ID).
  let deviceId = registered.deviceId;
  if (!deviceId) {
    try {
      const r = await withSession(() => ok(api.POST('/v1/devices', { body: { signatureKey: b64u.encode(registered.signatureKey), credential: b64u.encode(registered.credential) } })));
      deviceId = r.deviceId ?? '';
    } catch (e) {
      if (e instanceof ApiError && e.code === 'device_keys_differ') throw new DeviceKeysLost();
      throw e;
    }
    const id = deviceId;
    await vault.update(async (c) => ({ contents: { ...c, deviceId: id }, result: undefined }));
  } else {
    const me = await withSession(() => ok(api.GET('/v1/devices/me'))).catch((e: unknown) => {
      if (e instanceof ApiError && e.code === 'device_not_registered') throw new DeviceKeysLost();
      throw e;
    });
    if (me.deviceId !== deviceId) throw new DeviceKeysLost();
  }

  // 3. Key packages.
  const { remaining } = await withSession(() => ok(api.GET('/v1/devices/key-packages/count')));
  let left = remaining ?? 0;
  const contents = await vault.read();
  if (left < low || !contents.lastResortUploaded) {
    const batch = await vault.update(async (c) => {
      const device = Device.restore(c.deviceState ?? new Uint8Array());
      try {
        const kps = left < low ? device.keyPackages(Math.min(batchSize, 200 - left)) : [];
        const lastResort = c.lastResortUploaded ? undefined : device.lastResortKeyPackage();
        return { contents: { ...c, deviceState: device.exportState() }, result: { kps, lastResort } };
      } finally {
        device.free();
      }
    });
    const r = await withSession(() => ok(api.POST('/v1/devices/key-packages', {
      body: { keyPackages: batch.kps.map(b64u.encode), ...(batch.lastResort ? { lastResort: b64u.encode(batch.lastResort) } : {}) },
    })));
    left = r.remaining ?? left;
    if (batch.lastResort) await vault.update(async (c) => ({ contents: { ...c, lastResortUploaded: true }, result: undefined }));
  }
  return { deviceId, keyPackagesLeft: left };
}
