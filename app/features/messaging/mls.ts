// Every change to this device's MLS state goes through here: one at a time
// across all tabs (the vault's lock), always loaded from the vault and saved back,
// so two tabs can never fork the state.
import { Device, loadCore } from '@/crypto/core';
import { vault, withVaultLock, type Contents, type VaultLike } from '@/features/vault/vault';

export interface Step<T> { result: T; inboxSeq?: number }

export async function withDevice<T>(fn: (device: Device, contents: Contents) => Promise<Step<T>>, v: VaultLike = vault()): Promise<T> {
  await loadCore();
  const run = async () => {
    const c = await v.read();
    if (!c.deviceState) throw new Error('device not set up');
    const device = Device.restore(c.deviceState);
    try {
      const { result, inboxSeq } = await fn(device, c);
      await v.write({ ...c, deviceState: device.exportState(), inboxSeq: inboxSeq ?? c.inboxSeq });
      return result;
    } catch (e) {
      // Save whatever the step already did to the state (a message encrypted
      // and maybe sent, a commit merged or discarded) before reporting the
      // error: rolling back would make the next message reuse its keys.
      await v.write({ ...c, deviceState: device.exportState() });
      throw e;
    } finally {
      device.free();
    }
  };
  return withVaultLock(run);
}

/** Reads from this device's MLS state without changing it (no lock, no write). */
export async function readDevice<T>(fn: (device: Device) => T, v: VaultLike = vault()): Promise<T> {
  await loadCore();
  const c = await v.read();
  if (!c.deviceState) throw new Error('device not set up');
  const device = Device.restore(c.deviceState);
  try {
    return fn(device);
  } finally {
    device.free();
  }
}
