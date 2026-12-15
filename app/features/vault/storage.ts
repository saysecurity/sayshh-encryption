// Where the vault keeps its records. In the browser: IndexedDB, which can
// hold a non-extractable CryptoKey as is. Tests use the in-memory version.

export interface VaultStorage {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  /** Several records together: all of them, or none. */
  putAll(values: Record<string, unknown>): Promise<void>;
  clear(): Promise<void>;
}

const DB = 'securechat-vault';
const STORE = 'records';

function request<T>(r: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
}

let db: Promise<IDBDatabase> | undefined;
function open(): Promise<IDBDatabase> {
  db ??= new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => {
      // Another tab deleting the database (logout) closes ours.
      r.result.onversionchange = () => { r.result.close(); db = undefined; };
      resolve(r.result);
    };
    r.onerror = () => reject(r.error);
  });
  return db;
}

export const indexedDbStorage: VaultStorage = {
  async get<T>(key: string) {
    const tx = (await open()).transaction(STORE, 'readonly');
    return (await request(tx.objectStore(STORE).get(key))) as T | undefined;
  },
  async put(key, value) {
    const tx = (await open()).transaction(STORE, 'readwrite');
    await request(tx.objectStore(STORE).put(value, key));
  },
  async putAll(values) {
    const tx = (await open()).transaction(STORE, 'readwrite');
    const done = new Promise<void>((resolve, reject) => { tx.oncomplete = () => resolve(); tx.onerror = tx.onabort = () => reject(tx.error ?? new Error('vault: not saved')); });
    for (const [key, value] of Object.entries(values)) tx.objectStore(STORE).put(value, key);
    await done;
  },
  async clear() {
    const d = await db?.catch(() => undefined);
    d?.close();
    db = undefined;
    await request(indexedDB.deleteDatabase(DB) as unknown as IDBRequest<undefined>);
  },
};

export function memoryStorage(): VaultStorage {
  const m = new Map<string, unknown>();
  return {
    get: async <T,>(k: string) => m.get(k) as T | undefined,
    put: async (k, v) => { m.set(k, v); },
    putAll: async (all) => { for (const [k, v] of Object.entries(all)) m.set(k, v); },
    clear: async () => { m.clear(); },
  };
}
