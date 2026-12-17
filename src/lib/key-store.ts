/**
 * Browser-side storage for the user's encryption key during a session.
 *
 * The key is a non-extractable CryptoKey kept in IndexedDB, which stores
 * CryptoKey objects by structured clone without exposing their bytes. Script
 * running in the page (including injected script) can still ask the browser
 * to encrypt/decrypt with it while the page is open, but cannot read or
 * send away the key itself.
 *
 * Scope: each tab gets a random handle in sessionStorage that names its
 * IndexedDB record, so the key survives a reload of that tab but a new tab
 * must sign in again (same as the previous sessionStorage behaviour).
 * Records expire with the 24 h session cookie; logout removes all of them.
 */

const LEGACY_RAW_KEY_ITEM = "encryptionKey";
const HANDLE_ITEM = "encryptionKeyHandle";
const KEY_TTL_MS = 24 * 60 * 60 * 1000; // matches the JWT/cookie lifetime

const DB_NAME = "password-store";
const DB_VERSION = 1;
const STORE_NAME = "session-keys";

export interface StoredKey {
  key: CryptoKey;
  expiresAt: number;
}

/** Minimal record storage; IndexedDB in the browser, in-memory in tests. */
export interface KeyRecordStore {
  get(id: string): Promise<StoredKey | undefined>;
  put(id: string, record: StoredKey): Promise<void>;
  delete(id: string): Promise<void>;
  clear(): Promise<void>;
  deleteExpired(now: number): Promise<void>;
}

type SessionStorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export interface SessionKeyStore {
  save(key: CryptoKey): Promise<void>;
  load(): Promise<CryptoKey | null>;
  clear(): Promise<void>;
}

function randomHandle(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) =>
    b.toString(16).padStart(2, "0")
  ).join("");
}

function isUsable(record: StoredKey | undefined, now: number): record is StoredKey {
  return (
    record !== undefined &&
    typeof record.expiresAt === "number" &&
    record.expiresAt > now &&
    record.key !== null &&
    typeof record.key === "object"
  );
}

export function createSessionKeyStore(
  records: () => KeyRecordStore,
  session: () => SessionStorageLike,
  now: () => number = Date.now
): SessionKeyStore {
  return {
    async save(key) {
      if (key.extractable) {
        throw new Error("Refusing to store an extractable key");
      }
      const storage = session();
      const db = records();
      // Earlier versions kept the raw key bytes here; never leave them.
      storage.removeItem(LEGACY_RAW_KEY_ITEM);
      await db.deleteExpired(now());

      const previous = storage.getItem(HANDLE_ITEM);
      if (previous) await db.delete(previous);

      const handle = randomHandle();
      await db.put(handle, { key, expiresAt: now() + KEY_TTL_MS });
      storage.setItem(HANDLE_ITEM, handle);
    },

    async load() {
      const storage = session();
      storage.removeItem(LEGACY_RAW_KEY_ITEM);

      const handle = storage.getItem(HANDLE_ITEM);
      if (!handle) return null;

      const db = records();
      const record = await db.get(handle);
      if (!isUsable(record, now())) {
        await db.delete(handle);
        storage.removeItem(HANDLE_ITEM);
        return null;
      }
      return record.key;
    },

    async clear() {
      const storage = session();
      storage.removeItem(LEGACY_RAW_KEY_ITEM);
      storage.removeItem(HANDLE_ITEM);
      // Logout clears the shared cookie for every tab, so drop every key.
      await records().clear();
    },
  };
}

// --- IndexedDB backend ---

function promisify<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function openDatabase(): Promise<IDBDatabase> {
  const request = indexedDB.open(DB_NAME, DB_VERSION);
  request.onupgradeneeded = () => {
    request.result.createObjectStore(STORE_NAME);
  };
  return promisify(request);
}

async function withStore<T>(
  mode: IDBTransactionMode,
  action: (store: IDBObjectStore) => Promise<T>
): Promise<T> {
  const db = await openDatabase();
  try {
    const tx = db.transaction(STORE_NAME, mode);
    const done = new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
    const result = await action(tx.objectStore(STORE_NAME));
    await done;
    return result;
  } finally {
    db.close();
  }
}

export const indexedDbKeyRecords: KeyRecordStore = {
  get: (id) =>
    withStore("readonly", (store) =>
      promisify(store.get(id) as IDBRequest<StoredKey | undefined>)
    ),
  put: (id, record) =>
    withStore("readwrite", async (store) => {
      await promisify(store.put(record, id));
    }),
  delete: (id) =>
    withStore("readwrite", async (store) => {
      await promisify(store.delete(id));
    }),
  clear: () =>
    withStore("readwrite", async (store) => {
      await promisify(store.clear());
    }),
  deleteExpired: (now) =>
    withStore(
      "readwrite",
      (store) =>
        new Promise<void>((resolve, reject) => {
          const request = store.openCursor();
          request.onerror = () => reject(request.error);
          request.onsuccess = () => {
            const cursor = request.result;
            if (!cursor) return resolve();
            if (!isUsable(cursor.value as StoredKey, now)) cursor.delete();
            cursor.continue();
          };
        })
    ),
};

/** The store used by the app. Call only in the browser (effects/handlers). */
export const sessionKeyStore = createSessionKeyStore(
  () => indexedDbKeyRecords,
  () => window.sessionStorage
);
