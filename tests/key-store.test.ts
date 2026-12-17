import { beforeEach, describe, expect, it } from "vitest";
import {
  createSessionKeyStore,
  type KeyRecordStore,
  type StoredKey,
} from "@/lib/key-store";
import { deriveMasterKeys } from "@/lib/crypto";

// In-memory stand-ins for IndexedDB and sessionStorage. The IndexedDB glue
// itself needs a browser and is not exercised here.
class MemoryRecords implements KeyRecordStore {
  map = new Map<string, StoredKey>();
  async get(id: string) {
    return this.map.get(id);
  }
  async put(id: string, record: StoredKey) {
    this.map.set(id, record);
  }
  async delete(id: string) {
    this.map.delete(id);
  }
  async clear() {
    this.map.clear();
  }
  async deleteExpired(now: number) {
    for (const [id, record] of this.map) {
      if (record.expiresAt <= now) this.map.delete(id);
    }
  }
}

class MemoryStorage {
  map = new Map<string, string>();
  getItem(key: string) {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string) {
    this.map.set(key, value);
  }
  removeItem(key: string) {
    this.map.delete(key);
  }
}

const DAY = 24 * 60 * 60 * 1000;
let records: MemoryRecords;
let storage: MemoryStorage;
let clock: number;
let key: CryptoKey;

function store(tabStorage: MemoryStorage = storage) {
  return createSessionKeyStore(
    () => records,
    () => tabStorage,
    () => clock
  );
}

beforeEach(async () => {
  records = new MemoryRecords();
  storage = new MemoryStorage();
  clock = 1_000_000;
  key ??= (
    await deriveMasterKeys("fake-password", new Uint8Array(16))
  ).encryptionKey;
});

describe("session key store", () => {
  it("returns the saved key after a reload of the same tab", async () => {
    await store().save(key);
    // A reload keeps sessionStorage and IndexedDB; a new store instance
    // stands in for the reloaded page.
    expect(await store().load()).toBe(key);
  });

  it("keeps only an opaque handle in sessionStorage", async () => {
    await store().save(key);
    const values = [...storage.map.values()];
    expect(values).toHaveLength(1);
    expect(values[0]).toMatch(/^[0-9a-f]{32}$/);
  });

  it("refuses to store an extractable key", async () => {
    const extractable = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
    await expect(store().save(extractable)).rejects.toThrow(/extractable/);
    expect(records.map.size).toBe(0);
  });

  it("removes a raw key left in sessionStorage by older versions", async () => {
    storage.setItem("encryptionKey", "ZmFrZS1yYXcta2V5");
    expect(await store().load()).toBeNull();
    expect(storage.getItem("encryptionKey")).toBeNull();
  });

  it("does not share the key with a new tab", async () => {
    await store().save(key);
    expect(await store(new MemoryStorage()).load()).toBeNull();
  });

  it("expires the key with the session and cleans up", async () => {
    await store().save(key);
    clock += DAY;
    expect(await store().load()).toBeNull();
    expect(records.map.size).toBe(0);
    expect(storage.map.size).toBe(0);
  });

  it("replaces the tab's previous key on a new login", async () => {
    await store().save(key);
    await store().save(key);
    expect(records.map.size).toBe(1);
  });

  it("purges expired keys of closed tabs on the next login", async () => {
    await store(new MemoryStorage()).save(key); // tab that was closed
    clock += DAY;
    await store().save(key);
    expect(records.map.size).toBe(1);
  });

  it("removes every key on logout", async () => {
    const otherTab = new MemoryStorage();
    await store().save(key);
    await store(otherTab).save(key);

    await store().clear();

    expect(records.map.size).toBe(0);
    expect(await store(otherTab).load()).toBeNull();
    expect(await store().load()).toBeNull();
  });
});
