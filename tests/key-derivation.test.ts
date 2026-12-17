import { describe, expect, it } from "vitest";
import {
  decrypt,
  decryptVaultKey,
  deriveMasterKeys,
  encrypt,
  generateEncryptedVaultKey,
} from "@/lib/crypto";

/**
 * Verbatim copy of the key derivation shipped before the non-extractable
 * key change (crypto.ts at d26960e). Existing accounts were created with
 * it, so the new code must produce byte-identical results.
 */
const legacy = {
  async deriveEncryptionKey(password: string, salt: Uint8Array) {
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: salt.buffer as ArrayBuffer,
        iterations: 600000,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
  },
  async deriveAuthHash(encryptionKey: CryptoKey, salt: Uint8Array) {
    const exportedKey = await crypto.subtle.exportKey("raw", encryptionKey);
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      exportedKey,
      "PBKDF2",
      false,
      ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt.buffer as ArrayBuffer,
        iterations: 600000,
        hash: "SHA-256",
      },
      keyMaterial,
      256
    );
    return btoa(String.fromCharCode(...new Uint8Array(bits)));
  },
};

// FAKE passwords for tests only, including non-ASCII and edge lengths.
const CASES: Array<[string, Uint8Array]> = [
  ["Correct-Horse-9-Battery!", new Uint8Array(16).map((_, i) => i)],
  ["pässwörd-中文-🔑-Aa1!", crypto.getRandomValues(new Uint8Array(16))],
  ["x", crypto.getRandomValues(new Uint8Array(16))],
];

describe("deriveMasterKeys", () => {
  it("returns a non-extractable AES-GCM key", async () => {
    const { encryptionKey } = await deriveMasterKeys(CASES[0][0], CASES[0][1]);

    expect(encryptionKey.extractable).toBe(false);
    expect(encryptionKey.algorithm).toMatchObject({ name: "AES-GCM", length: 256 });
    expect([...encryptionKey.usages].sort()).toEqual(["decrypt", "encrypt"]);
    await expect(
      crypto.subtle.exportKey("raw", encryptionKey)
    ).rejects.toThrow();
  });

  it.each(CASES.map((c, i) => [i, ...c] as const))(
    "produces the same auth hash as the legacy code (case %i)",
    async (_i, password, salt) => {
      const legacyKey = await legacy.deriveEncryptionKey(password, salt);
      const legacyHash = await legacy.deriveAuthHash(legacyKey, salt);

      const { authHash } = await deriveMasterKeys(password, salt);

      expect(authHash).toBe(legacyHash);
    }
  );

  it("decrypts data written with a legacy key, and the reverse", async () => {
    const [password, salt] = CASES[1];
    const legacyKey = await legacy.deriveEncryptionKey(password, salt);
    const { encryptionKey } = await deriveMasterKeys(password, salt);

    const fromLegacy = await generateEncryptedVaultKey(legacyKey);
    const vaultKey = await decryptVaultKey(fromLegacy, encryptionKey);
    const ciphertext = await encrypt("fake-secret", vaultKey);
    expect(await decrypt(ciphertext, vaultKey)).toBe("fake-secret");

    const fromNew = await encrypt("fake-secret-2", encryptionKey);
    expect(await decrypt(fromNew, legacyKey)).toBe("fake-secret-2");
  });

  it("returns non-extractable vault keys", async () => {
    const { encryptionKey } = await deriveMasterKeys(CASES[0][0], CASES[0][1]);
    const vaultKey = await decryptVaultKey(
      await generateEncryptedVaultKey(encryptionKey),
      encryptionKey
    );
    expect(vaultKey.extractable).toBe(false);
  });
});
