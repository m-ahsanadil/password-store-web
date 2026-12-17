import { describe, expect, it } from "vitest";
import {
  decrypt,
  decryptVaultKey,
  deriveMasterKeys,
  encrypt,
  generateEncryptedVaultKey,
} from "@/lib/crypto";

// FAKE test values only. The expected auth hash was computed with the
// original implementation and cross-checked with node:crypto:
//   key  = PBKDF2-SHA256(password, salt, 600000, 32 bytes)
//   auth = PBKDF2-SHA256(key,      salt, 600000, 32 bytes), base64
// Existing accounts can only log in while this value stays stable.
const FAKE_PASSWORD = "Correct-Horse-9-Battery!";
const FAKE_SALT = new Uint8Array(16).map((_, i) => i);
const EXPECTED_AUTH_HASH = "B2Qi9NixfuzDzMbFgWTSOTINGZKtiCIro75HxCmwwRo=";

function flipByte(base64: string, index: number): string {
  const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  bytes[index] ^= 0x01;
  return btoa(String.fromCharCode(...bytes));
}

describe("crypto", () => {
  it("derives the known auth hash for a fixed password and salt", async () => {
    const { authHash } = await deriveMasterKeys(FAKE_PASSWORD, FAKE_SALT);
    expect(authHash).toBe(EXPECTED_AUTH_HASH);
  });

  it("round-trips plaintext through a vault key", async () => {
    const userKey = (await deriveMasterKeys(FAKE_PASSWORD, FAKE_SALT)).encryptionKey;
    const encryptedVaultKey = await generateEncryptedVaultKey(userKey);
    const vaultKey = await decryptVaultKey(encryptedVaultKey, userKey);

    const ciphertext = await encrypt("fake-secret é中", vaultKey);
    expect(ciphertext).not.toContain("fake-secret");
    expect(await decrypt(ciphertext, vaultKey)).toBe("fake-secret é中");
  });

  it("uses a fresh IV for every encryption", async () => {
    const key = (await deriveMasterKeys(FAKE_PASSWORD, FAKE_SALT)).encryptionKey;
    const a = await encrypt("same", key);
    const b = await encrypt("same", key);
    expect(a).not.toBe(b);
  });

  it("rejects a modified ciphertext, IV or tag", async () => {
    const key = (await deriveMasterKeys(FAKE_PASSWORD, FAKE_SALT)).encryptionKey;
    const ciphertext = await encrypt("fake-secret", key);
    const length = atob(ciphertext).length;

    for (const index of [0, 12, length - 1]) {
      await expect(decrypt(flipByte(ciphertext, index), key)).rejects.toThrow();
    }
  });

  it("rejects decryption with a different password", async () => {
    const key = (await deriveMasterKeys(FAKE_PASSWORD, FAKE_SALT)).encryptionKey;
    const otherKey = (await deriveMasterKeys("Wrong-Horse-9-Battery!", FAKE_SALT)).encryptionKey;
    const ciphertext = await encrypt("fake-secret", key);
    await expect(decrypt(ciphertext, otherKey)).rejects.toThrow();
  });
});
