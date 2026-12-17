"use client";

import { useCallback } from "react";
import {
  encrypt,
  decrypt,
  decryptVaultKey,
  generateEncryptedVaultKey,
} from "@/lib/crypto";
import { sessionKeyStore } from "@/lib/key-store";

/**
 * Hook to access the user's non-extractable encryption key for this tab
 * (see key-store.ts) and perform encrypt/decrypt operations
 */
export function useEncryption() {
  // A storage failure (e.g. IndexedDB unavailable) counts as "no key":
  // the pages then send the user to sign in again.
  const getEncryptionKey = useCallback(
    (): Promise<CryptoKey | null> =>
      sessionKeyStore.load().catch(() => null),
    []
  );

  const encryptWithVaultKey = useCallback(
    async (plaintext: string, encryptedVaultKey: string) => {
      const userKey = await getEncryptionKey();
      if (!userKey) throw new Error("No encryption key found");

      const vaultKey = await decryptVaultKey(encryptedVaultKey, userKey);
      return encrypt(plaintext, vaultKey);
    },
    [getEncryptionKey]
  );

  const decryptWithVaultKey = useCallback(
    async (ciphertext: string, encryptedVaultKey: string) => {
      const userKey = await getEncryptionKey();
      if (!userKey) throw new Error("No encryption key found");

      const vaultKey = await decryptVaultKey(encryptedVaultKey, userKey);
      return decrypt(ciphertext, vaultKey);
    },
    [getEncryptionKey]
  );

  const createVaultKey = useCallback(async () => {
    const userKey = await getEncryptionKey();
    if (!userKey) throw new Error("No encryption key found");

    return generateEncryptedVaultKey(userKey);
  }, [getEncryptionKey]);

  return {
    getEncryptionKey,
    encryptWithVaultKey,
    decryptWithVaultKey,
    createVaultKey,
  };
}
