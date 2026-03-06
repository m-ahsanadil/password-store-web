"use client";

import { useCallback } from "react";
import {
  encrypt,
  decrypt,
  decryptVaultKey,
  generateEncryptedVaultKey,
} from "@/lib/crypto";

const KEY_LENGTH = 256;

/**
 * Hook to access the user's encryption key from sessionStorage
 * and perform encrypt/decrypt operations
 */
export function useEncryption() {
  const getEncryptionKey = useCallback(async (): Promise<CryptoKey | null> => {
    const keyBase64 = sessionStorage.getItem("encryptionKey");
    if (!keyBase64) return null;

    const binary = atob(keyBase64);
    const keyBuffer = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      keyBuffer[i] = binary.charCodeAt(i);
    }

    return crypto.subtle.importKey(
      "raw",
      keyBuffer.buffer as ArrayBuffer,
      { name: "AES-GCM", length: KEY_LENGTH },
      true,
      ["encrypt", "decrypt"]
    );
  }, []);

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
