/**
 * Client-side cryptography module
 * Handles key derivation, encryption, and decryption using Web Crypto API
 * This module runs ONLY in the browser — server never sees plaintext
 */

const PBKDF2_ITERATIONS = 600000;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const KEY_LENGTH = 256;

/**
 * Generate a random salt
 */
export function generateSalt(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
}

/**
 * Generate a random recovery key (32 bytes, hex encoded)
 */
export function generateRecoveryKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface MasterKeys {
  /** AES-256-GCM key; non-extractable, so script cannot read its bytes. */
  encryptionKey: CryptoKey;
  /** Sent to the server for login verification (server bcrypts it). */
  authHash: string;
}

/**
 * Derive the encryption key and the auth hash from the master password.
 *
 *   master_password + salt -> key_bytes   (PBKDF2-SHA256, 600k)
 *   key_bytes              -> encryption_key (AES-256-GCM, non-extractable)
 *   key_bytes + salt       -> auth_hash   (PBKDF2-SHA256, 600k, base64)
 *
 * key_bytes are exactly the bytes the previous deriveKey(..., extractable)
 * + exportKey("raw") produced, so auth hashes and ciphertexts of existing
 * accounts stay valid. The raw bytes exist only inside this function and
 * are overwritten before it returns.
 */
export async function deriveMasterKeys(
  masterPassword: string,
  salt: Uint8Array
): Promise<MasterKeys> {
  const passwordMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(masterPassword),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const keyBytes = new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt.buffer as ArrayBuffer,
        iterations: PBKDF2_ITERATIONS,
        hash: "SHA-256",
      },
      passwordMaterial,
      KEY_LENGTH
    )
  );

  try {
    const encryptionKey = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-GCM", length: KEY_LENGTH },
      false,
      ["encrypt", "decrypt"]
    );

    const authMaterial = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const authBits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt.buffer as ArrayBuffer,
        iterations: PBKDF2_ITERATIONS,
        hash: "SHA-256",
      },
      authMaterial,
      256
    );

    return { encryptionKey, authHash: bufferToBase64(authBits) };
  } finally {
    // Best effort: JS cannot guarantee no copies remain, but the bytes
    // should not outlive this call in any reachable variable.
    keyBytes.fill(0);
  }
}

/**
 * Encrypt plaintext using AES-256-GCM
 * Returns base64 string with IV prepended: [IV (12 bytes) + ciphertext]
 */
export async function encrypt(
  plaintext: string,
  key: CryptoKey
): Promise<string> {
  const encoder = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv.buffer as ArrayBuffer },
    key,
    encoder.encode(plaintext)
  );

  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(ciphertext), iv.length);

  return bufferToBase64(combined.buffer as ArrayBuffer);
}

/**
 * Decrypt ciphertext using AES-256-GCM
 * Expects base64 string with IV prepended: [IV (12 bytes) + ciphertext]
 */
export async function decrypt(
  encryptedData: string,
  key: CryptoKey
): Promise<string> {
  const decoder = new TextDecoder();
  const data = base64ToBuffer(encryptedData);

  const iv = data.slice(0, IV_LENGTH);
  const ciphertext = data.slice(IV_LENGTH);

  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv.buffer as ArrayBuffer },
    key,
    ciphertext.buffer as ArrayBuffer
  );

  return decoder.decode(plaintext);
}

/**
 * Generate a random vault key, encrypt it with the user's encryption key
 */
export async function generateEncryptedVaultKey(
  userKey: CryptoKey
): Promise<string> {
  const vaultKey = crypto.getRandomValues(new Uint8Array(32));
  const vaultKeyBase64 = bufferToBase64(vaultKey.buffer as ArrayBuffer);
  return encrypt(vaultKeyBase64, userKey);
}

/**
 * Decrypt a vault key using the user's encryption key
 */
export async function decryptVaultKey(
  encryptedVaultKey: string,
  userKey: CryptoKey
): Promise<CryptoKey> {
  const vaultKeyBase64 = await decrypt(encryptedVaultKey, userKey);
  const vaultKeyBuffer = base64ToBuffer(vaultKeyBase64);

  return crypto.subtle.importKey(
    "raw",
    vaultKeyBuffer.buffer as ArrayBuffer,
    { name: "AES-GCM", length: KEY_LENGTH },
    false,
    ["encrypt", "decrypt"]
  );
}

// --- Utility functions ---

function bufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBuffer(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
