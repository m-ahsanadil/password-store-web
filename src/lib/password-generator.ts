/**
 * Secure password generator using Web Crypto API
 */

interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}

const CHAR_SETS = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  numbers: "0123456789",
  symbols: "!@#$%^&*()_+-=[]{}|;:,.<>?",
};

export const MAX_PASSWORD_LENGTH = 128;
const UINT32_RANGE = 2 ** 32;

export const DEFAULT_OPTIONS: PasswordOptions = {
  length: 16,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
};

/**
 * Generate a cryptographically secure random password.
 * Throws RangeError when length is not an integer between the number of
 * selected character types and MAX_PASSWORD_LENGTH.
 */
export function generatePassword(
  options: PasswordOptions = DEFAULT_OPTIONS
): string {
  const requiredSets: string[] = [];

  if (options.uppercase) requiredSets.push(CHAR_SETS.uppercase);
  if (options.lowercase) requiredSets.push(CHAR_SETS.lowercase);
  if (options.numbers) requiredSets.push(CHAR_SETS.numbers);
  if (options.symbols) requiredSets.push(CHAR_SETS.symbols);

  if (requiredSets.length === 0) {
    throw new Error("At least one character type must be selected");
  }

  const { length } = options;
  if (
    !Number.isInteger(length) ||
    length < requiredSets.length ||
    length > MAX_PASSWORD_LENGTH
  ) {
    throw new RangeError(
      `Password length must be an integer between ${requiredSets.length} and ${MAX_PASSWORD_LENGTH}`
    );
  }

  // One character from each selected type guarantees every type appears.
  const password = requiredSets.map(getSecureRandomChar);
  const charset = requiredSets.join("");

  while (password.length < length) {
    password.push(getSecureRandomChar(charset));
  }

  // Shuffle to avoid predictable positions of required chars
  return secureShuffleArray(password).join("");
}

/**
 * Uniform random integer in [0, n) without modulo bias.
 * Values from the incomplete last block of the 32-bit range are rejected
 * and redrawn, so every index is exactly equally likely.
 */
export function secureRandomIndex(n: number): number {
  if (!Number.isInteger(n) || n < 1 || n > UINT32_RANGE) {
    throw new RangeError("Range must be an integer between 1 and 2^32");
  }
  const limit = UINT32_RANGE - (UINT32_RANGE % n);
  const array = new Uint32Array(1);
  // Expected draws < 2 for any n; the loop ends with probability 1.
  for (;;) {
    crypto.getRandomValues(array);
    if (array[0] < limit) return array[0] % n;
  }
}

function getSecureRandomChar(charset: string): string {
  return charset[secureRandomIndex(charset.length)];
}

function secureShuffleArray(array: string[]): string[] {
  const shuffled = [...array];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = secureRandomIndex(i + 1);
    [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
  }
  return shuffled;
}
