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

export const DEFAULT_OPTIONS: PasswordOptions = {
  length: 16,
  uppercase: true,
  lowercase: true,
  numbers: true,
  symbols: true,
};

/**
 * Generate a cryptographically secure random password
 */
export function generatePassword(
  options: PasswordOptions = DEFAULT_OPTIONS
): string {
  let charset = "";
  const required: string[] = [];

  if (options.uppercase) {
    charset += CHAR_SETS.uppercase;
    required.push(getSecureRandomChar(CHAR_SETS.uppercase));
  }
  if (options.lowercase) {
    charset += CHAR_SETS.lowercase;
    required.push(getSecureRandomChar(CHAR_SETS.lowercase));
  }
  if (options.numbers) {
    charset += CHAR_SETS.numbers;
    required.push(getSecureRandomChar(CHAR_SETS.numbers));
  }
  if (options.symbols) {
    charset += CHAR_SETS.symbols;
    required.push(getSecureRandomChar(CHAR_SETS.symbols));
  }

  if (charset.length === 0) {
    throw new Error("At least one character type must be selected");
  }

  const remaining = options.length - required.length;
  const password = [...required];

  for (let i = 0; i < remaining; i++) {
    password.push(getSecureRandomChar(charset));
  }

  // Shuffle to avoid predictable positions of required chars
  return secureShuffleArray(password).join("");
}

function getSecureRandomChar(charset: string): string {
  const array = new Uint32Array(1);
  crypto.getRandomValues(array);
  return charset[array[0] % charset.length];
}

function secureShuffleArray(array: string[]): string[] {
  const shuffled = [...array];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const randomValues = new Uint32Array(1);
    crypto.getRandomValues(randomValues);
    const j = randomValues[0] % (i + 1);
    [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
  }
  return shuffled;
}
