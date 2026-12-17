/**
 * Input validation utilities
 */

export const PASSWORD_MIN_LENGTH = 12;

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

/**
 * Validate email format
 */
export function validateEmail(email: string): ValidationResult {
  const errors: string[] = [];
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  if (!email || email.trim().length === 0) {
    errors.push("Email is required");
  } else if (!emailRegex.test(email)) {
    errors.push("Enter a valid email");
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Validate master password strength
 * Requirements: min 12 chars, 1 uppercase, 1 lowercase, 1 number, 1 special char
 */
export function validatePassword(password: string): ValidationResult {
  const errors: string[] = [];

  if (!password) {
    errors.push("Password is required");
    return { valid: false, errors };
  }

  if (password.length < PASSWORD_MIN_LENGTH) {
    errors.push(`Password must be at least ${PASSWORD_MIN_LENGTH} characters`);
  }
  if (!/[A-Z]/.test(password)) {
    errors.push("Password must contain at least one uppercase letter");
  }
  if (!/[a-z]/.test(password)) {
    errors.push("Password must contain at least one lowercase letter");
  }
  if (!/[0-9]/.test(password)) {
    errors.push("Password must contain at least one number");
  }
  if (!/[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/.test(password)) {
    errors.push("Password must contain at least one special character");
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Validate confirm password matches
 */
export function validateConfirmPassword(
  password: string,
  confirmPassword: string
): ValidationResult {
  const errors: string[] = [];

  if (password !== confirmPassword) {
    errors.push("Passwords do not match");
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Validate vault name
 */
export function validateVaultName(name: string): ValidationResult {
  const errors: string[] = [];

  if (!name || name.trim().length === 0) {
    errors.push("Vault name is required");
  } else if (name.trim().length > 100) {
    errors.push("Vault name must be under 100 characters");
  }

  return { valid: errors.length === 0, errors };
}

export const EMAIL_MAX_LENGTH = 254;

/**
 * Normalize an untrusted email value for lookups (trim + lowercase).
 * Returns null when the value is not a non-empty string within bounds.
 */
export function normalizeEmail(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const email = value.trim().toLowerCase();
  if (email.length === 0 || email.length > EMAIL_MAX_LENGTH) return null;
  return email;
}

// Upper bounds for opaque client-produced strings (base64). Real values are
// far smaller; the limits only stop junk and storage abuse.
export const AUTH_FIELD_MAX_LENGTH = 128; // auth hash, salts, recovery hash
export const VAULT_KEY_MAX_LENGTH = 1024; // encrypted 32-byte vault key
export const ENCRYPTED_FIELD_MAX_LENGTH = 200_000; // one credential field

/**
 * True when value is a string of at most maxLength UTF-16 units.
 * Used for ciphertext and hash fields whose content the server never reads.
 */
export function isBoundedString(
  value: unknown,
  maxLength: number
): value is string {
  return typeof value === "string" && value.length <= maxLength;
}
