import { createHmac } from "node:crypto";
import { getJwtSecret } from "@/lib/auth";

const SALT_LENGTH = 16;
// Domain separation: this HMAC output must never equal any other use of the
// same server secret (e.g. a JWT signature).
const DECOY_SALT_CONTEXT = "password-store:decoy-salt:v1:";

/**
 * Deterministic fake salt for an email that has no account.
 *
 * Returned by the salt endpoint so unknown emails get the same status, shape
 * and stable value as real ones. Without the server secret nobody can tell a
 * decoy from a real random salt. Input must already be normalized.
 */
export function deriveDecoySalt(normalizedEmail: string): string {
  return createHmac("sha256", getJwtSecret())
    .update(DECOY_SALT_CONTEXT + normalizedEmail)
    .digest()
    .subarray(0, SALT_LENGTH)
    .toString("base64");
}
