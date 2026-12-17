import { SignJWT, jwtVerify } from "jose";
import { cookies } from "next/headers";
import { prisma } from "@/lib/db";

const JWT_ALGORITHM = "HS256";
const JWT_EXPIRATION = "24h";
const COOKIE_NAME = "auth_token";
const MIN_SECRET_BYTES = 32;
// Values that have appeared in code or docs; never accept them as a key.
const PLACEHOLDER_SECRETS = new Set([
  "CHANGE_THIS_IN_PRODUCTION",
  "generate-a-strong-random-secret-here",
  "FAKE-replace-with-output-of-openssl-rand-base64-48",
]);

interface JWTPayload {
  userId: string;
  email: string;
}

/**
 * Read the JWT signing secret at call time and fail closed if it is missing
 * or weak. Reading lazily keeps `next build` working without the secret,
 * while every sign/verify at runtime refuses to run with a guessable key.
 * Error messages never include the secret value.
 */
export function getJwtSecret(): Uint8Array {
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    throw new Error("JWT_SECRET is not set");
  }
  if (PLACEHOLDER_SECRETS.has(secret)) {
    throw new Error("JWT_SECRET is a placeholder value; generate a random one");
  }
  const bytes = new TextEncoder().encode(secret);
  if (bytes.length < MIN_SECRET_BYTES) {
    throw new Error(`JWT_SECRET must be at least ${MIN_SECRET_BYTES} bytes`);
  }
  return bytes;
}

/**
 * Create a signed JWT token for authenticated user
 */
export async function createToken(payload: JWTPayload): Promise<string> {
  return new SignJWT({ ...payload })
    .setProtectedHeader({ alg: JWT_ALGORITHM })
    .setIssuedAt()
    .setExpirationTime(JWT_EXPIRATION)
    .sign(getJwtSecret());
}

/**
 * Verify and decode a JWT token.
 * Returns null for any invalid token. Throws only on server misconfiguration
 * (missing or weak secret), so callers fail closed with a 500.
 */
export async function verifyToken(token: string): Promise<JWTPayload | null> {
  const secret = getJwtSecret();
  try {
    const { payload } = await jwtVerify(token, secret, {
      algorithms: [JWT_ALGORITHM],
    });
    if (
      typeof payload.userId !== "string" ||
      typeof payload.email !== "string"
    ) {
      return null;
    }
    return { userId: payload.userId, email: payload.email };
  } catch {
    return null;
  }
}

/**
 * Set auth token in httpOnly cookie
 */
export async function setAuthCookie(token: string): Promise<void> {
  const cookieStore = await cookies();
  cookieStore.set(COOKIE_NAME, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 60 * 60 * 24, // 24 hours
    path: "/",
  });
}

/**
 * Get auth token from cookie
 */
export async function getAuthCookie(): Promise<string | undefined> {
  const cookieStore = await cookies();
  return cookieStore.get(COOKIE_NAME)?.value;
}

/**
 * Remove auth cookie (logout)
 */
export async function removeAuthCookie(): Promise<void> {
  const cookieStore = await cookies();
  cookieStore.delete(COOKIE_NAME);
}

/**
 * Get authenticated user from request cookie.
 * Every data route goes through here, so this is the one place that also
 * rejects tokens of accounts that were deactivated or deleted after the
 * token was issued (tokens otherwise stay valid for 24 h).
 */
export async function getAuthenticatedUser(): Promise<JWTPayload | null> {
  const token = await getAuthCookie();
  if (!token) return null;
  const payload = await verifyToken(token);
  if (!payload) return null;

  const account = await prisma.user.findUnique({
    where: { id: payload.userId },
    select: { isActive: true },
  });
  if (!account || !account.isActive) return null;

  return payload;
}
