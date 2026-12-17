import { NextRequest, NextResponse } from "next/server";
import { readJsonObject } from "@/lib/request";
import bcryptjs from "bcryptjs";
import { prisma } from "@/lib/db";
import { createToken, setAuthCookie } from "@/lib/auth";
import { AUTH_FIELD_MAX_LENGTH, normalizeEmail } from "@/utils/validators";

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000; // 15 minutes
// bcrypt hash (cost 12, same as registration) of a random value nobody
// knows. Compared against when the email is unknown so that path costs the
// same time as a real one and does not reveal which emails exist.
const DECOY_BCRYPT_HASH =
  "$2b$12$M2i1MNBoiYkU2nuNKG3DAeyGl4cHNnQQ.zYUyT2DBTMv3CmGIzh3O";

/**
 * The single response for every failed login: unknown email, inactive
 * account, wrong auth hash and locked account all look the same, so the
 * endpoint cannot be used to learn which emails exist or are locked.
 */
function loginFailed() {
  return NextResponse.json(
    {
      success: false,
      error:
        "Invalid email or password. After 5 failed attempts, sign-in is paused for 15 minutes.",
    },
    { status: 401 }
  );
}

export async function POST(request: NextRequest) {
  try {
    const parsed = await readJsonObject(request);
    if (!parsed.ok) return parsed.response;
    const body = parsed.body;
    const email = normalizeEmail(body.email);
    const authHash: unknown = body.authHash;

    if (
      !email ||
      typeof authHash !== "string" ||
      authHash.length === 0 ||
      authHash.length > AUTH_FIELD_MAX_LENGTH
    ) {
      return NextResponse.json(
        { success: false, error: "Email and password are required" },
        { status: 400 }
      );
    }

    // Find user
    const user = await prisma.user.findUnique({
      where: { email },
    });

    if (!user || !user.isActive) {
      await bcryptjs.compare(authHash, DECOY_BCRYPT_HASH);
      return loginFailed();
    }

    // Always run bcrypt, even while locked, so a lock is not visible in
    // the response or its timing.
    const isValid = await bcryptjs.compare(authHash, user.masterPasswordHash);

    const isLocked =
      user.lockedUntil !== null &&
      new Date(user.lockedUntil).getTime() > Date.now();

    if (isLocked) {
      // Attempts during a lock are neither counted nor extend the lock.
      return loginFailed();
    }

    if (user.lockedUntil !== null) {
      // The lock has expired: start a fresh set of attempts. Conditional on
      // the observed lockedUntil, so parallel requests reset it only once and
      // later failures keep counting through the atomic increment below.
      await prisma.user.updateMany({
        where: { id: user.id, lockedUntil: user.lockedUntil },
        data: { failedLoginAttempts: 0, lockedUntil: null },
      });
    }

    if (!isValid) {
      // Atomic increment: parallel wrong attempts cannot overwrite each
      // other's count and slip past the limit.
      const updated = await prisma.user.update({
        where: { id: user.id },
        data: { failedLoginAttempts: { increment: 1 } },
        select: { failedLoginAttempts: true },
      });

      if (updated.failedLoginAttempts >= MAX_FAILED_ATTEMPTS) {
        await prisma.user.update({
          where: { id: user.id },
          data: { lockedUntil: new Date(Date.now() + LOCK_DURATION_MS) },
        });
      }

      return loginFailed();
    }

    // Reset failed attempts and update last login
    await prisma.user.update({
      where: { id: user.id },
      data: {
        failedLoginAttempts: 0,
        lockedUntil: null,
        lastLoginAt: new Date(),
      },
    });

    // Create JWT and set cookie
    const token = await createToken({
      userId: user.id,
      email: user.email,
    });
    await setAuthCookie(token);

    return NextResponse.json({
      success: true,
      data: {
        userId: user.id,
        email: user.email,
        passwordSalt: user.passwordSalt,
      },
    });
  } catch (error) {
    console.error("Login error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
