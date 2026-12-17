import { NextRequest, NextResponse } from "next/server";
import bcryptjs from "bcryptjs";
import { prisma } from "@/lib/db";
import { createToken, setAuthCookie } from "@/lib/auth";
import { normalizeEmail } from "@/utils/validators";

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_DURATION_MS = 15 * 60 * 1000; // 15 minutes
// The client sends base64(32 bytes) = 44 chars; anything far longer is junk.
const AUTH_HASH_MAX_LENGTH = 128;
// bcrypt hash (cost 12, same as registration) of a random value nobody
// knows. Compared against when the email is unknown so that path costs the
// same time as a real one and does not reveal which emails exist.
const DECOY_BCRYPT_HASH =
  "$2b$12$M2i1MNBoiYkU2nuNKG3DAeyGl4cHNnQQ.zYUyT2DBTMv3CmGIzh3O";

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const email = normalizeEmail(body?.email);
    const authHash: unknown = body?.authHash;

    if (
      !email ||
      typeof authHash !== "string" ||
      authHash.length === 0 ||
      authHash.length > AUTH_HASH_MAX_LENGTH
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
      return NextResponse.json(
        { success: false, error: "Invalid email or password" },
        { status: 401 }
      );
    }

    // Check if account is locked
    if (
      user.lockedUntil &&
      new Date(user.lockedUntil).getTime() > Date.now()
    ) {
      const minutesLeft = Math.ceil(
        (new Date(user.lockedUntil).getTime() - Date.now()) / 60000
      );
      return NextResponse.json(
        {
          success: false,
          error: `Account locked. Try again in ${minutesLeft} minutes`,
        },
        { status: 423 }
      );
    }

    // Verify auth hash
    const isValid = await bcryptjs.compare(authHash, user.masterPasswordHash);

    if (!isValid) {
      const newAttempts = user.failedLoginAttempts + 1;
      const updateData: { failedLoginAttempts: number; lockedUntil?: Date } = {
        failedLoginAttempts: newAttempts,
      };

      if (newAttempts >= MAX_FAILED_ATTEMPTS) {
        updateData.lockedUntil = new Date(Date.now() + LOCK_DURATION_MS);
      }

      await prisma.user.update({
        where: { id: user.id },
        data: updateData,
      });

      if (newAttempts >= MAX_FAILED_ATTEMPTS) {
        return NextResponse.json(
          {
            success: false,
            error: "Account locked. Try again in 15 minutes",
          },
          { status: 423 }
        );
      }

      return NextResponse.json(
        { success: false, error: "Invalid email or password" },
        { status: 401 }
      );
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
