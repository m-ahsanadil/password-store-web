import { NextRequest, NextResponse } from "next/server";
import { readJsonObject } from "@/lib/request";
import bcryptjs from "bcryptjs";
import { prisma } from "@/lib/db";
import {
  AUTH_FIELD_MAX_LENGTH,
  EMAIL_MAX_LENGTH,
  isBoundedString,
  validateEmail,
} from "@/utils/validators";

const BCRYPT_ROUNDS = 12;
// Account recovery is not implemented. A recovery key is only useful if the
// vault keys are also wrapped with a key derived from it, which the data
// model does not support yet. Until then no recovery key is created and
// these NOT NULL columns hold "" meaning "no recovery key". Recovery fields
// sent by older clients are ignored.
const NO_RECOVERY_KEY = "";

function isAuthField(value: unknown): value is string {
  return isBoundedString(value, AUTH_FIELD_MAX_LENGTH) && value !== "";
}

export async function POST(request: NextRequest) {
  try {
    const parsed = await readJsonObject(request);
    if (!parsed.ok) return parsed.response;
    const body = parsed.body;
    const { email, authHash, passwordSalt } = body;

    // Validate email
    if (typeof email !== "string" || email.length > EMAIL_MAX_LENGTH) {
      return NextResponse.json(
        { success: false, error: "Enter a valid email" },
        { status: 400 }
      );
    }
    const emailValidation = validateEmail(email);
    if (!emailValidation.valid) {
      return NextResponse.json(
        { success: false, error: emailValidation.errors[0] },
        { status: 400 }
      );
    }

    // Validate required fields
    if (!isAuthField(authHash) || !isAuthField(passwordSalt)) {
      return NextResponse.json(
        { success: false, error: "Missing required fields" },
        { status: 400 }
      );
    }

    // Check if email already exists
    const existingUser = await prisma.user.findUnique({
      where: { email: email.toLowerCase().trim() },
    });

    if (existingUser) {
      return NextResponse.json(
        { success: false, error: "Email already registered" },
        { status: 409 }
      );
    }

    // Hash the auth hash with bcrypt (server-side second hash)
    const masterPasswordHash = await bcryptjs.hash(authHash, BCRYPT_ROUNDS);

    // Create user
    const user = await prisma.user.create({
      data: {
        email: email.toLowerCase().trim(),
        masterPasswordHash,
        passwordSalt,
        recoveryKeyHash: NO_RECOVERY_KEY,
        recoveryKeySalt: NO_RECOVERY_KEY,
      },
    });

    return NextResponse.json(
      {
        success: true,
        data: {
          userId: user.id,
          email: user.email,
        },
      },
      { status: 201 }
    );
  } catch (error) {
    console.error("Registration error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
