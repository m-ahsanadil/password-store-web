import { NextRequest, NextResponse } from "next/server";
import bcryptjs from "bcryptjs";
import { prisma } from "@/lib/db";
import { validateEmail, validatePassword } from "@/utils/validators";

const BCRYPT_ROUNDS = 12;

export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const { email, authHash, passwordSalt, recoveryKeyHash, recoveryKeySalt } =
      body;

    // Validate email
    const emailValidation = validateEmail(email);
    if (!emailValidation.valid) {
      return NextResponse.json(
        { success: false, error: emailValidation.errors[0] },
        { status: 400 }
      );
    }

    // Validate required fields
    if (!authHash || !passwordSalt || !recoveryKeyHash || !recoveryKeySalt) {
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
    const hashedRecoveryKey = await bcryptjs.hash(
      recoveryKeyHash,
      BCRYPT_ROUNDS
    );

    // Create user
    const user = await prisma.user.create({
      data: {
        email: email.toLowerCase().trim(),
        masterPasswordHash,
        passwordSalt,
        recoveryKeyHash: hashedRecoveryKey,
        recoveryKeySalt,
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
    const message =
      error instanceof Error ? error.message : "Internal server error";
    return NextResponse.json(
      { success: false, error: message },
      { status: 500 }
    );
  }
}
