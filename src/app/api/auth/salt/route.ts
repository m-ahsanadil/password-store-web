import { NextRequest, NextResponse } from "next/server";
import { readJsonObject } from "@/lib/request";
import { prisma } from "@/lib/db";
import { deriveDecoySalt } from "@/lib/decoy-salt";
import { normalizeEmail } from "@/utils/validators";

export async function POST(request: NextRequest) {
  try {
    const parsed = await readJsonObject(request);
    if (!parsed.ok) return parsed.response;
    const body = parsed.body;
    const email = normalizeEmail(body.email);

    if (!email) {
      return NextResponse.json(
        { success: false, error: "Email is required" },
        { status: 400 }
      );
    }

    const user = await prisma.user.findUnique({
      where: { email },
      select: { passwordSalt: true },
    });

    // Prevent email enumeration: an unknown email gets a stable decoy salt
    // with the same status and shape. The login that follows then fails
    // with the normal generic error. The decoy is always computed so both
    // paths do the same work and fail the same way on misconfiguration.
    const decoySalt = deriveDecoySalt(email);
    const passwordSalt = user ? user.passwordSalt : decoySalt;

    return NextResponse.json({
      success: true,
      data: { passwordSalt },
    });
  } catch (error) {
    console.error("Salt retrieval error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
