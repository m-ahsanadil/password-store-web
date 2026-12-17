import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { getAuthenticatedUser } from "@/lib/auth";
import {
  ENCRYPTED_FIELD_MAX_LENGTH,
  isBoundedString,
} from "@/utils/validators";

// Helper: verify credential belongs to user
async function verifyCredentialOwnership(credentialId: string, userId: string) {
  const credential = await prisma.credential.findFirst({
    where: { id: credentialId },
    include: { vault: { select: { userId: true } } },
  });

  if (!credential || credential.vault.userId !== userId) {
    return null;
  }

  return credential;
}

// GET /api/credentials/[id] — get a single credential
export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const user = await getAuthenticatedUser();
    if (!user) {
      return NextResponse.json(
        { success: false, error: "Unauthorized" },
        { status: 401 }
      );
    }

    const { id } = await params;
    const credential = await verifyCredentialOwnership(id, user.userId);

    if (!credential) {
      return NextResponse.json(
        { success: false, error: "Credential not found" },
        { status: 404 }
      );
    }

    // Update last used
    await prisma.credential.update({
      where: { id },
      data: { lastUsedAt: new Date() },
    });

    return NextResponse.json({ success: true, data: credential });
  } catch (error) {
    console.error("Get credential error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}

// PUT /api/credentials/[id] — update a credential
export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const user = await getAuthenticatedUser();
    if (!user) {
      return NextResponse.json(
        { success: false, error: "Unauthorized" },
        { status: 401 }
      );
    }

    const { id } = await params;
    const credential = await verifyCredentialOwnership(id, user.userId);

    if (!credential) {
      return NextResponse.json(
        { success: false, error: "Credential not found" },
        { status: 404 }
      );
    }

    const body = await request.json();
    const {
      encryptedPlatformName,
      encryptedUsername,
      encryptedPassword,
      encryptedUrl,
      encryptedNotes,
    } = body;

    // Absent fields are left unchanged; present ones must be strings.
    const fields = [
      encryptedPlatformName,
      encryptedUsername,
      encryptedPassword,
      encryptedUrl,
      encryptedNotes,
    ].filter((f) => f !== undefined);
    if (!fields.every((f) => isBoundedString(f, ENCRYPTED_FIELD_MAX_LENGTH))) {
      return NextResponse.json(
        { success: false, error: "Credential fields are invalid" },
        { status: 400 }
      );
    }

    const updated = await prisma.credential.update({
      where: { id },
      data: {
        ...(encryptedPlatformName && { encryptedPlatformName }),
        ...(encryptedUsername && { encryptedUsername }),
        ...(encryptedPassword && { encryptedPassword }),
        ...(encryptedUrl !== undefined && { encryptedUrl }),
        ...(encryptedNotes !== undefined && { encryptedNotes }),
      },
    });

    return NextResponse.json({ success: true, data: updated });
  } catch (error) {
    console.error("Update credential error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}

// DELETE /api/credentials/[id] — delete a credential
export async function DELETE(
  _request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const user = await getAuthenticatedUser();
    if (!user) {
      return NextResponse.json(
        { success: false, error: "Unauthorized" },
        { status: 401 }
      );
    }

    const { id } = await params;
    const credential = await verifyCredentialOwnership(id, user.userId);

    if (!credential) {
      return NextResponse.json(
        { success: false, error: "Credential not found" },
        { status: 404 }
      );
    }

    await prisma.credential.delete({ where: { id } });

    return NextResponse.json({ success: true });
  } catch (error) {
    console.error("Delete credential error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
