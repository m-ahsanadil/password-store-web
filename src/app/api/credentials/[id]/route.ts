import { NextRequest, NextResponse } from "next/server";
import { readJsonObject } from "@/lib/request";
import { prisma } from "@/lib/db";
import { getAuthenticatedUser } from "@/lib/auth";
import {
  ENCRYPTED_FIELD_MAX_LENGTH,
  isBoundedString,
} from "@/utils/validators";

const UPDATABLE_FIELDS = [
  "encryptedPlatformName",
  "encryptedUsername",
  "encryptedPassword",
  "encryptedUrl",
  "encryptedNotes",
] as const;
type UpdatableField = (typeof UPDATABLE_FIELDS)[number];
const REQUIRED_FIELDS = new Set<UpdatableField>([
  "encryptedPlatformName",
  "encryptedUsername",
  "encryptedPassword",
]);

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

    const parsed = await readJsonObject(request);
    if (!parsed.ok) return parsed.response;
    const body = parsed.body;
    // Absent fields are left unchanged; present ones must be strings.
    // An empty platform/username/password also leaves the stored value
    // unchanged (they are required), while URL and notes may be cleared.
    const updates: Partial<Record<UpdatableField, string>> = {};
    for (const field of UPDATABLE_FIELDS) {
      const value = body[field];
      if (value === undefined) continue;
      if (!isBoundedString(value, ENCRYPTED_FIELD_MAX_LENGTH)) {
        return NextResponse.json(
          { success: false, error: "Credential fields are invalid" },
          { status: 400 }
        );
      }
      if (value === "" && REQUIRED_FIELDS.has(field)) continue;
      updates[field] = value;
    }

    const updated = await prisma.credential.update({
      where: { id },
      data: updates,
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
