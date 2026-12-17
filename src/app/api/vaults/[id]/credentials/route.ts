import { NextRequest, NextResponse } from "next/server";
import { readJsonObject } from "@/lib/request";
import { prisma } from "@/lib/db";
import { getAuthenticatedUser } from "@/lib/auth";
import {
  ENCRYPTED_FIELD_MAX_LENGTH,
  isBoundedString,
} from "@/utils/validators";

// GET /api/vaults/[id]/credentials — list credentials in a vault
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

    // Verify vault belongs to user
    const vault = await prisma.vault.findFirst({
      where: { id, userId: user.userId },
    });

    if (!vault) {
      return NextResponse.json(
        { success: false, error: "Vault not found" },
        { status: 404 }
      );
    }

    const credentials = await prisma.credential.findMany({
      where: { vaultId: id },
      orderBy: { createdAt: "desc" },
    });

    return NextResponse.json({ success: true, data: credentials });
  } catch (error) {
    console.error("List credentials error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}

// POST /api/vaults/[id]/credentials — add a credential to a vault
export async function POST(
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

    // Verify vault belongs to user
    const vault = await prisma.vault.findFirst({
      where: { id, userId: user.userId },
    });

    if (!vault) {
      return NextResponse.json(
        { success: false, error: "Vault not found" },
        { status: 404 }
      );
    }

    const parsed = await readJsonObject(request);
    if (!parsed.ok) return parsed.response;
    const body = parsed.body;
    const {
      encryptedPlatformName,
      encryptedUsername,
      encryptedPassword,
    } = body;
    // URL and notes are optional; missing or null means empty.
    const encryptedUrl = body.encryptedUrl ?? "";
    const encryptedNotes = body.encryptedNotes ?? "";

    if (!encryptedPlatformName || !encryptedUsername || !encryptedPassword) {
      return NextResponse.json(
        { success: false, error: "Platform name, username, and password are required" },
        { status: 400 }
      );
    }

    if (
      !isBoundedString(encryptedPlatformName, ENCRYPTED_FIELD_MAX_LENGTH) ||
      !isBoundedString(encryptedUsername, ENCRYPTED_FIELD_MAX_LENGTH) ||
      !isBoundedString(encryptedPassword, ENCRYPTED_FIELD_MAX_LENGTH) ||
      !isBoundedString(encryptedUrl, ENCRYPTED_FIELD_MAX_LENGTH) ||
      !isBoundedString(encryptedNotes, ENCRYPTED_FIELD_MAX_LENGTH)
    ) {
      return NextResponse.json(
        { success: false, error: "Credential fields are invalid" },
        { status: 400 }
      );
    }

    const credential = await prisma.credential.create({
      data: {
        vaultId: id,
        encryptedPlatformName,
        encryptedUsername,
        encryptedPassword,
        encryptedUrl,
        encryptedNotes,
      },
    });

    return NextResponse.json(
      { success: true, data: credential },
      { status: 201 }
    );
  } catch (error) {
    console.error("Create credential error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
