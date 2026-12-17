import { NextRequest, NextResponse } from "next/server";
import { readJsonObject } from "@/lib/request";
import { prisma } from "@/lib/db";
import { getAuthenticatedUser } from "@/lib/auth";
import { isBoundedString, VAULT_KEY_MAX_LENGTH } from "@/utils/validators";

// GET /api/vaults — list all vaults for authenticated user
export async function GET() {
  try {
    const user = await getAuthenticatedUser();
    if (!user) {
      return NextResponse.json(
        { success: false, error: "Unauthorized" },
        { status: 401 }
      );
    }

    const vaults = await prisma.vault.findMany({
      where: { userId: user.userId },
      include: {
        _count: { select: { credentials: true } },
      },
      orderBy: { createdAt: "desc" },
    });

    const formatted = vaults.map((v) => ({
      id: v.id,
      name: v.name,
      encryptedVaultKey: v.encryptedVaultKey,
      credentialCount: v._count.credentials,
      createdAt: v.createdAt,
      updatedAt: v.updatedAt,
    }));

    return NextResponse.json({ success: true, data: formatted });
  } catch (error) {
    console.error("List vaults error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}

// POST /api/vaults — create a new vault
export async function POST(request: NextRequest) {
  try {
    const user = await getAuthenticatedUser();
    if (!user) {
      return NextResponse.json(
        { success: false, error: "Unauthorized" },
        { status: 401 }
      );
    }

    const parsed = await readJsonObject(request);
    if (!parsed.ok) return parsed.response;
    const body = parsed.body;
    const { name, encryptedVaultKey } = body;

    if (typeof name !== "string" || !name.trim()) {
      return NextResponse.json(
        { success: false, error: "Vault name is required" },
        { status: 400 }
      );
    }

    if (name.trim().length > 100) {
      return NextResponse.json(
        { success: false, error: "Vault name must be under 100 characters" },
        { status: 400 }
      );
    }

    if (!encryptedVaultKey) {
      return NextResponse.json(
        { success: false, error: "Encrypted vault key is required" },
        { status: 400 }
      );
    }

    if (!isBoundedString(encryptedVaultKey, VAULT_KEY_MAX_LENGTH)) {
      return NextResponse.json(
        { success: false, error: "Encrypted vault key is invalid" },
        { status: 400 }
      );
    }

    const vault = await prisma.vault.create({
      data: {
        userId: user.userId,
        name: name.trim(),
        encryptedVaultKey,
      },
    });

    return NextResponse.json(
      {
        success: true,
        data: {
          id: vault.id,
          name: vault.name,
          encryptedVaultKey: vault.encryptedVaultKey,
          credentialCount: 0,
          createdAt: vault.createdAt,
          updatedAt: vault.updatedAt,
        },
      },
      { status: 201 }
    );
  } catch (error) {
    console.error("Create vault error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
