import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { getAuthenticatedUser } from "@/lib/auth";

// DELETE /api/vaults/[id] — delete a vault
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

    // Check if this is the last vault
    const vaultCount = await prisma.vault.count({
      where: { userId: user.userId },
    });

    if (vaultCount <= 1) {
      return NextResponse.json(
        { success: false, error: "At least one vault must exist" },
        { status: 400 }
      );
    }

    // Delete vault (cascade deletes credentials)
    await prisma.vault.delete({ where: { id } });

    return NextResponse.json({ success: true });
  } catch (error) {
    console.error("Delete vault error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
