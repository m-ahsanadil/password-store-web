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
    const userId = user.userId;

    // Check ownership, count and delete in one transaction that first locks
    // the user's row, so two parallel deletes cannot both see "2 vaults" and
    // leave the user with none. Concurrent deletes for one user serialize.
    const outcome = await prisma.$transaction(async (tx) => {
      await tx.$queryRaw`SELECT id FROM users WHERE id = ${userId} FOR UPDATE`;

      const vault = await tx.vault.findFirst({ where: { id, userId } });
      if (!vault) return "not-found" as const;

      const vaultCount = await tx.vault.count({ where: { userId } });
      if (vaultCount <= 1) return "last-vault" as const;

      // Delete vault (cascade deletes credentials)
      await tx.vault.delete({ where: { id } });
      return "deleted" as const;
    });

    if (outcome === "not-found") {
      return NextResponse.json(
        { success: false, error: "Vault not found" },
        { status: 404 }
      );
    }

    if (outcome === "last-vault") {
      return NextResponse.json(
        { success: false, error: "At least one vault must exist" },
        { status: 400 }
      );
    }

    return NextResponse.json({ success: true });
  } catch (error) {
    console.error("Delete vault error:", error);
    return NextResponse.json(
      { success: false, error: "Internal server error" },
      { status: 500 }
    );
  }
}
