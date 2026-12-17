import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

/**
 * Concurrency test for "at least one vault must exist".
 *
 * The fake Prisma yields to the event loop on every call, so two requests
 * interleave like they would against a real database. `SELECT ... FOR
 * UPDATE` on the users row inside $transaction is modelled as a per-user
 * lock held until the transaction ends, which is what PostgreSQL does.
 */

type Vault = { id: string; userId: string };

const { state, prisma, auth } = vi.hoisted(() => {
  const state = { vaults: [] as Vault[] };
  const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
  const locks = new Map<string, Promise<void>>();

  function client(onLock?: (userId: string) => Promise<void>) {
    return {
      vault: {
        findFirst: vi.fn(async ({ where }: { where: Partial<Vault> }) => {
          await tick();
          return (
            state.vaults.find(
              (v) =>
                v.id === where.id &&
                (where.userId === undefined || v.userId === where.userId)
            ) ?? null
          );
        }),
        count: vi.fn(async ({ where }: { where: { userId: string } }) => {
          await tick();
          return state.vaults.filter((v) => v.userId === where.userId).length;
        }),
        delete: vi.fn(async ({ where }: { where: { id: string } }) => {
          await tick();
          state.vaults = state.vaults.filter((v) => v.id !== where.id);
          return {};
        }),
      },
      $queryRaw: vi.fn(async (_sql: TemplateStringsArray, userId: string) => {
        await onLock?.(userId);
        return [{ id: userId }];
      }),
    };
  }

  const prisma = {
    ...client(),
    $transaction: vi.fn(async (fn: (tx: unknown) => Promise<unknown>) => {
      const held: Array<() => void> = [];
      const tx = client(async (userId) => {
        while (locks.has(userId)) await locks.get(userId);
        let release!: () => void;
        locks.set(userId, new Promise<void>((r) => (release = r)));
        held.push(() => {
          locks.delete(userId);
          release();
        });
      });
      try {
        return await fn(tx);
      } finally {
        held.forEach((release) => release());
      }
    }),
  };
  const auth = { current: { userId: "user-a", email: "a@example.com" } };
  return { state, prisma, auth };
});

vi.mock("@/lib/db", () => ({ prisma }));
vi.mock("@/lib/auth", () => ({
  getAuthenticatedUser: vi.fn(async () => auth.current),
}));

import { DELETE } from "@/app/api/vaults/[id]/route";

const del = (id: string) =>
  DELETE(new NextRequest("http://localhost/api/vaults/x", { method: "DELETE" }), {
    params: Promise.resolve({ id }),
  });

beforeEach(() => {
  vi.clearAllMocks();
  state.vaults = [
    { id: "vault-1", userId: "user-a" },
    { id: "vault-2", userId: "user-a" },
    { id: "vault-b", userId: "user-b" },
  ];
});

describe("DELETE /api/vaults/:id concurrency", () => {
  it("never deletes the last vault when two deletes race", async () => {
    const [a, b] = await Promise.all([del("vault-1"), del("vault-2")]);

    expect([a.status, b.status].sort()).toEqual([200, 400]);
    expect(state.vaults.filter((v) => v.userId === "user-a")).toHaveLength(1);
  });

  it("still refuses to delete a single remaining vault", async () => {
    state.vaults = [{ id: "vault-1", userId: "user-a" }];
    const res = await del("vault-1");
    expect(res.status).toBe(400);
    expect(state.vaults).toHaveLength(1);
  });

  it("still refuses another user's vault", async () => {
    const res = await del("vault-b");
    expect(res.status).toBe(404);
    expect(state.vaults).toHaveLength(3);
  });
});
