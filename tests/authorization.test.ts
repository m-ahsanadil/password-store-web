import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

/**
 * Object-level authorization (IDOR) checks for every data route, using an
 * in-memory stand-in for Prisma that honours the `where` filters the
 * routes pass. User A must never read, change or delete user B's data.
 */

type Row = Record<string, unknown>;

const { db, prisma, auth } = vi.hoisted(() => {
  const db = {
    vaults: [] as Row[],
    credentials: [] as Row[],
  };
  const matches = (row: Row, where: Row = {}) =>
    Object.entries(where).every(([k, v]) => row[k] === v);

  const prisma = {
    vault: {
      findMany: vi.fn(async ({ where }: { where: Row }) =>
        db.vaults
          .filter((v) => matches(v, where))
          .map((v) => ({
            ...v,
            _count: {
              credentials: db.credentials.filter((c) => c.vaultId === v.id)
                .length,
            },
          }))
      ),
      findFirst: vi.fn(
        async ({ where }: { where: Row }) =>
          db.vaults.find((v) => matches(v, where)) ?? null
      ),
      count: vi.fn(
        async ({ where }: { where: Row }) =>
          db.vaults.filter((v) => matches(v, where)).length
      ),
      create: vi.fn(async ({ data }: { data: Row }) => {
        const row = { id: `vault-${db.vaults.length + 1}`, ...data };
        db.vaults.push(row);
        return row;
      }),
      delete: vi.fn(async ({ where }: { where: Row }) => {
        db.vaults = db.vaults.filter((v) => v.id !== where.id);
        return {};
      }),
    },
    credential: {
      findMany: vi.fn(async ({ where }: { where: Row }) =>
        db.credentials.filter((c) => matches(c, where))
      ),
      findFirst: vi.fn(async ({ where }: { where: Row }) => {
        const row = db.credentials.find((c) => matches(c, where));
        if (!row) return null;
        const vault = db.vaults.find((v) => v.id === row.vaultId)!;
        return { ...row, vault: { userId: vault.userId } };
      }),
      create: vi.fn(async ({ data }: { data: Row }) => ({ id: "new", ...data })),
      update: vi.fn(async ({ where, data }: { where: Row; data: Row }) => ({
        ...db.credentials.find((c) => c.id === where.id),
        ...data,
      })),
      delete: vi.fn(async () => ({})),
    },
  };
  // Interactive transactions run against the same fake; locking is
  // covered separately in vault-delete.test.ts.
  Object.assign(prisma, {
    $queryRaw: vi.fn(async () => []),
    $transaction: vi.fn(async (fn: (tx: typeof prisma) => unknown) => fn(prisma)),
  });
  const auth = { current: null as null | { userId: string; email: string } };
  return { db, prisma, auth };
});

vi.mock("@/lib/db", () => ({ prisma }));
vi.mock("@/lib/auth", () => ({
  getAuthenticatedUser: vi.fn(async () => auth.current),
}));

import * as vaultsRoute from "@/app/api/vaults/route";
import * as vaultRoute from "@/app/api/vaults/[id]/route";
import * as vaultCredentialsRoute from "@/app/api/vaults/[id]/credentials/route";
import * as credentialRoute from "@/app/api/credentials/[id]/route";

const USER_A = { userId: "user-a", email: "a@example.com" };
const ctx = (id: string) => ({ params: Promise.resolve({ id }) });
const req = (method: string, body?: unknown) =>
  new NextRequest("http://localhost/api/x", {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

async function result(res: Response) {
  return { status: res.status, json: await res.json() };
}

const VALID_CREDENTIAL = {
  encryptedPlatformName: "ct-platform",
  encryptedUsername: "ct-user",
  encryptedPassword: "ct-pass",
};

beforeEach(() => {
  vi.clearAllMocks();
  auth.current = USER_A;
  db.vaults = [
    { id: "vault-a1", userId: "user-a", name: "A1", encryptedVaultKey: "k" },
    { id: "vault-a2", userId: "user-a", name: "A2", encryptedVaultKey: "k" },
    { id: "vault-b1", userId: "user-b", name: "B1", encryptedVaultKey: "k" },
    { id: "vault-b2", userId: "user-b", name: "B2", encryptedVaultKey: "k" },
  ];
  db.credentials = [
    { id: "cred-a", vaultId: "vault-a1", encryptedPassword: "ct-a" },
    { id: "cred-b", vaultId: "vault-b1", encryptedPassword: "ct-b" },
  ];
});

describe("authentication is required", () => {
  beforeEach(() => {
    auth.current = null;
  });

  it.each([
    ["GET /api/vaults", () => vaultsRoute.GET()],
    ["POST /api/vaults", () => vaultsRoute.POST(req("POST", { name: "x", encryptedVaultKey: "k" }))],
    ["DELETE /api/vaults/:id", () => vaultRoute.DELETE(req("DELETE"), ctx("vault-a1"))],
    ["GET /api/vaults/:id/credentials", () => vaultCredentialsRoute.GET(req("GET"), ctx("vault-a1"))],
    ["POST /api/vaults/:id/credentials", () => vaultCredentialsRoute.POST(req("POST", VALID_CREDENTIAL), ctx("vault-a1"))],
    ["GET /api/credentials/:id", () => credentialRoute.GET(req("GET"), ctx("cred-a"))],
    ["PUT /api/credentials/:id", () => credentialRoute.PUT(req("PUT", VALID_CREDENTIAL), ctx("cred-a"))],
    ["DELETE /api/credentials/:id", () => credentialRoute.DELETE(req("DELETE"), ctx("cred-a"))],
  ])("%s returns 401 without a session", async (_name, call) => {
    const res = await result(await call());
    expect(res.status).toBe(401);
    expect(prisma.vault.create).not.toHaveBeenCalled();
    expect(prisma.vault.delete).not.toHaveBeenCalled();
    expect(prisma.credential.create).not.toHaveBeenCalled();
    expect(prisma.credential.update).not.toHaveBeenCalled();
    expect(prisma.credential.delete).not.toHaveBeenCalled();
  });
});

describe("user A cannot touch user B's data", () => {
  it("lists only A's vaults", async () => {
    const res = await result(await vaultsRoute.GET());
    expect(res.json.data.map((v: Row) => v.id).sort()).toEqual([
      "vault-a1",
      "vault-a2",
    ]);
  });

  it("creates vaults for A even if the body names another user", async () => {
    await vaultsRoute.POST(
      req("POST", { name: "x", encryptedVaultKey: "k", userId: "user-b" })
    );
    expect(prisma.vault.create).toHaveBeenCalledWith({
      data: { userId: "user-a", name: "x", encryptedVaultKey: "k" },
    });
  });

  it("cannot delete B's vault", async () => {
    const res = await result(
      await vaultRoute.DELETE(req("DELETE"), ctx("vault-b1"))
    );
    expect(res.status).toBe(404);
    expect(prisma.vault.delete).not.toHaveBeenCalled();
  });

  it("cannot list credentials in B's vault", async () => {
    const res = await result(
      await vaultCredentialsRoute.GET(req("GET"), ctx("vault-b1"))
    );
    expect(res.status).toBe(404);
    expect(prisma.credential.findMany).not.toHaveBeenCalled();
  });

  it("cannot add a credential to B's vault", async () => {
    const res = await result(
      await vaultCredentialsRoute.POST(req("POST", VALID_CREDENTIAL), ctx("vault-b1"))
    );
    expect(res.status).toBe(404);
    expect(prisma.credential.create).not.toHaveBeenCalled();
  });

  it("cannot read B's credential", async () => {
    const res = await result(await credentialRoute.GET(req("GET"), ctx("cred-b")));
    expect(res.status).toBe(404);
    expect(JSON.stringify(res.json)).not.toContain("ct-b");
    expect(prisma.credential.update).not.toHaveBeenCalled();
  });

  it("cannot update B's credential", async () => {
    const res = await result(
      await credentialRoute.PUT(req("PUT", VALID_CREDENTIAL), ctx("cred-b"))
    );
    expect(res.status).toBe(404);
    expect(prisma.credential.update).not.toHaveBeenCalled();
  });

  it("cannot move a credential into another vault via PUT", async () => {
    await credentialRoute.PUT(
      req("PUT", { ...VALID_CREDENTIAL, vaultId: "vault-b1" }),
      ctx("cred-a")
    );
    const { data } = prisma.credential.update.mock.calls[0][0];
    expect(data).not.toHaveProperty("vaultId");
  });

  it("cannot delete B's credential", async () => {
    const res = await result(
      await credentialRoute.DELETE(req("DELETE"), ctx("cred-b"))
    );
    expect(res.status).toBe(404);
    expect(prisma.credential.delete).not.toHaveBeenCalled();
  });

  it("answers B's ids and missing ids identically", async () => {
    const foreign = await result(await credentialRoute.GET(req("GET"), ctx("cred-b")));
    const missing = await result(await credentialRoute.GET(req("GET"), ctx("nope")));
    expect(foreign).toEqual(missing);
  });

  it("can still use its own data", async () => {
    expect((await credentialRoute.GET(req("GET"), ctx("cred-a"))).status).toBe(200);
    expect((await vaultRoute.DELETE(req("DELETE"), ctx("vault-a2"))).status).toBe(200);
  });
});

describe("input validation", () => {
  it.each([
    [{ name: 42, encryptedVaultKey: "k" }],
    [{ name: ["x"], encryptedVaultKey: "k" }],
    [{ name: "x", encryptedVaultKey: 42 }],
    [{ name: "x", encryptedVaultKey: { set: "k" } }],
    [{ name: "x", encryptedVaultKey: "k".repeat(5000) }],
  ])("POST /api/vaults rejects %#", async (body) => {
    const res = await result(await vaultsRoute.POST(req("POST", body)));
    expect(res.status).toBe(400);
    expect(prisma.vault.create).not.toHaveBeenCalled();
  });

  it.each([
    [{ ...VALID_CREDENTIAL, encryptedPassword: 42 }],
    [{ ...VALID_CREDENTIAL, encryptedUrl: { set: "x" } }],
    [{ ...VALID_CREDENTIAL, encryptedNotes: "n".repeat(200_001) }],
  ])("POST /api/vaults/:id/credentials rejects %#", async (body) => {
    const res = await result(
      await vaultCredentialsRoute.POST(req("POST", body), ctx("vault-a1"))
    );
    expect(res.status).toBe(400);
    expect(prisma.credential.create).not.toHaveBeenCalled();
  });

  it.each([
    [{ encryptedPassword: 42 }],
    [{ encryptedUrl: ["x"] }],
    [{ encryptedNotes: "n".repeat(200_001) }],
  ])("PUT /api/credentials/:id rejects %#", async (body) => {
    const res = await result(
      await credentialRoute.PUT(req("PUT", body), ctx("cred-a"))
    );
    expect(res.status).toBe(400);
    expect(prisma.credential.update).not.toHaveBeenCalled();
  });

  it("PUT still accepts a partial update", async () => {
    const res = await credentialRoute.PUT(
      req("PUT", { encryptedNotes: "" }),
      ctx("cred-a")
    );
    expect(res.status).toBe(200);
    expect(prisma.credential.update.mock.calls[0][0].data).toEqual({
      encryptedNotes: "",
    });
  });
});
