import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const { prisma } = vi.hoisted(() => ({
  prisma: { user: { findUnique: vi.fn(), create: vi.fn() } },
}));
vi.mock("@/lib/db", () => ({ prisma }));
vi.mock("bcryptjs", () => ({
  default: { hash: vi.fn(async (value: string) => `hashed:${value}`) },
}));

import { POST } from "@/app/api/auth/register/route";

// FAKE values for tests only.
const VALID = {
  email: "new@example.com",
  authHash: "fake-auth-hash",
  passwordSalt: "AAECAwQFBgcICQoLDA0ODw==",
};

async function register(body: unknown) {
  const res = await POST(
    new NextRequest("http://localhost/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })
  );
  return { status: res.status, json: await res.json() };
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.spyOn(console, "error").mockImplementation(() => {});
  prisma.user.findUnique.mockResolvedValue(null);
  prisma.user.create.mockImplementation(async ({ data }) => ({
    id: "user-1",
    ...data,
  }));
});

describe("POST /api/auth/register", () => {
  it("registers without a recovery key and stores none", async () => {
    const res = await register(VALID);
    expect(res.status).toBe(201);
    const { data } = prisma.user.create.mock.calls[0][0];
    expect(data.recoveryKeyHash).toBe("");
    expect(data.recoveryKeySalt).toBe("");
  });

  it("ignores recovery fields sent by older clients", async () => {
    const res = await register({
      ...VALID,
      recoveryKeyHash: "fake-recovery-hash",
      recoveryKeySalt: VALID.passwordSalt,
    });
    expect(res.status).toBe(201);
    const { data } = prisma.user.create.mock.calls[0][0];
    expect(data.recoveryKeyHash).toBe("");
    expect(data.recoveryKeySalt).toBe("");
  });

  it("creates a user with normalized email", async () => {
    const res = await register({ ...VALID, email: "New@Example.com" });
    expect(res.status).toBe(201);
    expect(prisma.user.create.mock.calls[0][0].data.email).toBe(
      "new@example.com"
    );
  });

  it("does not leak internal error messages", async () => {
    prisma.user.create.mockRejectedValue(
      new Error('Unique constraint failed on the fields: (`email`) at db-host:5432')
    );
    const res = await register(VALID);
    expect(res).toEqual({
      status: 500,
      json: { success: false, error: "Internal server error" },
    });
  });

  it.each([
    [{ ...VALID, email: 42 }],
    [{ ...VALID, email: { toLowerCase: 1 } }],
    [{ ...VALID, authHash: 42 }],
    [{ ...VALID, passwordSalt: ["x"] }],
    [{ ...VALID, passwordSalt: "x".repeat(1000) }],
    [{ ...VALID, authHash: "" }],
  ])("rejects malformed input %# with 400", async (body) => {
    const res = await register(body);
    expect(res.status).toBe(400);
    expect(prisma.user.create).not.toHaveBeenCalled();
  });
});
