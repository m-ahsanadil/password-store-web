import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const { prisma } = vi.hoisted(() => ({
  prisma: { user: { findUnique: vi.fn() } },
}));
vi.mock("@/lib/db", () => ({ prisma }));

import { POST } from "@/app/api/auth/salt/route";

// FAKE values for tests only.
const FAKE_SECRET = "fake-test-jwt-secret-0123456789abcdef";
const REAL_SALT = "AAECAwQFBgcICQoLDA0ODw==";

function saltRequest(body: unknown) {
  return new NextRequest("http://localhost/api/auth/salt", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

async function call(body: unknown) {
  const res = await POST(saltRequest(body));
  return { status: res.status, json: await res.json() };
}

beforeEach(() => {
  vi.stubEnv("JWT_SECRET", FAKE_SECRET);
  prisma.user.findUnique.mockReset();
  prisma.user.findUnique.mockImplementation(
    async ({ where }: { where: { email: string } }) =>
      where.email === "known@example.com" ? { passwordSalt: REAL_SALT } : null
  );
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("POST /api/auth/salt", () => {
  it("returns the stored salt for a known email", async () => {
    const res = await call({ email: "Known@Example.com " });
    expect(res).toEqual({
      status: 200,
      json: { success: true, data: { passwordSalt: REAL_SALT } },
    });
  });

  it("answers an unknown email with the same status and shape", async () => {
    const known = await call({ email: "known@example.com" });
    const unknown = await call({ email: "nobody@example.com" });

    expect(unknown.status).toBe(known.status);
    expect(Object.keys(unknown.json).sort()).toEqual(
      Object.keys(known.json).sort()
    );
    expect(Object.keys(unknown.json.data)).toEqual(["passwordSalt"]);
    expect(unknown.json.success).toBe(true);
    // Same encoding and length as a real 16-byte salt.
    expect(unknown.json.data.passwordSalt).toMatch(/^[A-Za-z0-9+/]{22}==$/);
    expect(atob(unknown.json.data.passwordSalt)).toHaveLength(16);
  });

  it("returns a stable decoy salt per normalized email", async () => {
    const a = await call({ email: "nobody@example.com" });
    const b = await call({ email: "  NoBody@Example.COM" });
    const c = await call({ email: "someone-else@example.com" });

    expect(a.json.data.passwordSalt).toBe(b.json.data.passwordSalt);
    expect(a.json.data.passwordSalt).not.toBe(c.json.data.passwordSalt);
  });

  it("does not let the decoy salt be predicted without the server secret", async () => {
    const a = await call({ email: "nobody@example.com" });
    vi.stubEnv("JWT_SECRET", "other-fake-secret-0123456789abcdefgh");
    const b = await call({ email: "nobody@example.com" });
    expect(a.json.data.passwordSalt).not.toBe(b.json.data.passwordSalt);
  });

  it.each([
    [{}],
    [{ email: "" }],
    [{ email: 42 }],
    [{ email: ["a@example.com"] }],
    [{ email: "a".repeat(300) + "@example.com" }],
  ])("rejects invalid input #%# with 400", async (body) => {
    const res = await call(body);
    expect(res.status).toBe(400);
    expect(prisma.user.findUnique).not.toHaveBeenCalled();
  });

  it("fails closed without leaking details when JWT_SECRET is missing", async () => {
    vi.stubEnv("JWT_SECRET", undefined);
    vi.spyOn(console, "error").mockImplementation(() => {});
    const res = await call({ email: "nobody@example.com" });
    expect(res).toEqual({
      status: 500,
      json: { success: false, error: "Internal server error" },
    });
  });
});
