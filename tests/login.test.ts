import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import bcryptjs from "bcryptjs";

const { prisma, setAuthCookie } = vi.hoisted(() => ({
  prisma: { user: { findUnique: vi.fn(), update: vi.fn(), updateMany: vi.fn() } },
  setAuthCookie: vi.fn(),
}));
vi.mock("@/lib/db", () => ({ prisma }));
vi.mock("@/lib/auth", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/auth")>()),
  setAuthCookie,
}));

import { POST } from "@/app/api/auth/login/route";

// FAKE values for tests only. Cost 4 keeps the suite fast.
const FAKE_SECRET = "fake-test-jwt-secret-0123456789abcdef";
const GOOD_HASH = "fake-auth-hash-good";
const STORED_HASH = bcryptjs.hashSync(GOOD_HASH, 4);

function user(overrides: Record<string, unknown> = {}) {
  return {
    id: "user-1",
    email: "known@example.com",
    masterPasswordHash: STORED_HASH,
    passwordSalt: "AAECAwQFBgcICQoLDA0ODw==",
    failedLoginAttempts: 0,
    lockedUntil: null,
    isActive: true,
    ...overrides,
  };
}

async function login(body: unknown) {
  const res = await POST(
    new NextRequest("http://localhost/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })
  );
  return { status: res.status, json: await res.json() };
}

beforeEach(() => {
  vi.stubEnv("JWT_SECRET", FAKE_SECRET);
  prisma.user.findUnique.mockReset();
  prisma.user.update.mockReset();
  prisma.user.updateMany.mockReset();
  prisma.user.update.mockImplementation(async ({ data }) => ({
    ...user(),
    failedLoginAttempts:
      typeof data.failedLoginAttempts === "object" ? 1 : data.failedLoginAttempts,
  }));
  setAuthCookie.mockReset();
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("POST /api/auth/login enumeration", () => {
  it("spends a bcrypt comparison even when the email is unknown", async () => {
    prisma.user.findUnique.mockResolvedValue(null);
    const compare = vi.spyOn(bcryptjs, "compare");

    const res = await login({ email: "nobody@example.com", authHash: "x" });

    expect(res.status).toBe(401);
    expect(compare).toHaveBeenCalledTimes(1);
  });

  it("answers unknown, inactive and wrong-password alike", async () => {
    prisma.user.findUnique.mockResolvedValueOnce(null);
    const unknown = await login({ email: "nobody@example.com", authHash: "x" });

    prisma.user.findUnique.mockResolvedValueOnce(user({ isActive: false }));
    const inactive = await login({ email: "known@example.com", authHash: GOOD_HASH });

    prisma.user.findUnique.mockResolvedValueOnce(user());
    const wrong = await login({ email: "known@example.com", authHash: "bad" });

    expect(inactive).toEqual(unknown);
    expect(wrong).toEqual(unknown);
  });

  it.each([
    [{}],
    [{ email: 42, authHash: "x" }],
    [{ email: "a@example.com", authHash: 42 }],
    [{ email: "a@example.com", authHash: "x".repeat(1000) }],
  ])("rejects invalid input #%# with 400", async (body) => {
    const res = await login(body);
    expect(res.status).toBe(400);
    expect(prisma.user.findUnique).not.toHaveBeenCalled();
  });

  it("logs in with the right auth hash", async () => {
    prisma.user.findUnique.mockResolvedValue(user());
    const res = await login({ email: "Known@Example.com", authHash: GOOD_HASH });
    expect(res.status).toBe(200);
    expect(res.json.data.userId).toBe("user-1");
    expect(setAuthCookie).toHaveBeenCalledTimes(1);
  });
});

describe("POST /api/auth/login lockout", () => {
  // Minimal stateful stand-in for the users row; applies Prisma-style
  // atomic increments so the route's update logic is exercised.
  let row: ReturnType<typeof user>;

  beforeEach(() => {
    row = user();
    prisma.user.findUnique.mockImplementation(async () => ({ ...row }));
    prisma.user.update.mockImplementation(async ({ data }) => {
      for (const [key, value] of Object.entries(data)) {
        const current = row as unknown as Record<string, unknown>;
        if (value && typeof value === "object" && "increment" in value) {
          current[key] = (current[key] as number) + (value.increment as number);
        } else {
          current[key] = value;
        }
      }
      return { ...row };
    });
    // Conditional update: applies only if every where-field still matches.
    prisma.user.updateMany.mockImplementation(async ({ where, data }) => {
      const current = row as unknown as Record<string, unknown>;
      const matches = Object.entries(where).every(([key, value]) =>
        value instanceof Date
          ? current[key] instanceof Date &&
            (current[key] as Date).getTime() === value.getTime()
          : current[key] === value
      );
      if (!matches) return { count: 0 };
      Object.assign(current, data);
      return { count: 1 };
    });
  });

  async function unknownEmailResponse() {
    prisma.user.findUnique.mockResolvedValueOnce(null);
    return login({ email: "nobody@example.com", authHash: "bad" });
  }

  it("locks after 5 failures without revealing it in the response", async () => {
    const baseline = await unknownEmailResponse();
    const responses = [];
    for (let i = 0; i < 5; i++) {
      responses.push(await login({ email: "known@example.com", authHash: "bad" }));
    }

    expect(row.failedLoginAttempts).toBe(5);
    expect(row.lockedUntil).toBeInstanceOf(Date);
    for (const res of responses) {
      expect(res).toEqual(baseline);
    }
  });

  it("answers a locked account like an unknown email, even with the right hash", async () => {
    row.failedLoginAttempts = 5;
    row.lockedUntil = new Date(Date.now() + 10 * 60 * 1000) as never;
    const baseline = await unknownEmailResponse();
    const compare = vi.spyOn(bcryptjs, "compare");

    const res = await login({ email: "known@example.com", authHash: GOOD_HASH });

    expect(res).toEqual(baseline);
    expect(compare).toHaveBeenCalledTimes(1);
    expect(setAuthCookie).not.toHaveBeenCalled();
  });

  it("does not count attempts against an already locked account", async () => {
    row.failedLoginAttempts = 5;
    row.lockedUntil = new Date(Date.now() + 10 * 60 * 1000) as never;

    await login({ email: "known@example.com", authHash: "bad" });

    expect(prisma.user.update).not.toHaveBeenCalled();
  });

  it("counts failures with an atomic increment", async () => {
    await login({ email: "known@example.com", authHash: "bad" });

    expect(prisma.user.update).toHaveBeenCalledWith(
      expect.objectContaining({
        where: { id: "user-1" },
        data: { failedLoginAttempts: { increment: 1 } },
      })
    );
  });

  it("gives a fresh set of attempts once the lock has expired", async () => {
    row.failedLoginAttempts = 5;
    row.lockedUntil = new Date(Date.now() - 1000) as never;

    await login({ email: "known@example.com", authHash: "bad" });

    expect(row.failedLoginAttempts).toBe(1);
    expect(row.lockedUntil).toBeNull();
  });

  it("locks again only after 5 new failures following an expired lock", async () => {
    row.failedLoginAttempts = 5;
    row.lockedUntil = new Date(Date.now() - 1000) as never;

    for (let i = 0; i < 4; i++) {
      await login({ email: "known@example.com", authHash: "bad" });
    }
    expect(row.lockedUntil).toBeNull();

    await login({ email: "known@example.com", authHash: "bad" });
    expect(row.lockedUntil).toBeInstanceOf(Date);
  });

  it("lets the user in once the lock has expired", async () => {
    row.failedLoginAttempts = 5;
    row.lockedUntil = new Date(Date.now() - 1000) as never;

    const res = await login({ email: "known@example.com", authHash: GOOD_HASH });

    expect(res.status).toBe(200);
    expect(row.failedLoginAttempts).toBe(0);
    expect(row.lockedUntil).toBeNull();
  });
});
