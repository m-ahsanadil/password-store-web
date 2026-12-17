import { afterEach, describe, expect, it, vi } from "vitest";
import { SignJWT } from "jose";

const { prisma, cookie } = vi.hoisted(() => ({
  prisma: { user: { findUnique: vi.fn() } },
  cookie: { value: undefined as string | undefined },
}));
vi.mock("@/lib/db", () => ({ prisma }));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: () => (cookie.value === undefined ? undefined : { value: cookie.value }),
  }),
}));

// FAKE secret for tests only (>= 32 bytes).
const FAKE_SECRET = "fake-test-jwt-secret-0123456789abcdef";

async function loadAuth(secret: string | undefined) {
  vi.resetModules();
  vi.stubEnv("JWT_SECRET", secret);
  return import("@/lib/auth");
}

function sign(
  payload: Record<string, unknown>,
  secret: string,
  alg: "HS256" | "HS512" = "HS256"
) {
  return new SignJWT(payload)
    .setProtectedHeader({ alg })
    .setIssuedAt()
    .setExpirationTime("1h")
    .sign(new TextEncoder().encode(secret));
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("JWT secret handling", () => {
  it("refuses to sign when JWT_SECRET is missing", async () => {
    const { createToken } = await loadAuth(undefined);
    await expect(
      createToken({ userId: "u1", email: "a@example.com" })
    ).rejects.toThrow(/JWT_SECRET/);
  });

  it("does not accept tokens forged with the old fallback secret", async () => {
    const { verifyToken } = await loadAuth(undefined);
    const forged = await sign(
      { userId: "victim", email: "victim@example.com" },
      "CHANGE_THIS_IN_PRODUCTION"
    );
    await expect(verifyToken(forged)).rejects.toThrow(/JWT_SECRET/);
  });

  it("refuses a secret shorter than 32 bytes", async () => {
    const { createToken } = await loadAuth("too-short-fake-secret");
    await expect(
      createToken({ userId: "u1", email: "a@example.com" })
    ).rejects.toThrow(/at least 32 bytes/);
  });

  it("refuses known placeholder secrets", async () => {
    const { createToken } = await loadAuth(
      "generate-a-strong-random-secret-here"
    );
    await expect(
      createToken({ userId: "u1", email: "a@example.com" })
    ).rejects.toThrow(/placeholder/);
  });

  it("does not put the secret value into the error message", async () => {
    const { createToken } = await loadAuth("short-fake-secret");
    await expect(
      createToken({ userId: "u1", email: "a@example.com" })
    ).rejects.not.toThrow(/short-fake-secret/);
  });

  it("round-trips a token with a valid secret", async () => {
    const { createToken, verifyToken } = await loadAuth(FAKE_SECRET);
    const token = await createToken({ userId: "u1", email: "a@example.com" });
    await expect(verifyToken(token)).resolves.toMatchObject({
      userId: "u1",
      email: "a@example.com",
    });
  });

  it("rejects a token signed with another secret", async () => {
    const { verifyToken } = await loadAuth(FAKE_SECRET);
    const token = await sign(
      { userId: "u1", email: "a@example.com" },
      "another-fake-secret-0123456789abcdef"
    );
    await expect(verifyToken(token)).resolves.toBeNull();
  });

  it("rejects a token that uses an algorithm other than HS256", async () => {
    const { verifyToken } = await loadAuth(FAKE_SECRET);
    const token = await sign(
      { userId: "u1", email: "a@example.com" },
      FAKE_SECRET,
      "HS512"
    );
    await expect(verifyToken(token)).resolves.toBeNull();
  });

  it("rejects a validly signed token without a string userId", async () => {
    const { verifyToken } = await loadAuth(FAKE_SECRET);
    const token = await sign({ userId: 42, email: "a@example.com" }, FAKE_SECRET);
    await expect(verifyToken(token)).resolves.toBeNull();
  });
});

describe("getAuthenticatedUser", () => {
  async function withSession(account: { isActive: boolean } | null) {
    const auth = await loadAuth(FAKE_SECRET);
    cookie.value = await auth.createToken({
      userId: "u1",
      email: "a@example.com",
    });
    prisma.user.findUnique.mockReset();
    prisma.user.findUnique.mockResolvedValue(account);
    return auth;
  }

  it("returns the user for an active account", async () => {
    const auth = await withSession({ isActive: true });
    await expect(auth.getAuthenticatedUser()).resolves.toEqual({
      userId: "u1",
      email: "a@example.com",
    });
    expect(prisma.user.findUnique).toHaveBeenCalledWith({
      where: { id: "u1" },
      select: { isActive: true },
    });
  });

  it("rejects a valid token of a deactivated account", async () => {
    const auth = await withSession({ isActive: false });
    await expect(auth.getAuthenticatedUser()).resolves.toBeNull();
  });

  it("rejects a valid token of a deleted account", async () => {
    const auth = await withSession(null);
    await expect(auth.getAuthenticatedUser()).resolves.toBeNull();
  });

  it("does not query the database without a valid token", async () => {
    const auth = await loadAuth(FAKE_SECRET);
    prisma.user.findUnique.mockReset();
    cookie.value = "not-a-jwt";
    await expect(auth.getAuthenticatedUser()).resolves.toBeNull();
    cookie.value = undefined;
    await expect(auth.getAuthenticatedUser()).resolves.toBeNull();
    expect(prisma.user.findUnique).not.toHaveBeenCalled();
  });
});
