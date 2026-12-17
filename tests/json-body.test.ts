import { beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";

const { prisma } = vi.hoisted(() => ({
  prisma: {
    user: { findUnique: vi.fn(), create: vi.fn(), update: vi.fn() },
    vault: { findFirst: vi.fn(), create: vi.fn() },
    credential: { findFirst: vi.fn(), create: vi.fn(), update: vi.fn() },
  },
}));
vi.mock("@/lib/db", () => ({ prisma }));
vi.mock("@/lib/auth", () => ({
  getAuthenticatedUser: vi.fn(async () => ({
    userId: "user-a",
    email: "a@example.com",
  })),
  getJwtSecret: () => new TextEncoder().encode("fake-test-jwt-secret-0123456789abcdef"),
  createToken: vi.fn(async () => "fake-token"),
  setAuthCookie: vi.fn(),
}));

import { POST as login } from "@/app/api/auth/login/route";
import { POST as register } from "@/app/api/auth/register/route";
import { POST as salt } from "@/app/api/auth/salt/route";
import { POST as createVault } from "@/app/api/vaults/route";
import { POST as createCredential } from "@/app/api/vaults/[id]/credentials/route";
import { PUT as updateCredential } from "@/app/api/credentials/[id]/route";

const ctx = { params: Promise.resolve({ id: "id-1" }) };
const HANDLERS = [
  ["POST /api/auth/login", (r: NextRequest) => login(r)],
  ["POST /api/auth/register", (r: NextRequest) => register(r)],
  ["POST /api/auth/salt", (r: NextRequest) => salt(r)],
  ["POST /api/vaults", (r: NextRequest) => createVault(r)],
  ["POST /api/vaults/:id/credentials", (r: NextRequest) => createCredential(r, ctx)],
  ["PUT /api/credentials/:id", (r: NextRequest) => updateCredential(r, ctx)],
] as const;

const BAD_BODIES = ["{not json", "", "null", "[]", "42", '"text"'];

beforeEach(() => {
  vi.clearAllMocks();
  vi.spyOn(console, "error").mockImplementation(() => {});
  prisma.vault.findFirst.mockResolvedValue({ id: "id-1", userId: "user-a" });
  prisma.credential.findFirst.mockResolvedValue({
    id: "id-1",
    vault: { userId: "user-a" },
  });
});

describe("malformed request bodies", () => {
  for (const [name, handler] of HANDLERS) {
    it.each(BAD_BODIES)(`${name} answers %j with 400`, async (body) => {
      const res = await handler(
        new NextRequest("http://localhost/api/x", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
        })
      );
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        success: false,
        error: "Invalid JSON body",
      });
    });
  }
});
