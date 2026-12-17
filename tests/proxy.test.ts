import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { proxy } from "@/proxy";

function call(path: string, cookie?: string) {
  return proxy(
    new NextRequest(`http://localhost${path}`, {
      headers: cookie ? { cookie: `auth_token=${cookie}` } : {},
    })
  );
}

describe("proxy", () => {
  it.each(["/api/vaults", "/api/vaults/v1/credentials", "/api/credentials/c1", "/api/generate-password"])(
    "answers unauthenticated API call %s with 401 JSON",
    async (path) => {
      const res = call(path);
      expect(res.status).toBe(401);
      expect(res.headers.get("location")).toBeNull();
      expect(await res.json()).toEqual({ success: false, error: "Unauthorized" });
    }
  );

  it.each(["/dashboard", "/vault/v1"])(
    "redirects an unauthenticated page request %s to /login",
    (path) => {
      const res = call(path);
      expect(res.status).toBe(307);
      expect(new URL(res.headers.get("location")!).pathname).toBe("/login");
    }
  );

  it.each(["/api/auth/login", "/api/auth/salt", "/api/auth/register", "/api/auth/logout"])(
    "lets %s through without a session",
    (path) => {
      expect(call(path).headers.get("x-middleware-next")).toBe("1");
    }
  );

  it("does not treat look-alike paths as auth routes", async () => {
    const res = call("/api/authz-admin");
    expect(res.status).toBe(401);
  });

  it("lets a request with a session cookie through", () => {
    expect(call("/api/vaults", "fake-token").headers.get("x-middleware-next")).toBe("1");
  });

  it("sends signed-in users from /login to /dashboard", () => {
    const res = call("/login", "fake-token");
    expect(new URL(res.headers.get("location")!).pathname).toBe("/dashboard");
  });
});
