import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { proxy } from "@/proxy";

function csp(res: Response) {
  const value = res.headers.get("content-security-policy");
  expect(value).toBeTruthy();
  return value!;
}

function nonceOf(policy: string) {
  return policy.match(/'nonce-([A-Za-z0-9+/=]+)'/)?.[1];
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe("Content-Security-Policy from the proxy", () => {
  const page = () => proxy(new NextRequest("http://localhost/login"));

  it("sets a nonce-based script policy without unsafe-inline", () => {
    const policy = csp(page());
    const scriptSrc = policy.split(";").find((d) => d.trim().startsWith("script-src"))!;
    expect(scriptSrc).toMatch(/'nonce-[A-Za-z0-9+/=]{16,}'/);
    expect(scriptSrc).toContain("'strict-dynamic'");
    expect(scriptSrc).not.toContain("'unsafe-inline'");
  });

  it("locks down objects, base URI, forms and framing", () => {
    const policy = csp(page());
    for (const directive of [
      "default-src 'self'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ]) {
      expect(policy).toContain(directive);
    }
  });

  it("uses a fresh nonce for every request", () => {
    expect(nonceOf(csp(page()))).not.toBe(nonceOf(csp(page())));
  });

  it("passes the same nonce and policy to the app for its own scripts", () => {
    const res = page();
    const policy = csp(res);
    expect(res.headers.get("x-middleware-request-x-nonce")).toBe(nonceOf(policy));
    expect(res.headers.get("x-middleware-request-content-security-policy")).toBe(policy);
  });

  it("also covers redirects and 401 responses", () => {
    csp(proxy(new NextRequest("http://localhost/dashboard")));
    csp(proxy(new NextRequest("http://localhost/api/vaults")));
  });
});

describe("static security headers in next.config", () => {
  async function headersFor(nodeEnv: string) {
    vi.stubEnv("NODE_ENV", nodeEnv);
    const { default: config } = await import("../next.config");
    const rules = await config.headers!();
    const all = rules.find((r) => r.source === "/:path*");
    expect(all).toBeDefined();
    return Object.fromEntries(all!.headers.map((h) => [h.key.toLowerCase(), h.value]));
  }

  it("sets the baseline headers on every path", async () => {
    const h = await headersFor("production");
    expect(h["x-content-type-options"]).toBe("nosniff");
    expect(h["x-frame-options"]).toBe("DENY");
    expect(h["referrer-policy"]).toBe("no-referrer");
    expect(h["permissions-policy"]).toContain("camera=()");
    expect(h["strict-transport-security"]).toMatch(/max-age=\d{8,}/);
  });

  it("does not send HSTS outside production", async () => {
    const h = await headersFor("development");
    expect(h["strict-transport-security"]).toBeUndefined();
  });
});
