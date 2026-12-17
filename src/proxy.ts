import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { buildContentSecurityPolicy, createNonce } from "@/lib/csp";

const PUBLIC_ROUTES = ["/login", "/register", "/"];
const AUTH_COOKIE = "auth_token";

/**
 * Coarse gate only: checks that a session cookie is present. Every API
 * route still verifies the token and the account itself.
 * Also attaches a per-request nonce-based Content-Security-Policy.
 */
export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const token = request.cookies.get(AUTH_COOKIE)?.value;

  const nonce = createNonce();
  const csp = buildContentSecurityPolicy(
    nonce,
    process.env.NODE_ENV === "development"
  );

  // Next.js reads the policy from the request to put the nonce on its
  // own scripts; the browser reads it from the response.
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const secure = (response: NextResponse) => {
    response.headers.set("Content-Security-Policy", csp);
    return response;
  };
  const next = () =>
    secure(NextResponse.next({ request: { headers: requestHeaders } }));

  // Allow public routes
  if (PUBLIC_ROUTES.includes(pathname)) {
    // Redirect to dashboard if already logged in
    if (token && (pathname === "/login" || pathname === "/register")) {
      return secure(NextResponse.redirect(new URL("/dashboard", request.url)));
    }
    return next();
  }

  // Allow API auth routes
  if (pathname === "/api/auth" || pathname.startsWith("/api/auth/")) {
    return next();
  }

  // Protect all other routes: API callers get a JSON 401, pages redirect
  if (!token) {
    if (pathname === "/api" || pathname.startsWith("/api/")) {
      return secure(
        NextResponse.json(
          { success: false, error: "Unauthorized" },
          { status: 401 }
        )
      );
    }
    return secure(NextResponse.redirect(new URL("/login", request.url)));
  }

  return next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
