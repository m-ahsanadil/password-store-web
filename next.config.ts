import type { NextConfig } from "next";

const isProduction = process.env.NODE_ENV === "production";

// Sent on every response, including static assets. The per-request
// Content-Security-Policy (with a nonce) is set in src/proxy.ts.
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  // Legacy counterpart of CSP frame-ancestors 'none'
  { key: "X-Frame-Options", value: "DENY" },
  // A password manager has no reason to leak its URLs to other sites
  { key: "Referrer-Policy", value: "no-referrer" },
  {
    key: "Permissions-Policy",
    value:
      "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  },
  // HTTPS only in production; local http://localhost must keep working
  ...(isProduction
    ? [
        {
          key: "Strict-Transport-Security",
          value: "max-age=63072000; includeSubDomains",
        },
      ]
    : []),
];

const nextConfig: NextConfig = {
  reactStrictMode: true,
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
