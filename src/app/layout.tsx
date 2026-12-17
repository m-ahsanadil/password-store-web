import type { Metadata } from "next";
import "./globals.css";

// The Content-Security-Policy uses a per-request nonce (src/proxy.ts), which
// Next.js can only add to its scripts when pages render per request.
// Prerendered HTML would carry scripts without the nonce and be blocked.
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Password Store",
  description: "Secure password manager with E2E encryption",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body className="antialiased">
        {children}
      </body>
    </html>
  );
}
