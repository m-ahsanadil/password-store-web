import type { Metadata } from "next";
import "./globals.css";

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
