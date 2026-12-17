"use client";

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { sessionKeyStore } from "@/lib/key-store";

export default function Home() {
  const router = useRouter();

  useEffect(() => {
    // If user has an active session, redirect to dashboard
    let cancelled = false;
    sessionKeyStore
      .load()
      .catch(() => null)
      .then((key) => {
        if (!cancelled && key) router.push("/dashboard");
      });
    return () => {
      cancelled = true;
    };
  }, [router]);

  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-6 px-4">
      <div className="text-center space-y-2">
        <h1 className="text-4xl font-bold">Password Store</h1>
        <p className="text-gray-500 max-w-md">
          A secure, end-to-end encrypted password manager. Your passwords never
          leave your browser unencrypted.
        </p>
      </div>
      <div className="flex gap-4">
        <Link href="/login">
          <Button>Sign In</Button>
        </Link>
        <Link href="/register">
          <Button variant="outline">Create Account</Button>
        </Link>
      </div>
    </main>
  );
}
