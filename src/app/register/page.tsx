"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  validateEmail,
  validatePassword,
  validateConfirmPassword,
} from "@/utils/validators";
import {
  generateSalt,
  generateRecoveryKey,
  deriveEncryptionKey,
  deriveAuthHash,
} from "@/lib/crypto";

export default function RegisterPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [errors, setErrors] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrors([]);

    // Client-side validation
    const allErrors: string[] = [];

    const emailResult = validateEmail(email);
    if (!emailResult.valid) allErrors.push(...emailResult.errors);

    const passwordResult = validatePassword(password);
    if (!passwordResult.valid) allErrors.push(...passwordResult.errors);

    const confirmResult = validateConfirmPassword(password, confirmPassword);
    if (!confirmResult.valid) allErrors.push(...confirmResult.errors);

    if (allErrors.length > 0) {
      setErrors(allErrors);
      return;
    }

    setLoading(true);

    try {
      // Generate salt and recovery key on client
      const salt = generateSalt();
      const saltBase64 = btoa(String.fromCharCode(...salt));
      const newRecoveryKey = generateRecoveryKey();

      // Derive encryption key from master password
      const encryptionKey = await deriveEncryptionKey(password, salt);

      // Derive auth hash from encryption key (this goes to the server)
      const authHash = await deriveAuthHash(encryptionKey, salt);

      // Hash recovery key client-side before sending
      const recoveryEncoder = new TextEncoder();
      const recoveryKeyMaterial = await crypto.subtle.importKey(
        "raw",
        recoveryEncoder.encode(newRecoveryKey),
        "PBKDF2",
        false,
        ["deriveBits"]
      );
      const recoveryBits = await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt: salt.buffer as ArrayBuffer,
          iterations: 600000,
          hash: "SHA-256",
        },
        recoveryKeyMaterial,
        256
      );
      const recoveryKeyHash = btoa(
        String.fromCharCode(...new Uint8Array(recoveryBits))
      );

      // Send to server
      const response = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          authHash,
          passwordSalt: saltBase64,
          recoveryKeyHash,
          recoveryKeySalt: saltBase64,
        }),
      });

      const data = await response.json();

      if (!data.success) {
        setErrors([data.error]);
        setLoading(false);
        return;
      }

      // Show recovery key to user
      setRecoveryKey(newRecoveryKey);
    } catch (error) {
      console.error("Registration error:", error);
      setErrors(["Something went wrong. Please try again."]);
    } finally {
      setLoading(false);
    }
  }

  // Recovery key display screen
  if (recoveryKey) {
    return (
      <div className="flex min-h-screen items-center justify-center px-4">
        <Card className="w-full max-w-md">
          <CardHeader>
            <CardTitle className="text-2xl">Save Your Recovery Key</CardTitle>
            <CardDescription>
              This is your only way to recover your account if you forget your
              master password. Save it somewhere safe. It will not be shown
              again.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="rounded-md bg-yellow-50 border border-yellow-200 p-4">
              <p className="text-sm font-medium text-yellow-800 mb-2">
                Recovery Key
              </p>
              <p className="font-mono text-sm break-all select-all text-yellow-900">
                {recoveryKey}
              </p>
            </div>
            <Button
              className="w-full"
              onClick={() => {
                navigator.clipboard.writeText(recoveryKey);
              }}
              variant="outline"
            >
              Copy to Clipboard
            </Button>
            <Button
              className="w-full"
              onClick={() => router.push("/login")}
            >
              I have saved my recovery key
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <Card className="w-full max-w-md">
        <CardHeader>
          <CardTitle className="text-2xl">Create Account</CardTitle>
          <CardDescription>
            Create a secure account to store your passwords
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            {errors.length > 0 && (
              <div className="rounded-md bg-red-50 border border-red-200 p-3">
                {errors.map((error, i) => (
                  <p key={i} className="text-sm text-red-600">
                    {error}
                  </p>
                ))}
              </div>
            )}

            <div className="space-y-2">
              <Label htmlFor="email">Email</Label>
              <Input
                id="email"
                type="email"
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="password">Master Password</Label>
              <div className="relative">
                <Input
                  id="password"
                  type={showPassword ? "text" : "password"}
                  placeholder="Min 12 characters"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-sm text-gray-500 hover:text-gray-700"
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword ? "Hide" : "Show"}
                </button>
              </div>
            </div>

            <div className="space-y-2">
              <Label htmlFor="confirmPassword">Confirm Master Password</Label>
              <Input
                id="confirmPassword"
                type={showPassword ? "text" : "password"}
                placeholder="Confirm your password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>

            <Button type="submit" className="w-full" disabled={loading}>
              {loading ? "Creating Account..." : "Create Account"}
            </Button>

            <p className="text-center text-sm text-gray-500">
              Already have an account?{" "}
              <Link href="/login" className="text-blue-600 hover:underline">
                Sign in
              </Link>
            </p>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
