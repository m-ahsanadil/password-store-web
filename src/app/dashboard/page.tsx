"use client";

import { useEffect, useState, useCallback } from "react";
import { useRouter } from "next/navigation";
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
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { useEncryption } from "@/lib/use-encryption";
import { sessionKeyStore } from "@/lib/key-store";

interface Vault {
  id: string;
  name: string;
  encryptedVaultKey: string;
  credentialCount: number;
  createdAt: string;
}

export default function DashboardPage() {
  const router = useRouter();
  const { createVaultKey, getEncryptionKey } = useEncryption();
  const [vaults, setVaults] = useState<Vault[]>([]);
  const [loading, setLoading] = useState(true);
  const [newVaultName, setNewVaultName] = useState("");
  const [creating, setCreating] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [error, setError] = useState("");

  const fetchVaults = useCallback(async () => {
    try {
      const response = await fetch("/api/vaults");
      const data = await response.json();

      if (!data.success) {
        if (response.status === 401) {
          router.push("/login");
          return;
        }
        setError(data.error);
        return;
      }

      setVaults(data.data);
    } catch (err) {
      console.error("Failed to fetch vaults:", err);
      setError("Failed to load vaults");
    } finally {
      setLoading(false);
    }
  }, [router]);

  useEffect(() => {
    // Without this tab's encryption key nothing can be decrypted
    let cancelled = false;
    getEncryptionKey().then((key) => {
      if (cancelled) return;
      if (!key) {
        router.push("/login");
        return;
      }
      fetchVaults();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchVaults, getEncryptionKey, router]);

  async function handleCreateVault(e: React.FormEvent) {
    e.preventDefault();
    if (!newVaultName.trim()) return;

    setCreating(true);
    setError("");

    try {
      const encryptedVaultKey = await createVaultKey();

      const response = await fetch("/api/vaults", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: newVaultName.trim(),
          encryptedVaultKey,
        }),
      });

      const data = await response.json();

      if (!data.success) {
        setError(data.error);
        return;
      }

      setVaults((prev) => [data.data, ...prev]);
      setNewVaultName("");
      setDialogOpen(false);
    } catch (err) {
      console.error("Failed to create vault:", err);
      setError("Failed to create vault");
    } finally {
      setCreating(false);
    }
  }

  async function handleDeleteVault(vaultId: string, vaultName: string) {
    if (!confirm(`Are you sure you want to delete "${vaultName}"? All credentials inside will be permanently deleted.`)) {
      return;
    }

    try {
      const response = await fetch(`/api/vaults/${vaultId}`, {
        method: "DELETE",
      });

      const data = await response.json();

      if (!data.success) {
        setError(data.error);
        return;
      }

      setVaults((prev) => prev.filter((v) => v.id !== vaultId));
    } catch (err) {
      console.error("Failed to delete vault:", err);
      setError("Failed to delete vault");
    }
  }

  async function handleLogout() {
    try {
      await sessionKeyStore.clear();
    } finally {
      // End the server session even if clearing local keys failed.
      await fetch("/api/auth/logout", { method: "POST" });
      router.push("/login");
    }
  }

  const filteredVaults = vaults.filter((v) =>
    v.name.toLowerCase().includes(searchQuery.toLowerCase())
  );

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <p className="text-gray-500">Loading vaults...</p>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Header */}
      <header className="border-b bg-white px-6 py-4">
        <div className="mx-auto flex max-w-5xl items-center justify-between">
          <h1 className="text-xl font-bold">Password Store</h1>
          <Button variant="outline" onClick={handleLogout}>
            Logout
          </Button>
        </div>
      </header>

      {/* Main content */}
      <main className="mx-auto max-w-5xl px-6 py-8">
        {error && (
          <div className="mb-4 rounded-md bg-red-50 border border-red-200 p-3">
            <p className="text-sm text-red-600">{error}</p>
          </div>
        )}

        {/* Search and Create */}
        <div className="mb-6 flex items-center gap-4">
          <Input
            aria-label="Search vaults"
            placeholder="Search vaults..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="max-w-sm"
          />
          <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
            <DialogTrigger asChild>
              <Button>Create Vault</Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Create New Vault</DialogTitle>
              </DialogHeader>
              <form onSubmit={handleCreateVault} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="vaultName">Vault Name</Label>
                  <Input
                    id="vaultName"
                    placeholder="e.g., Personal, Work"
                    value={newVaultName}
                    onChange={(e) => setNewVaultName(e.target.value)}
                    required
                  />
                </div>
                <Button type="submit" className="w-full" disabled={creating}>
                  {creating ? "Creating..." : "Create Vault"}
                </Button>
              </form>
            </DialogContent>
          </Dialog>
        </div>

        {/* Vault Grid */}
        {filteredVaults.length === 0 ? (
          <div className="text-center py-12">
            <p className="text-gray-500 mb-4">
              {vaults.length === 0
                ? "No vaults yet. Create your first vault to get started."
                : "No vaults match your search."}
            </p>
          </div>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {filteredVaults.map((vault) => (
              <Card
                key={vault.id}
                className="cursor-pointer transition-shadow hover:shadow-md"
              >
                <CardHeader
                  className="cursor-pointer"
                  onClick={() => router.push(`/vault/${vault.id}`)}
                >
                  <CardTitle className="text-lg">{vault.name}</CardTitle>
                  <CardDescription>
                    {vault.credentialCount}{" "}
                    {vault.credentialCount === 1 ? "credential" : "credentials"}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="flex justify-between items-center">
                    <span className="text-xs text-gray-500">
                      Created{" "}
                      {new Date(vault.createdAt).toLocaleDateString()}
                    </span>
                    <Button
                      variant="destructive"
                      size="sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleDeleteVault(vault.id, vault.name);
                      }}
                    >
                      Delete
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        )}
      </main>
    </div>
  );
}
