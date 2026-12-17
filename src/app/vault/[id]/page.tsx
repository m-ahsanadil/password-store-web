"use client";

import { useEffect, useState, useCallback } from "react";
import { useRouter, useParams } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Card,
  CardContent,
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
import { PasswordGenerator } from "@/components/PasswordGenerator";
import { useEncryption } from "@/lib/use-encryption";

interface Credential {
  id: string;
  encryptedPlatformName: string;
  encryptedUsername: string;
  encryptedPassword: string;
  encryptedUrl: string;
  encryptedNotes: string;
}

interface DecryptedCredential {
  id: string;
  platformName: string;
  username: string;
  password: string;
  url: string;
  notes: string;
}

interface VaultInfo {
  id: string;
  name: string;
  encryptedVaultKey: string;
}

export default function VaultDetailPage() {
  const router = useRouter();
  const params = useParams();
  const vaultId = params.id as string;
  const { encryptWithVaultKey, decryptWithVaultKey, getEncryptionKey } =
    useEncryption();

  const [vault, setVault] = useState<VaultInfo | null>(null);
  const [credentials, setCredentials] = useState<DecryptedCredential[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [searchQuery, setSearchQuery] = useState("");

  // Add credential form state
  const [addDialogOpen, setAddDialogOpen] = useState(false);
  const [formPlatform, setFormPlatform] = useState("");
  const [formUsername, setFormUsername] = useState("");
  const [formPassword, setFormPassword] = useState("");
  const [formUrl, setFormUrl] = useState("");
  const [formNotes, setFormNotes] = useState("");
  const [saving, setSaving] = useState(false);

  // View credential state
  const [selectedCredential, setSelectedCredential] =
    useState<DecryptedCredential | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [copied, setCopied] = useState("");

  // Edit state
  const [editing, setEditing] = useState(false);
  const [editPlatform, setEditPlatform] = useState("");
  const [editUsername, setEditUsername] = useState("");
  const [editPassword, setEditPassword] = useState("");
  const [editUrl, setEditUrl] = useState("");
  const [editNotes, setEditNotes] = useState("");

  const fetchVaultData = useCallback(async () => {
    try {
      // Get vault info
      const vaultsRes = await fetch("/api/vaults");
      const vaultsData = await vaultsRes.json();

      if (!vaultsData.success) {
        router.push("/login");
        return;
      }

      const currentVault = vaultsData.data.find(
        (v: VaultInfo) => v.id === vaultId
      );
      if (!currentVault) {
        router.push("/dashboard");
        return;
      }
      setVault(currentVault);

      // Get credentials
      const credsRes = await fetch(`/api/vaults/${vaultId}/credentials`);
      const credsData = await credsRes.json();

      if (!credsData.success) {
        setError(credsData.error);
        return;
      }

      // Decrypt all credentials
      const decrypted: DecryptedCredential[] = [];
      for (const cred of credsData.data) {
        try {
          const platformName = await decryptWithVaultKey(
            cred.encryptedPlatformName,
            currentVault.encryptedVaultKey
          );
          const username = await decryptWithVaultKey(
            cred.encryptedUsername,
            currentVault.encryptedVaultKey
          );
          const password = await decryptWithVaultKey(
            cred.encryptedPassword,
            currentVault.encryptedVaultKey
          );
          const url = cred.encryptedUrl
            ? await decryptWithVaultKey(
                cred.encryptedUrl,
                currentVault.encryptedVaultKey
              )
            : "";
          const notes = cred.encryptedNotes
            ? await decryptWithVaultKey(
                cred.encryptedNotes,
                currentVault.encryptedVaultKey
              )
            : "";

          decrypted.push({
            id: cred.id,
            platformName,
            username,
            password,
            url,
            notes,
          });
        } catch (decryptErr) {
          console.error("Failed to decrypt credential:", decryptErr);
        }
      }

      setCredentials(decrypted);
    } catch (err) {
      console.error("Failed to load vault:", err);
      setError("Failed to load vault data");
    } finally {
      setLoading(false);
    }
  }, [vaultId, router, decryptWithVaultKey]);

  useEffect(() => {
    // Without this tab's encryption key nothing can be decrypted
    let cancelled = false;
    getEncryptionKey().then((key) => {
      if (cancelled) return;
      if (!key) {
        router.push("/login");
        return;
      }
      fetchVaultData();
    });
    return () => {
      cancelled = true;
    };
  }, [fetchVaultData, getEncryptionKey, router]);

  async function handleAddCredential(e: React.FormEvent) {
    e.preventDefault();
    if (!vault || !formPlatform || !formUsername || !formPassword) return;

    setSaving(true);
    setError("");

    try {
      const encryptedPlatformName = await encryptWithVaultKey(
        formPlatform,
        vault.encryptedVaultKey
      );
      const encryptedUsername = await encryptWithVaultKey(
        formUsername,
        vault.encryptedVaultKey
      );
      const encryptedPassword = await encryptWithVaultKey(
        formPassword,
        vault.encryptedVaultKey
      );
      const encryptedUrl = formUrl
        ? await encryptWithVaultKey(formUrl, vault.encryptedVaultKey)
        : "";
      const encryptedNotes = formNotes
        ? await encryptWithVaultKey(formNotes, vault.encryptedVaultKey)
        : "";

      const response = await fetch(`/api/vaults/${vaultId}/credentials`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          encryptedPlatformName,
          encryptedUsername,
          encryptedPassword,
          encryptedUrl,
          encryptedNotes,
        }),
      });

      const data = await response.json();

      if (!data.success) {
        setError(data.error);
        return;
      }

      setCredentials((prev) => [
        {
          id: data.data.id,
          platformName: formPlatform,
          username: formUsername,
          password: formPassword,
          url: formUrl,
          notes: formNotes,
        },
        ...prev,
      ]);

      // Reset form
      setFormPlatform("");
      setFormUsername("");
      setFormPassword("");
      setFormUrl("");
      setFormNotes("");
      setAddDialogOpen(false);
    } catch (err) {
      console.error("Failed to add credential:", err);
      setError("Failed to add credential");
    } finally {
      setSaving(false);
    }
  }

  async function handleUpdateCredential() {
    if (!vault || !selectedCredential) return;

    setSaving(true);
    setError("");

    try {
      const encryptedPlatformName = await encryptWithVaultKey(
        editPlatform,
        vault.encryptedVaultKey
      );
      const encryptedUsername = await encryptWithVaultKey(
        editUsername,
        vault.encryptedVaultKey
      );
      const encryptedPassword = await encryptWithVaultKey(
        editPassword,
        vault.encryptedVaultKey
      );
      const encryptedUrl = editUrl
        ? await encryptWithVaultKey(editUrl, vault.encryptedVaultKey)
        : "";
      const encryptedNotes = editNotes
        ? await encryptWithVaultKey(editNotes, vault.encryptedVaultKey)
        : "";

      const response = await fetch(
        `/api/credentials/${selectedCredential.id}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            encryptedPlatformName,
            encryptedUsername,
            encryptedPassword,
            encryptedUrl,
            encryptedNotes,
          }),
        }
      );

      const data = await response.json();

      if (!data.success) {
        setError(data.error);
        return;
      }

      const updated = {
        ...selectedCredential,
        platformName: editPlatform,
        username: editUsername,
        password: editPassword,
        url: editUrl,
        notes: editNotes,
      };

      setCredentials((prev) =>
        prev.map((c) => (c.id === selectedCredential.id ? updated : c))
      );
      setSelectedCredential(updated);
      setEditing(false);
    } catch (err) {
      console.error("Failed to update credential:", err);
      setError("Failed to update credential");
    } finally {
      setSaving(false);
    }
  }

  async function handleDeleteCredential(credId: string) {
    if (!confirm("Are you sure you want to delete this credential?")) return;

    try {
      const response = await fetch(`/api/credentials/${credId}`, {
        method: "DELETE",
      });

      const data = await response.json();

      if (!data.success) {
        setError(data.error);
        return;
      }

      setCredentials((prev) => prev.filter((c) => c.id !== credId));
      setSelectedCredential(null);
    } catch (err) {
      console.error("Failed to delete credential:", err);
      setError("Failed to delete credential");
    }
  }

  function handleCopy(text: string, field: string) {
    navigator.clipboard.writeText(text);
    setCopied(field);
    setTimeout(() => setCopied(""), 2000);
  }

  function openEditMode() {
    if (!selectedCredential) return;
    setEditPlatform(selectedCredential.platformName);
    setEditUsername(selectedCredential.username);
    setEditPassword(selectedCredential.password);
    setEditUrl(selectedCredential.url);
    setEditNotes(selectedCredential.notes);
    setEditing(true);
  }

  const filteredCredentials = credentials.filter(
    (c) =>
      c.platformName.toLowerCase().includes(searchQuery.toLowerCase()) ||
      c.username.toLowerCase().includes(searchQuery.toLowerCase())
  );

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <p className="text-gray-500">Decrypting vault...</p>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Header */}
      <header className="border-b bg-white px-6 py-4">
        <div className="mx-auto flex max-w-5xl items-center justify-between">
          <div className="flex items-center gap-4">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => router.push("/dashboard")}
            >
              &larr; Back
            </Button>
            <h1 className="text-xl font-bold">{vault?.name}</h1>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-6 py-8">
        {error && (
          <div className="mb-4 rounded-md bg-red-50 border border-red-200 p-3">
            <p className="text-sm text-red-600">{error}</p>
          </div>
        )}

        {/* Search and Add */}
        <div className="mb-6 flex items-center gap-4">
          <Input
            placeholder="Search credentials..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="max-w-sm"
          />
          <Dialog open={addDialogOpen} onOpenChange={setAddDialogOpen}>
            <DialogTrigger asChild>
              <Button>Add Credential</Button>
            </DialogTrigger>
            <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
              <DialogHeader>
                <DialogTitle>Add Credential</DialogTitle>
              </DialogHeader>
              <form onSubmit={handleAddCredential} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="platform">Platform Name *</Label>
                  <Input
                    id="platform"
                    placeholder="e.g., Gmail, Netflix"
                    value={formPlatform}
                    onChange={(e) => setFormPlatform(e.target.value)}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="username">Username / Email *</Label>
                  <Input
                    id="username"
                    placeholder="your@email.com"
                    value={formUsername}
                    onChange={(e) => setFormUsername(e.target.value)}
                    required
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="credPassword">Password *</Label>
                  <Input
                    id="credPassword"
                    type="text"
                    placeholder="Enter or generate a password"
                    value={formPassword}
                    onChange={(e) => setFormPassword(e.target.value)}
                    required
                  />
                </div>
                <PasswordGenerator
                  onSelect={(pw) => setFormPassword(pw)}
                />
                <div className="space-y-2">
                  <Label htmlFor="url">URL (optional)</Label>
                  <Input
                    id="url"
                    placeholder="https://example.com"
                    value={formUrl}
                    onChange={(e) => setFormUrl(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="notes">Notes (optional)</Label>
                  <textarea
                    id="notes"
                    className="w-full rounded-md border px-3 py-2 text-sm"
                    rows={3}
                    placeholder="Any additional notes..."
                    value={formNotes}
                    onChange={(e) => setFormNotes(e.target.value)}
                  />
                </div>
                <Button type="submit" className="w-full" disabled={saving}>
                  {saving ? "Encrypting & Saving..." : "Save Credential"}
                </Button>
              </form>
            </DialogContent>
          </Dialog>
        </div>

        <div className="flex gap-6">
          {/* Credential List */}
          <div className="w-full max-w-sm space-y-2">
            {filteredCredentials.length === 0 ? (
              <p className="text-center py-8 text-gray-500">
                {credentials.length === 0
                  ? "No credentials yet. Add your first one."
                  : "No results match your search."}
              </p>
            ) : (
              filteredCredentials.map((cred) => (
                <Card
                  key={cred.id}
                  className={`cursor-pointer transition-shadow hover:shadow-md ${
                    selectedCredential?.id === cred.id
                      ? "ring-2 ring-blue-500"
                      : ""
                  }`}
                  onClick={() => {
                    setSelectedCredential(cred);
                    setShowPassword(false);
                    setEditing(false);
                  }}
                >
                  <CardHeader className="p-4">
                    <CardTitle className="text-sm font-medium">
                      {cred.platformName}
                    </CardTitle>
                    <p className="text-xs text-gray-500">{cred.username}</p>
                  </CardHeader>
                </Card>
              ))
            )}
          </div>

          {/* Credential Detail */}
          {selectedCredential && (
            <Card className="flex-1">
              <CardHeader>
                <CardTitle>
                  {editing ? "Edit Credential" : selectedCredential.platformName}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-4">
                {editing ? (
                  <>
                    <div className="space-y-2">
                      <Label>Platform Name</Label>
                      <Input
                        value={editPlatform}
                        onChange={(e) => setEditPlatform(e.target.value)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>Username</Label>
                      <Input
                        value={editUsername}
                        onChange={(e) => setEditUsername(e.target.value)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>Password</Label>
                      <Input
                        value={editPassword}
                        onChange={(e) => setEditPassword(e.target.value)}
                      />
                    </div>
                    <PasswordGenerator
                      onSelect={(pw) => setEditPassword(pw)}
                    />
                    <div className="space-y-2">
                      <Label>URL</Label>
                      <Input
                        value={editUrl}
                        onChange={(e) => setEditUrl(e.target.value)}
                      />
                    </div>
                    <div className="space-y-2">
                      <Label>Notes</Label>
                      <textarea
                        className="w-full rounded-md border px-3 py-2 text-sm"
                        rows={3}
                        value={editNotes}
                        onChange={(e) => setEditNotes(e.target.value)}
                      />
                    </div>
                    <div className="flex gap-2">
                      <Button
                        onClick={handleUpdateCredential}
                        disabled={saving}
                      >
                        {saving ? "Saving..." : "Save Changes"}
                      </Button>
                      <Button
                        variant="outline"
                        onClick={() => setEditing(false)}
                      >
                        Cancel
                      </Button>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="space-y-1">
                      <Label className="text-xs text-gray-500">Username</Label>
                      <div className="flex items-center gap-2">
                        <p className="text-sm font-mono">
                          {selectedCredential.username}
                        </p>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() =>
                            handleCopy(selectedCredential.username, "username")
                          }
                        >
                          {copied === "username" ? "Copied!" : "Copy"}
                        </Button>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <Label className="text-xs text-gray-500">Password</Label>
                      <div className="flex items-center gap-2">
                        <p className="text-sm font-mono">
                          {showPassword
                            ? selectedCredential.password
                            : "••••••••••••"}
                        </p>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setShowPassword(!showPassword)}
                        >
                          {showPassword ? "Hide" : "Show"}
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() =>
                            handleCopy(selectedCredential.password, "password")
                          }
                        >
                          {copied === "password" ? "Copied!" : "Copy"}
                        </Button>
                      </div>
                    </div>

                    {selectedCredential.url && (
                      <div className="space-y-1">
                        <Label className="text-xs text-gray-500">URL</Label>
                        <p className="text-sm">{selectedCredential.url}</p>
                      </div>
                    )}

                    {selectedCredential.notes && (
                      <div className="space-y-1">
                        <Label className="text-xs text-gray-500">Notes</Label>
                        <p className="text-sm whitespace-pre-wrap">
                          {selectedCredential.notes}
                        </p>
                      </div>
                    )}

                    <div className="flex gap-2 pt-4 border-t">
                      <Button variant="outline" size="sm" onClick={openEditMode}>
                        Edit
                      </Button>
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={() =>
                          handleDeleteCredential(selectedCredential.id)
                        }
                      >
                        Delete
                      </Button>
                    </div>
                  </>
                )}
              </CardContent>
            </Card>
          )}
        </div>
      </main>
    </div>
  );
}
