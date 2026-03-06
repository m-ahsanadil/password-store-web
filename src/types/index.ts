/**
 * Shared TypeScript types
 */

export interface User {
  id: string;
  email: string;
  createdAt: Date;
  updatedAt: Date;
  lastLoginAt: Date | null;
}

export interface Vault {
  id: string;
  userId: string;
  name: string;
  encryptedVaultKey: string;
  createdAt: Date;
  updatedAt: Date;
  credentialCount?: number;
}

export interface Credential {
  id: string;
  vaultId: string;
  encryptedPlatformName: string;
  encryptedUsername: string;
  encryptedPassword: string;
  encryptedUrl: string;
  encryptedNotes: string;
  createdAt: Date;
  updatedAt: Date;
  lastUsedAt: Date | null;
}

export interface DecryptedCredential {
  id: string;
  vaultId: string;
  platformName: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  createdAt: Date;
  updatedAt: Date;
  lastUsedAt: Date | null;
}

export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: string;
}
