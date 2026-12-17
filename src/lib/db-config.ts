import type { PoolConfig } from "pg";

// sslmode values that mean "use TLS" (libpq names).
const TLS_MODES = new Set(["require", "verify-ca", "verify-full"]);

type DbEnv = {
  NODE_ENV?: string;
  DATABASE_CA_CERT?: string;
  DATABASE_SSL_ALLOW_UNVERIFIED?: string;
};

/**
 * Build the pg pool settings from DATABASE_URL.
 *
 * TLS (sslmode=require|verify-ca|verify-full) always verifies the server
 * certificate. Hosts whose certificate is not signed by a public CA can
 * supply theirs in DATABASE_CA_CERT (PEM). DATABASE_SSL_ALLOW_UNVERIFIED=true
 * turns verification off for local development only and is refused in
 * production. Errors never contain the connection string.
 */
export function buildPoolConfig(
  databaseUrl: string | undefined,
  env: DbEnv
): PoolConfig {
  if (!databaseUrl) {
    throw new Error("DATABASE_URL is not set");
  }

  let url: URL;
  try {
    url = new URL(databaseUrl);
  } catch {
    throw new Error("DATABASE_URL is not a valid URL");
  }

  const config: PoolConfig = {
    host: url.hostname,
    port: parseInt(url.port, 10),
    user: url.username,
    password: decodeURIComponent(url.password),
    database: url.pathname.slice(1),
  };

  if (!TLS_MODES.has(url.searchParams.get("sslmode") ?? "")) {
    return config;
  }

  const allowUnverified = env.DATABASE_SSL_ALLOW_UNVERIFIED === "true";
  if (allowUnverified && env.NODE_ENV === "production") {
    throw new Error(
      "DATABASE_SSL_ALLOW_UNVERIFIED is not allowed in production; set DATABASE_CA_CERT instead"
    );
  }

  config.ssl = allowUnverified
    ? { rejectUnauthorized: false }
    : {
        rejectUnauthorized: true,
        ...(env.DATABASE_CA_CERT && { ca: env.DATABASE_CA_CERT }),
      };
  return config;
}
