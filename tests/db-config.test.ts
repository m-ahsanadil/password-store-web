import { describe, expect, it } from "vitest";
import { buildPoolConfig } from "@/lib/db-config";

// FAKE connection strings and certificate for tests only.
const URL_TLS =
  "postgresql://fake_user:fake%40pass@db.example.test:6543/fake_db?sslmode=require";
const URL_PLAIN = "postgresql://fake_user:fake@localhost:5432/fake_db";
const FAKE_CA = "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----";

describe("buildPoolConfig", () => {
  it("parses the connection string", () => {
    expect(buildPoolConfig(URL_PLAIN, {})).toEqual({
      host: "localhost",
      port: 5432,
      user: "fake_user",
      password: "fake",
      database: "fake_db",
    });
  });

  it("verifies the server certificate when TLS is required", () => {
    const config = buildPoolConfig(URL_TLS, {});
    expect(config.password).toBe("fake@pass");
    expect(config.ssl).toEqual({ rejectUnauthorized: true });
  });

  it.each(["verify-ca", "verify-full"])("treats sslmode=%s as TLS", (mode) => {
    const config = buildPoolConfig(`${URL_PLAIN}?sslmode=${mode}`, {});
    expect(config.ssl).toEqual({ rejectUnauthorized: true });
  });

  it("uses a CA certificate from DATABASE_CA_CERT", () => {
    const config = buildPoolConfig(URL_TLS, { DATABASE_CA_CERT: FAKE_CA });
    expect(config.ssl).toEqual({ rejectUnauthorized: true, ca: FAKE_CA });
  });

  it("allows unverified TLS only with the explicit dev opt-out", () => {
    const config = buildPoolConfig(URL_TLS, {
      NODE_ENV: "development",
      DATABASE_SSL_ALLOW_UNVERIFIED: "true",
    });
    expect(config.ssl).toEqual({ rejectUnauthorized: false });
  });

  it.each(["1", "yes", "TRUE", ""])(
    "ignores opt-out value %j",
    (value) => {
      const config = buildPoolConfig(URL_TLS, {
        NODE_ENV: "development",
        DATABASE_SSL_ALLOW_UNVERIFIED: value,
      });
      expect(config.ssl).toEqual({ rejectUnauthorized: true });
    }
  );

  it("refuses the opt-out in production", () => {
    expect(() =>
      buildPoolConfig(URL_TLS, {
        NODE_ENV: "production",
        DATABASE_SSL_ALLOW_UNVERIFIED: "true",
      })
    ).toThrow(/not allowed in production/);
  });

  it("fails with a clear error when DATABASE_URL is missing", () => {
    expect(() => buildPoolConfig(undefined, {})).toThrow(/DATABASE_URL/);
  });

  it("does not put the connection string in errors", () => {
    expect(() => buildPoolConfig("not a url fake%40pass", {})).toThrow(
      /DATABASE_URL is not a valid URL/
    );
    expect(() => buildPoolConfig("not a url fake-secret", {})).not.toThrow(
      /fake-secret/
    );
  });
});
