// Runs `prisma migrate deploy` during Vercel production builds.
//
// Preview deployments share the production database (the Neon integration
// sets one DATABASE_URL for Production and Preview), so a preview build must
// never change its schema. Only VERCEL_ENV=production migrates.
//
// Migrations use DATABASE_URL_UNPOOLED: Prisma Migrate needs a direct
// connection, and Neon's pooled URL goes through PgBouncer in transaction
// mode. The app itself keeps using the pooled DATABASE_URL at runtime.
//
// The connection string is passed through the environment only and is never
// printed. A failed migration fails the build, so the deployment never goes
// live against a schema it does not expect.
import { spawnSync } from "node:child_process";

if (process.env.VERCEL_ENV !== "production") {
  console.log(
    `Skipping prisma migrate deploy (VERCEL_ENV=${process.env.VERCEL_ENV ?? "unset"})`
  );
  process.exit(0);
}

const unpooledUrl = process.env.DATABASE_URL_UNPOOLED;
if (!unpooledUrl) {
  console.error(
    "DATABASE_URL_UNPOOLED is not set; refusing to build production without migrations"
  );
  process.exit(1);
}

const result = spawnSync("npx", ["--no-install", "prisma", "migrate", "deploy"], {
  stdio: "inherit",
  env: { ...process.env, DATABASE_URL: unpooledUrl },
  shell: process.platform === "win32",
});

if (result.error) {
  console.error(`Could not start prisma migrate deploy: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
