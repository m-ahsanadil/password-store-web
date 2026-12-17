# Password Store Web

A password manager for the browser with end-to-end encryption. Credentials
are encrypted in the browser before they are sent anywhere; the server stores
only ciphertext and cannot read your passwords.

Built with Next.js (App Router), PostgreSQL via Prisma, `jose` for session
tokens and `bcryptjs` for server-side hashing.

## Security design

### Keys

| Step | Where | What |
| --- | --- | --- |
| 1 | Browser | `key_bytes = PBKDF2-SHA256(master password, salt, 600 000 iterations, 32 bytes)` |
| 2 | Browser | `encryption key = AES-256-GCM key from key_bytes`, **non-extractable** |
| 3 | Browser | `auth hash = PBKDF2-SHA256(key_bytes, salt, 600 000, 32 bytes)` |
| 4 | Server | stores `bcrypt(auth hash, cost 12)` |
| 5 | Browser | each vault has a random 256-bit vault key, encrypted with the encryption key |
| 6 | Browser | each credential field is encrypted with its vault key (AES-GCM, random 12-byte IV) |

The salt is random per account and is not secret. `key_bytes` exist only
inside one function call (`deriveMasterKeys` in `src/lib/crypto.ts`) and are
overwritten afterwards. AES-GCM also authenticates the data: a changed
ciphertext fails to decrypt instead of returning wrong data.

### What the server never sees

- the master password
- the encryption key or any vault key in readable form
- any credential field in plaintext (platform, username, password, URL,
  notes)

It does see: your email, the salt, a bcrypt hash of the auth hash, vault
names (not encrypted), encrypted blobs, and timestamps.

### Sessions and the key in the browser

- Login sets an `httpOnly`, `SameSite=Strict` cookie with a 24 h JWT (HS256,
  signed with `JWT_SECRET`). The app refuses to sign or verify tokens if
  `JWT_SECRET` is missing, shorter than 32 bytes, or a known placeholder.
- Every API request also checks that the account still exists and is
  active, so deactivating a user ends their sessions immediately.
- The encryption key is stored as a non-extractable `CryptoKey` in
  IndexedDB. Only a random handle is kept in `sessionStorage`, so:
  - reloading a tab keeps you signed in;
  - a new tab asks you to sign in again;
  - the key record expires after 24 h (like the cookie) and expired records
    are removed on the next sign-in;
  - logging out removes every stored key.

### Security headers

- **Content-Security-Policy** (set per request in `src/proxy.ts`): scripts
  run only with that request's random nonce (`'strict-dynamic'`, no
  `'unsafe-inline'`), so injected markup cannot execute code. Next.js adds
  the nonce to its own scripts, which requires every page to render per
  request (`dynamic = "force-dynamic"` in the root layout); the pages are
  small client shells, so the cost is negligible. Styles allow
  `'unsafe-inline'` because React and Radix UI render style attributes;
  injected CSS cannot run code. Also `object-src 'none'`,
  `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'none'`, and
  `upgrade-insecure-requests` in production.
- `next.config.ts` adds `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive
  `Permissions-Policy`, and in production
  `Strict-Transport-Security: max-age=63072000; includeSubDomains`. Serve
  production only over HTTPS.

### Threat model in plain words

Protected against:

- **A database leak.** An attacker gets ciphertext and bcrypt hashes. To
  read anything they must guess the master password, and each guess costs
  two PBKDF2 runs of 600 000 iterations plus bcrypt.
- **A curious or compromised server operator reading stored data.** The
  server holds no key that decrypts credentials.
- **Account discovery.** The salt endpoint returns a stable fake salt for
  unknown emails, and every failed login (unknown email, wrong password,
  locked account) returns the same response after the same bcrypt work.
- **Online password guessing.** After 5 failed attempts an account is
  paused for 15 minutes.
- **Reading another user's data by changing an id.** Every vault and
  credential route checks that the object belongs to the signed-in user.
- **Script in the page stealing the key.** Injected script cannot export the
  non-extractable key.

Not protected against:

- **A compromised server serving malicious JavaScript.** Like every web
  based end-to-end encrypted app, the code that handles your master
  password comes from the server. A malicious build could capture it.
- **Script injection while you are signed in.** Injected script cannot copy
  the key, but it can ask the browser to decrypt with it while the page is
  open.
- **Malware on your device**, a weak master password, or a forgotten master
  password (see "No account recovery" below).

### Known limitations

- **Targeted lockout.** Anyone who knows your email can pause sign-in for
  15 minutes with 5 wrong attempts. The response no longer reveals this,
  but it still happens. There is no per-IP rate limit in the app; on a
  serverless host an in-memory limiter would be unreliable, so use the
  platform's rate limiting (WAF or an edge rate limiter) in production.
- **Registration reveals existing emails.** Registering an email that is
  already taken returns "Email already registered" (a product decision).
- **Key on disk after closing the browser.** If you close the browser
  without logging out, the non-extractable key record stays in IndexedDB
  until your next visit after it expires. Log out on shared computers.
- **No account recovery.** A forgotten master password means the data is
  lost. Earlier versions showed a "recovery key" at registration, but
  nothing could use it: a recovery key only helps if every vault key is
  also encrypted with a key derived from it, and the data model has no
  place for that. Rather than keep a feature that looks like a safety net
  and is not, new accounts get no recovery key (the `recovery_key_*`
  columns are stored as empty strings) and the dead "Forgot password"
  link is gone. Existing accounts are unaffected; their old recovery
  hashes are simply unused. A real design would add a vault-key copy
  wrapped with a recovery-derived key (with its own random salt) and a
  re-wrap flow on password change.
- Vault names are stored in plaintext.
- Changing `JWT_SECRET` signs everyone out and changes the fake salts
  returned for unknown emails.
- The proxy (`src/proxy.ts`) only checks that a session cookie is present; each API
  route verifies the token itself.

## Setup

Requirements: Node.js 22.12+ or 24+, PostgreSQL.

```bash
npm ci
cp .env.example .env   # then replace every value
npx prisma generate
npx prisma migrate deploy   # applies prisma/migrations to the database
npm run dev
```

Schema changes: edit `prisma/schema.prisma`, then run
`npx prisma migrate dev --name <change>` against a development database and
commit the new folder under `prisma/migrations`. `0_init` is the baseline
that creates all tables. A database created earlier with `prisma db push`
already has these tables; mark the baseline as applied there once with
`npx prisma migrate resolve --applied 0_init` before the next
`migrate deploy`.

### Environment variables

| Name | Required | Example (fake) | Notes |
| --- | --- | --- | --- |
| `DATABASE_URL` | yes | `postgresql://username:password@localhost:5432/password_store_web` | Add `?sslmode=require` for hosted databases |
| `DATABASE_CA_CERT` | no | `-----BEGIN CERTIFICATE-----...` | PEM certificate of the CA that signed the database server certificate |
| `DATABASE_SSL_ALLOW_UNVERIFIED` | no | `true` | Local development only: skip certificate verification. Refused when `NODE_ENV=production` |
| `JWT_SECRET` | yes | `FAKE-replace-with-output-of-openssl-rand-base64-48` | At least 32 bytes of randomness, e.g. `openssl rand -base64 48`. Also keys the fake salts for unknown emails |

### Database TLS

With `sslmode=require`, `verify-ca` or `verify-full` in `DATABASE_URL`, the
connection uses TLS and **always verifies the server certificate**. Hosts
signed by a public CA need nothing else. If your provider uses its own CA
(many managed Postgres services publish a "CA certificate" download):

1. Download the CA certificate (PEM, starts with `-----BEGIN CERTIFICATE-----`).
2. Put its full content into `DATABASE_CA_CERT` (keep the line breaks; in a
   hosting dashboard paste it as a multi-line value).

Only for a local database with a self-signed certificate you may set
`DATABASE_SSL_ALLOW_UNVERIFIED=true`. The app refuses this in production,
because without verification anyone on the network path can impersonate
the database.

Never commit `.env`. The generated Prisma client (`src/generated/prisma`) is
ignored by git and created by `npx prisma generate`.

## Tests

```bash
npm test
```

The suite uses Vitest and runs fully offline: Prisma is replaced with
in-memory mocks and no database is contacted. It covers key derivation
compatibility with earlier versions, encryption round trips and tamper
detection, the key store, the password generator, JWT secret handling,
salt and login responses, lockout behaviour, input validation and
object-level authorization on every data route.

The IndexedDB storage code itself needs a real browser and is not covered by
the automated tests.
