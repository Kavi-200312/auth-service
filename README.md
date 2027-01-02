# auth-service

This NestJS API handles sign-in, email verification, sessions and access control. PostgreSQL stores accounts and sessions. Redis supports rate limits, revocation and permission checks.

**Start here** · [Run locally](#quickstart-local-docker-compose) · [Try your first session](#your-first-session-in-scalar) · [Fix a failed request](#when-a-request-fails) · [Endpoint index](#api-endpoints-summary)

Already registered and seeing `emailVerified: false`? Start at **step 2**. Signing in alone does not verify an email address.

## Your first session in Scalar

Open [Scalar](http://localhost:3000/docs) and [Mailpit](http://localhost:8025) in the same browser. Check [readiness](http://localhost:3000/health/ready) if the API is unavailable. Routes below use the `/api/v1` prefix. Select a route, open **Test Request**, edit the JSON body or headers, then press **Send**.

![Registration and sign-in](./src/flows/session.svg)

1. **Create a test account.** Send `POST /auth/register` with the example below. Use a unique email for each test. A `201` returns a user ID. Registration does not start a session.

   ```json
   { "displayName": "Sam", "email": "sam@example.com", "password": "LocalDemo-782!" }
   ```

2. **Find the email.** With `MAIL_PROVIDER=mailpit`, look in Mailpit even if you entered a Gmail address. For a missing or expired link, send `POST /auth/resend-verification` with `{"email":"sam@example.com"}`. A `202` is intentionally generic. Only active, unverified accounts qualify. Resend allows 3 attempts per IP and email pair and 10 per IP in 15 minutes.
3. **Verify.** Open the message and copy just the value after `?token=` from the link address. Send `POST /auth/verify-email` with `{"token":"PASTE_VERIFICATION_TOKEN"}`. Expect `{"verified":true}`. You can do this even when the link opens a 404 because no frontend handles it. Each link works once for 24 hours.
4. **Sign in.** Send `POST /auth/login` with `{"email":"sam@example.com","password":"LocalDemo-782!"}`. Save the response's `csrfToken` for the next write. Chrome stores the session cookies automatically.
5. **Check your identity.** Send `GET /users/me` without a body. Check `emailVerified`, `roles` and `effectivePermissions`. Then call `GET /sessions` and find `isCurrent: true`.
6. **Renew once.** In `POST /auth/refresh`, add the **Headers** entry `X-CSRF-Token` with the latest `csrfToken` value. Leave the body empty. Replace the header value with the new token from this response before the next write.
7. **Sign out.** Send `POST /auth/logout` with the updated header and no body. Expect `204` with an empty response. Verify that `GET /users/me` now returns `401` in this browser session.

### Which token goes where?

| Value | Where to find it | How to use it |
| --- | --- | --- |
| Verification token | Verification email | JSON field `token` on verify-email |
| Password reset token | Reset email | JSON field `token` on reset-password within 1 hour |
| `csrfToken` | Login, refresh or `GET /auth/csrf-token` response | Copy the latest value to `X-CSRF-Token` for protected cookie writes |
| `access_token` | HttpOnly cookie, 15 minutes | Browser sends it on protected requests |
| `refresh_token` | HttpOnly cookie, 7 days, path `/api/v1/auth` | Browser sends it on refresh. Never paste it into JSON |

Scalar may show **No cookies**. In Chrome, open **Network → refresh → Cookies** to check the cookies sent and received. Keep the same hostname throughout. With bearer authentication alone and no auth cookies, protected writes skip the double-submit check. Refresh still needs a refresh cookie.

### What happens when a session expires?

![Renew an expired session](./src/flows/refresh.svg)

Run only one refresh at a time across tabs. Reusing a consumed refresh token revokes that session. To close another device, use its ID from `GET /sessions` with `DELETE /sessions/{sessionId}`. Use `POST /auth/logout-all` to close every session.

### Password recovery and provider sign-in

![Password recovery and provider sign-in](./src/flows/recovery.svg)

- **Forgot password** — Send your email, then submit `{"token":"PASTE_RESET_TOKEN","newPassword":"LocalDemo-934!"}`. Reset revokes all sessions. If already signed in and you know your password, use `POST /users/me/password` with `currentPassword` and `newPassword` to keep the current session.
- **Provider sign-in** — Open `/api/v1/auth/oidc/{provider}` with a configured provider in a browser tab. Let the provider supply the callback parameters. Check `GET /auth/oidc/accounts` after sign-in.

### How permissions work

![How roles and scopes control access](./src/flows/permissions.svg)

Start with `GET /users/me`. A user with `users:read` scoped to `own` sees only their own record in `GET /users`. Administrators with `roles:manage` can inspect scopes, roles and teams, then test a permission using `POST /rbac/evaluate` with `userId`, `permissionCode` and an optional `targetUserId`. The role, grant and membership PUT routes replace entire sets. Review the full list before sending. Security events are available through `GET /audit-logs` with `audit:read`.

### When a request fails

| Result | Next step |
| --- | --- |
| 400 invalid token | Request a fresh email for the right flow. Copy only the token value. |
| 401 on a protected read | Refresh once. If refresh returns 401, sign in again. |
| 403 `ERR_CSRF_INVALID` | Check `CORS_ALLOWED_ORIGINS`, call `GET /auth/csrf-token`, and replace the header. |
| 403 `ERR_FORBIDDEN` | Inspect your permissions and scope in `GET /users/me`. |
| 409 on registration | Try signing in, resending verification or recovering the existing account. |
| 429 | Wait for the number of seconds in `Retry-After`. |
| 503 | Check readiness, PostgreSQL and Redis before retrying. |

## Architecture

```text
Browser / Mobile / Downstream Microservice
   │
   │ HTTPS (HttpOnly cookies or Authorization: Bearer <RS256 JWT>)
   ▼
┌────────────────────────────────────────────────────────────────────┐
│ NestJS Express API (auth-service)                                  │
│                                                                    │
│  Helmet -> Strict CORS -> cookie-parser -> Pino (RequestId/Redact) │
│    -> RateLimitGuard (Atomic Redis Lua sliding window)             │
│    -> CsrfGuard (Origin/Referer allowlist + timingSafeEqual)       │
│    -> JwtAuthGuard (RS256 via jose + Redis sid/user denylist)      │
│    -> PermissionGuard (EffectivePermissionMap + ScopeEvaluators)   │
│    -> Zod ValidationPipe (nestjs-zod)                              │
│                                                                    │
│  Modules: auth | oidc | sessions | users | rbac | audit | health   │
└───────┬─────────────────┬──────────────────┬───────────────────────┘
        │                 │                  │
        ▼                 ▼                  ▼
  PostgreSQL 16        Redis 7          External Integrations
  (Prisma 6 ORM)       (ephemeral TTL)  ├── MailerPort
  - users              - rl:*           │   ├── Mailpit SMTP (dev)
  - oauth_accounts     - oidc:state:*   │   ├── Resend API (prod)
  - sessions           - revoked:sid:*  │   └── InMemory (Jest)
  - refresh_tokens     - revoked:user:* └── Google OIDC Discovery
  - roles/permissions  - rbac:effective:*   & JWKS (openid-client)
  - scopes / teams
  - verification_tokens
  - audit_logs
```

## Key Security & Engineering Features

- **RS256 JWT + Zero-Downtime Key Rotation:** `jose` pinned strictly to `RS256` with `kid`, `iss`, `aud`, `exp`, and optional `JWT_PREVIOUS_PUBLIC_KEY_PEM` published at `GET /.well-known/jwks.json`.
- **Argon2id Passwords:** `memoryCost: 65536`, `timeCost: 3`, `parallelism: 1` plus dummy verify on unknown/passwordless accounts to prevent timing enumeration.
- **Atomic Refresh Rotation & Reuse Detection:** Opaque 32-byte tokens stored SHA-256 hashed; single-row `SELECT ... FOR UPDATE` on `refresh_tokens`; replay revokes the entire `session_id` token chain inside the DB transaction, then sets Redis `revoked:sid:<sid>` strictly post-commit and returns `401 ERR_TOKEN_REUSE_DETECTED`.
- **Google OIDC (PKCE + `state` + `nonce`):** Atomic single-use Redis `GETDEL`, `timingSafeEqual` `oidc_txn` cookie binding, and safe account linking requiring `email_verified === true` (returns `409 ERR_OIDC_EMAIL_UNVERIFIED` on conflict).
- **Dynamic Scoped RBAC:** Normalized 13-table schema (`scopes`, `roles`, `permissions`, `role_permissions(effect, scope_id)`, `teams`, `team_members`) with pure rank-based `PermissionResolver` (explicit `deny` beats all `allow`s; widest `allow` rank wins) and pluggable `ScopeEvaluatorRegistry` (`own`, `team`, `all`, plus external custom scopes).
- **Redis Lua Sliding-Window Rate Limiter:** Atomic ZSET script (`EVALSHA` with `NOSCRIPT` `EVAL` fallback), dual-key IP + `ip:sha256(normalizedEmail)` tiers, standard `X-RateLimit-*` + `Retry-After` headers, fail-closed `503` on Redis outage.
- **CSRF Defense:** Origin/Referer allowlist checked even on `@SkipCsrf()` routes; `crypto.timingSafeEqual` double-submit token required for cookie-authenticated mutations; bypassed only for pure `Authorization: Bearer` requests with no auth cookies.
- **Observability & Audit Trail:** `nestjs-pino` redacts auth headers, cookies, passwords, tokens, and secrets; keyset-paginated `audit_logs` strips sensitive keys recursively and never fails an already-committed auth response.

## Quickstart (Local Docker Compose)

```bash
# 1. Start PostgreSQL 16, Redis 7, and Mailpit
docker compose up -d

# 2. Configure environment
cp .env.example .env
# Generate an RSA-2048 keypair and set JWT_PRIVATE_KEY_PEM / JWT_PUBLIC_KEY_PEM in .env:
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem

# 3. Install deps, apply migrations, and seed dynamic scopes/roles/permissions
npm ci
npx prisma migrate deploy
npx prisma db seed

# 4. Run in watch mode
npm run start:dev
```

- **API Base URL:** `http://localhost:3000/api/v1`
- **Scalar API Reference** (schema generated by `@nestjs/swagger`) `http://localhost:3000/docs` (loads Scalar from jsDelivr and OpenAPI from `/docs-json`)
- **JWKS Discovery:** `http://localhost:3000/.well-known/jwks.json`
- **Health Probes:** `http://localhost:3000/health/live` · `http://localhost:3000/health/ready`
- **Mailpit Web UI (dev emails):** `http://localhost:8025`
- **Interactive Demo Harness:** `public/demo.html` (served at `/demo.html` when static hosting is enabled)

## Environment Variables (`src/config/env.schema.ts`)

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `NODE_ENV` | No | `development` | `development` \| `production` \| `test` |
| `PORT` | No | `3000` | HTTP server port (`1..65535`) |
| `LOG_LEVEL` | No | `info` | Pino level (`fatal`..`trace` \| `silent`) |
| `DATABASE_URL` | **Yes** | — | PostgreSQL URL (`postgresql://` or `postgres://`) |
| `REDIS_URL` | **Yes** | — | Redis URL (`redis://` or `rediss://`) |
| `CORS_ALLOWED_ORIGINS` | No | `http://localhost:3000` | Comma-separated origin allowlist (CORS + CSRF) |
| `APP_BASE_URL` | No | `http://localhost:3000` | Base URL for verification/reset links |
| `JWT_KEY_ID` | **Yes** | — | Active signing key `kid` |
| `JWT_PRIVATE_KEY_PEM` | **Yes** | — | RSA private key PEM (`\n`-escaped supported) |
| `JWT_PUBLIC_KEY_PEM` | **Yes** | — | RSA public key PEM |
| `JWT_PREVIOUS_KEY_ID` | No | — | Previous `kid` (must pair with `JWT_PREVIOUS_PUBLIC_KEY_PEM`) |
| `JWT_PREVIOUS_PUBLIC_KEY_PEM` | No | — | Previous RSA public key for rotation window |
| `JWT_ISSUER` | No | `http://localhost:3000` | JWT `iss` claim |
| `JWT_AUDIENCE` | No | `auth-service-clients` | JWT `aud` claim |
| `MAIL_PROVIDER` | No | `mailpit` | `mailpit` \| `resend` \| `memory` |
| `MAIL_FROM` | No | `no-reply@auth.local` | Sender address |
| `SMTP_HOST` / `SMTP_PORT` | No | `localhost` / `1025` | Mailpit SMTP endpoint |
| `RESEND_API_KEY` | If `resend` | — | Resend API key |
| `GOOGLE_CLIENT_ID` | No | — | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | No | — | Google OAuth client secret |
| `GOOGLE_REDIRECT_URI` | No | — | Callback URL (`/api/v1/auth/oidc/google/callback`) |
| `OIDC_SUCCESS_REDIRECT_URL` | No | — | Post-login redirect URL |

## API Endpoints Summary

| Group | Endpoints |
| :--- | :--- |
| **Root** | `GET /health/live`, `GET /health/ready`, `GET /.well-known/jwks.json` |
| **Auth** (`/api/v1/auth`) | `GET /csrf-token`, `POST /register`, `POST /resend-verification`, `POST /verify-email`, `POST /login`, `POST /refresh`, `POST /logout`, `POST /logout-all`, `POST /forgot-password`, `POST /reset-password` |
| **OIDC** (`/api/v1/auth/oidc`) | `GET /providers`, `GET /:provider`, `GET /:provider/callback`, `GET /accounts`, `DELETE /accounts/:provider` |
| **Sessions** (`/api/v1/sessions`) | `GET /` (`sessions:read`), `DELETE /:sessionId` (`sessions:revoke`) |
| **Users** (`/api/v1/users`) | `GET /me`, `PATCH /me`, `POST /me/password`, `GET /` (`users:read`), `PATCH /:id/status` (`users:write`) |
| **RBAC** (`/api/v1/rbac`) | `GET/POST /scopes`, `GET/POST /roles`, `PUT /roles/:id/permissions`, `PUT /users/:id/roles`, `GET/POST /teams`, `PUT /teams/:id/members`, `POST /evaluate` (all `roles:manage`) |
| **Audit** (`/api/v1/audit-logs`) | `GET /` (`audit:read`, keyset-paginated, `limit <= 100`) |

Full contracts, error codes, cookies, and rate-limit tiers: [docs/05-api-contracts.md](./docs/05-api-contracts.md).

## Testing & Verification Status

```bash
npx prisma validate
npx prisma generate
npm run typecheck
npm run build
npm test
```

- **Unit & Security Tests (no Docker required):** Run cleanly against mocked/in-memory stores via Jest + `@swc/jest`.
- **Live Docker Verification:** `docker compose up -d`, `prisma migrate deploy`, `prisma db seed`, live PostgreSQL/Redis e2e tests, and `docker build` require a running Docker Desktop daemon (pending in environments where Docker is stopped).

## Documentation

- [Documentation Index](./docs/README.md)
- [Architecture & Security Model](./docs/03-architecture-and-security.md)
- [Database Schema (PostgreSQL 16)](./docs/04-database-schema.sql)
- [API Contracts](./docs/05-api-contracts.md)
- [Feature Reference (Living Engineering Guide)](./docs/feature-reference.md)
- [Implementation Progress](./docs/plans/progress.md)
