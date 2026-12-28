# auth-service

Security-hardened Authentication & Authorization microservice built with **TypeScript (strict), NestJS (Express), PostgreSQL 16, Prisma 6, Redis 7, `jose`, `openid-client`, `argon2`, Zod, Pino, and Jest (`@swc/jest`)**.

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
- **Swagger / OpenAPI UI:** `http://localhost:3000/docs`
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
| **Auth** (`/api/v1/auth`) | `GET /csrf-token`, `POST /register`, `POST /verify-email`, `POST /login`, `POST /refresh`, `POST /logout`, `POST /logout-all`, `POST /forgot-password`, `POST /reset-password` |
| **OIDC** (`/api/v1/auth/oidc`) | `GET /google`, `GET /google/callback`, `GET /accounts`, `DELETE /accounts/:provider` |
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
