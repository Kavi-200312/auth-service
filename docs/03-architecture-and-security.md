# 03 — Architecture & Security Model

## Project Directory Layout

```text
auth-service/
├── docker-compose.yml              # postgres:16-alpine, redis:7-alpine, axllent/mailpit
├── Dockerfile                      # Multi-stage production build
├── prisma/
│   ├── schema.prisma               # Mirror of docs/04-database-schema.sql
│   ├── migrations/
│   └── seed.ts                     # Idempotent system roles, permissions, optional dev admin
├── public/
│   └── demo.html                   # Phase 6 minimal Google OAuth & cookie test harness
├── src/
│   ├── main.ts                     # Express bootstrap, Helmet, CORS, cookies, Swagger, shutdown hooks
│   ├── app.module.ts               # Root module wiring global guards, filters, config, Pino
│   ├── config/
│   │   ├── env.schema.ts           # Zod validation schema for all env vars
│   │   └── config.service.ts       # Typed config accessor
│   ├── common/
│   │   ├── constants/
│   │   │   ├── auth.constants.ts   # Cookie names, TTLs, token byte lengths, Argon2id params
│   │   │   ├── error.constants.ts  # ERR_* codes and default HTTP status/messages
│   │   │   ├── rbac.constants.ts   # Role & permission string constants
│   │   │   ├── redis.constants.ts  # Redis key prefixes & TTL constants
│   │   │   └── audit.constants.ts  # Audit event action enum/constants
│   │   ├── decorators/
│   │   │   ├── current-user.decorator.ts
│   │   │   ├── public.decorator.ts
│   │   │   ├── require-permissions.decorator.ts
│   │   │   ├── rate-limit.decorator.ts
│   │   │   └── skip-csrf.decorator.ts
│   │   ├── errors/
│   │   │   └── app.exception.ts    # Domain exception class carrying ERR_* code
│   │   ├── filters/
│   │   │   └── global-exception.filter.ts
│   │   ├── guards/
│   │   │   ├── rate-limit.guard.ts # Atomic Redis Lua sliding window
│   │   │   ├── csrf.guard.ts       # Origin/Referer + double-submit cookie
│   │   │   ├── jwt-auth.guard.ts   # jose RS256 + Redis sid denylist
│   │   │   └── permission.guard.ts # RBAC check using Redis-cached permissions
│   │   └── types/
│   │       └── auth.types.ts       # AuthenticatedUser, JwtClaims, CookieOpts, RequestWithUser
│   ├── infrastructure/
│   │   ├── prisma/                 # PrismaModule + PrismaService (lifecycle, UTC hygiene)
│   │   ├── redis/                  # RedisModule + RedisService + Lua scripts
│   │   ├── mailer/                 # MailerPort + Mailpit / Resend / InMemory adapters
│   │   └── logger/                 # Pino config with mandatory redaction paths
│   └── modules/
│       ├── health/                 # /health/live, /health/ready
│       ├── audit/                  # AuditService + AuditRepository + GET /audit-logs
│       ├── rbac/                   # RbacController/Service/Repository, PermissionResolver,
│       │                           # ScopeEvaluatorRegistry, evaluators/{own,team,all}, Redis cache
│       ├── users/                  # UsersController/Service/Repository
│       ├── sessions/               # SessionsController/Service/Repository
│       ├── oidc/                   # OidcController/Service + Google OIDC adapter
│       └── auth/                   # AuthController/Service/Repository, PasswordService,
│                                   # JwtKeyService, TokenService, JwksController
├── test/
│   ├── setup/                      # Test DB/Redis helpers, keypair fixture, app factory
│   ├── unit/
│   └── security/                   # 40+ attack & regression tests (Phase 6)
└── docs/                           # This documentation suite
```

## Layering & Code Standards

- **Strict flow:** `Controller -> Service -> Repository -> Postgres / Redis` (never reversed).
- **Controllers:** Zod DTO parsing, HTTP cookie/header I/O, response envelope formatting only.
- **Services:** Thin orchestration (< 60 LOC per method). State-mutating multi-entity workflows follow the 5-step pipeline:
  1. Detect / load locked state
  2. Validate business rules & domain references
  3. Prepare typed persistence payloads (pure transformation)
  4. Atomically persist inside a short DB transaction (no network/mail/audit HTTP calls inside)
  5. Emit Redis invalidations, emails, and audit log events outside the transaction
- **Repositories:** Parameterized persistence queries only; accept optional `tx` (`Prisma.TransactionClient`) explicitly so every in-transaction query stays on the same connection.
- **Constants & Types:** All string literals, cookies, Redis keys, TTLs, and error codes live in `*.constants.ts`; shared shapes live in `*.types.ts`.

---

## Core Security Flows

### 1. Access JWT (`RS256`) & Zero-Downtime Key Rotation

- On boot, `JwtKeyService` loads:
  - Active RSA private key (`JWT_PRIVATE_KEY_PEM`) + `JWT_KEY_ID` (`kid`) — signs all new access tokens.
  - Active public key (derived or `JWT_PUBLIC_KEY_PEM`) — published in `GET /.well-known/jwks.json`.
  - Optional previous public key (`JWT_PREVIOUS_PUBLIC_KEY_PEM` + `JWT_PREVIOUS_KEY_ID`) — also published in JWKS during rotation windows so in-flight 15m tokens keep verifying without forced logouts.
- Access JWT claims:

```json
{
  "sub": "user-uuid",
  "sid": "session-uuid",
  "jti": "token-uuid",
  "iss": "https://auth.example.com",
  "aud": "auth-service-clients",
  "roles": ["user"],
  "tv": 1,
  "iat": 1735390000,
  "exp": 1735390900
}
```

- `tv` (token version) increments on password reset or account suspension; `JwtAuthGuard` verifies signature (`RS256` only), `iss`, `aud`, `exp`, and checks Redis `revoked:sid:<sid>` + `revoked:user:<sub>` (if set within TTL).

---

### 2. Refresh Token Rotation & Family Reuse Detection

```text
Client                    AuthController             AuthService                PostgreSQL (tx)             Redis
  │                             │                        │                             │                      │
  │── POST /auth/refresh ──────▶│                        │                             │                      │
  │   Cookie: refresh_token     │── rotate(rawToken) ───▶│                             │                      │
  │                             │                        │── SHA-256(rawToken)         │                      │
  │                             │                        │── BEGIN TX ────────────────▶│                      │
  │                             │                        │   SELECT ... FROM           │                      │
  │                             │                        │   refresh_tokens            │                      │
  │                             │                        │   WHERE token_hash = $1     │                      │
  │                             │                        │   FOR UPDATE ──────────────▶│ (row locked)         │
  │                             │                        │                             │                      │
  │                             │                        │   [Case A: NOT FOUND / EXPIRED]                    │
  │                             │                        │── ROLLBACK ────────────────▶│                      │
  │                             │                        │   throw 401 INVALID_REFRESH │                      │
  │                             │                        │                             │                      │
  │                             │                        │   [Case B: used_at != NULL OR revoked_at != NULL]  │
  │                             │                        │   UPDATE refresh_tokens     │                      │
  │                             │                        │     SET revoked_at=now(),   │                      │
  │                             │                        │         revoke_reason=...   │                      │
  │                             │                        │   WHERE session_id=$sid     │                      │
  │                             │                        │     AND revoked_at IS NULL  │                      │
  │                             │                        │   UPDATE sessions SET       │                      │
  │                             │                        │     revoked_at=now() ...    │                      │
  │                             │                        │   WHERE id=$sid             │                      │
  │                             │                        │── COMMIT ──────────────────▶│                      │
  │                             │                        │── SET revoked:sid:<sid> EX 900 ───────────────────▶│
  │                             │                        │── Audit: TOKEN_REUSE_DETECTED (outside tx)         │
  │                             │                        │   clear cookies + 401       │                      │
  │                             │                        │                             │                      │
  │                             │                        │   [Case C: VALID, UNUSED]   │                      │
  │                             │                        │   INSERT new refresh_tokens │                      │
  │                             │                        │     (same session_id, new id)│                     │
  │                             │                        │   UPDATE old SET            │                      │
  │                             │                        │     used_at=now(),          │                      │
  │                             │                        │     replaced_by_id=new_id   │                      │
  │                             │                        │   UPDATE sessions SET       │                      │
  │                             │                        │     last_used_at=now()      │                      │
  │                             │                        │── COMMIT ──────────────────▶│                      │
  │◀── 200 + rotated cookies ───│◀── new access/refresh ─│                             │                      │
```

**Why lock only the `refresh_tokens` row (`FOR UPDATE`):**
- Locking `users` or `sessions` unnecessarily serializes unrelated logins/reads and increases deadlock risk.
- Locking the single `refresh_tokens` row guarantees that if two tabs submit the exact same cookie simultaneously, Tab 1 commits rotation first and Tab 2 sees the committed `used_at != NULL` state deterministically.
- Audit logging and Redis `revoked:sid:<sid>` updates happen **after `COMMIT`** so the transaction holds the row lock for milliseconds only.
- Note on legitimate double-tab race: in v1 we strictly enforce reuse detection (no grace window) so the security invariant is unambiguous and testable; clients should serialize refresh calls via a single in-flight promise. (A short 3–5s grace window is documented as an optional configurable tradeoff if a frontend lacks a refresh mutex.)

---

### 3. Google OIDC Flow (Auth Code + PKCE + `state` + `nonce`)

```text
Browser                    auth-service                       Redis                       Google OIDC
  │                             │                               │                              │
  │── GET /auth/oidc/google ───▶│                               │                              │
  │                             │── gen state, nonce,           │                              │
  │                             │   code_verifier, S256 chal    │                              │
  │                             │── SET oidc:state:<state> ────▶│ (TTL 300s)                   │
  │                             │   {nonce, verifier, txnHash}  │                              │
  │◀── 302 Google Auth URL ─────│                               │                              │
  │   + Set-Cookie: oidc_txn    │                               │                              │
  │     (HttpOnly, SameSite=Lax, Path=/api/v1/auth/oidc, 5m)    │                              │
  │                                                             │                              │
  │── User authenticates on Google ───────────────────────────────────────────────────────────▶│
  │◀── 302 /auth/oidc/google/callback?code=...&state=... ──────────────────────────────────────│
  │                                                             │                              │
  │── GET /callback + cookie ──▶│                               │                              │
  │                             │── GETDEL oidc:state:<state> ─▶│ (single-use atomic consume)  │
  │                             │── verify timingSafeEqual(sha256(oidc_txn), stored.txnHash)   │
  │                             │── clear oidc_txn cookie       │                              │
  │                             │── code exchange + PKCE verifier ────────────────────────────▶│
  │                             │◀── id_token (signed by Google) ──────────────────────────────│
  │                             │── verify RS256 sig via Google JWKS, iss, aud, exp, nonce     │
  │                             │── Safe Account Linking (see rules below)                     │
  │                             │── create session + refresh token chain + access JWT          │
  │◀── 302 OIDC_SUCCESS_REDIRECT_URL + auth cookies ────────────│                              │
```

**Safe Account Linking Rules:**
1. Look up `(provider='google', provider_user_id=sub)` in `oauth_accounts`. If found → sign in that user (check account is `active`).
2. Else check `users` by normalized `email`:
   - If no user exists: require `email_verified === true` → create `users` (`password_hash = NULL`, `email_verified_at = now()`), create `oauth_accounts`, assign default `user` role inside one transaction.
   - If a user **already exists**:
     - If `email_verified !== true` → **reject with `409 ERR_OIDC_EMAIL_UNVERIFIED`** (prevents email pre-hijacking).
     - If `email_verified === true` → link `oauth_accounts` to existing user, record `OAUTH_LINKED` audit event, and issue session.
3. Unlinking (`DELETE /api/v1/auth/oidc/accounts/:provider`) fails with `400 ERR_LAST_AUTH_METHOD` if the user has `password_hash IS NULL` and no other linked OAuth provider.

---

### 4. Request Guard Pipeline & RBAC Precedence

Every incoming request flows through guards in strict order:

1. **`RateLimitGuard`** — Redis Lua sliding window keyed by route tier + IP (and IP + normalized email on login/forgot-password).
2. **`CsrfGuard`** — For unsafe methods (`POST`, `PUT`, `PATCH`, `DELETE`):
   - Skipped **only** if explicitly marked `@SkipCsrf()` (e.g., `/register`, `/login`, `/forgot-password`, `/reset-password`, `/verify-email` which still check `Origin`/`Referer` when present) **OR** when no auth cookies are attached and request uses `Authorization: Bearer`.
   - For cookie-authenticated requests: verify `Origin` (or `Referer` origin fallback) is in `CORS_ALLOWED_ORIGINS` **and** `csrf_token` cookie matches `X-CSRF-Token` header using `crypto.timingSafeEqual`.
3. **`JwtAuthGuard`** — Extracts access token (`Authorization: Bearer` header or `access_token` cookie), verifies `RS256` signature + `iss`/`aud`/`exp` via `jose`, rejects if Redis has `revoked:sid:<sid>` or `revoked:user:<sub>` (with `iat` < revoke timestamp). Skipped only for `@Public()` routes.
4. **`PermissionGuard` (Phase A — Coarse Check)** — Loads the pre-resolved `EffectivePermissionMap` for `user.id` from Redis (`rbac:effective:<userId>`, 5m TTL); on cache miss queries `user_roles -> role_permissions -> permissions + scopes`, runs the pure `PermissionResolver`, and populates Redis. Rejects with `403 ERR_FORBIDDEN` if any `@RequirePermissions(...)` code is missing or denied; otherwise attaches `req.resolvedScopes` (`{ [code]: { scope, rank } }`).
5. **`ScopeEvaluatorRegistry` (Phase B — Fine Scope Check in Service/Repository)** — Interprets the resolved scope code against the target resource or list query:
   - `all` (rank `100`): no ownership/team filter.
   - `team` (rank `20`): target user shares at least one `team_id` with `actor.id` via `team_members` (list queries filter by `team_members.team_id IN actorTeamIds`).
   - `own` (rank `10`): `target.userId === actor.id` (list queries filter by `user_id = actor.id`).
   - Custom module scopes (e.g., `department=30`): resolved dynamically by rank and exposed via `POST /api/v1/rbac/evaluate` so downstream microservices apply their own evaluator.

#### Dynamic Scoped `PermissionResolver` — 4 Deterministic Rules

1. **Default Deny:** Any permission with no matching grant across the user's roles is denied (`403`).
2. **Explicit `deny` Always Wins:** If *any* role carries `effect = 'deny'` for a permission code, that permission is denied regardless of any `allow` grants (avoids partial scoped-deny SQL holes).
3. **Widest `allow` Scope Wins:** If multiple roles grant `effect = 'allow'` for the same permission, select the grant with the highest `scope.rank` (zero hardcoded scope names).
4. **Two-Phase Enforcement:** `PermissionGuard` enforces coarse existence/denial + caches the map; `ScopeEvaluatorRegistry` enforces row/query scope inside Services/Repositories.

Cached Redis value (`rbac:effective:<userId>`, TTL 300s):

```json
{
  "users:read":      { "scope": "team", "rank": 20 },
  "sessions:read":   { "scope": "team", "rank": 20 },
  "sessions:revoke": { "scope": "own",  "rank": 10 }
}
```

**Worked Multi-Role Example:**
- Role `user`: `users:read (allow, own=10)`, `sessions:read (allow, own=10)`, `sessions:revoke (allow, own=10)`
- Role `manager`: `users:read (allow, team=20)`, `sessions:read (allow, team=20)`, `audit:read (allow, team=20)`
- Role `restricted_auditor` (custom): `audit:read (deny, all=100)`
- **Resolved result:** `users:read -> team (20)`, `sessions:read -> team (20)`, `sessions:revoke -> own (10)`, `audit:read -> DENIED` (explicit `deny` beats `allow(team)`).

---

### 5. Atomic Redis Lua Sliding-Window Rate Limiter

Uses a single atomic Lua script (`EVALSHA` with `EVAL` fallback on `NOSCRIPT`) backed by a Redis sorted set (`ZSET`):

1. `ZREMRANGEBYSCORE key 0 (nowMs - windowMs)` — prune expired hits.
2. `ZCARD key` — count hits in active window.
3. If `count >= limit`: compute `retryAfterMs` from oldest entry score, return `{0, 0, retryAfterMs}`.
4. Else `ZADD key nowMs (nowMs .. ':' .. requestNonce)` + `PEXPIRE key windowMs`, return `{1, limit - count - 1, windowMs}`.

All responses set `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`; `429` responses also set `Retry-After` (integer seconds).

---

### 6. Structured Logging & Secret Redaction

Pino (`nestjs-pino`) configuration redacts:
- `req.headers.authorization`
- `req.headers.cookie`
- `res.headers['set-cookie']`
- `req.body.password`, `req.body.currentPassword`, `req.body.newPassword`
- `req.body.token`, `req.body.refreshToken`, `*.codeVerifier`, `*.clientSecret`, `*.apiKey`

Security events are additionally persisted to PostgreSQL `audit_logs` (actor ID, target ID, action, IP, user-agent, sanitized JSON metadata, `request_id`, UTC `created_at`).

---

## Threat Model & Mitigations

| Threat | Mitigation |
| :--- | :--- |
| **XSS token theft** | Access & refresh tokens stored in `HttpOnly; Secure; SameSite=Lax` cookies; short 15m access lifetime. |
| **CSRF on cookie mutations** | `SameSite=Lax` + `Origin`/`Referer` allowlist + double-submit `csrf_token` / `X-CSRF-Token` (`timingSafeEqual`). |
| **Refresh token theft & replay** | Opaque 32-byte tokens stored SHA-256 hashed; single-use rotation; replay revokes entire `session_id` token chain, denylists `sid` in Redis, logs `TOKEN_REUSE_DETECTED`. |
| **Concurrent-tab refresh race** | `SELECT ... FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE` inside `$transaction` prevents inconsistent state. |
| **OIDC Login CSRF / State Replay** | Random `state` + `nonce` + PKCE `S256` bound to `HttpOnly` `oidc_txn` cookie; consumed atomically with Redis `GETDEL`. |
| **OIDC Email Pre-Hijacking** | Auto-link existing accounts only when `email_verified === true`; unverified conflicts return `409 ERR_OIDC_EMAIL_UNVERIFIED`. |
| **Brute Force & Credential Stuffing** | `Argon2id` cost + atomic Redis Lua per-IP and per-`(IP + email)` sliding-window rate limits (`429`). |
| **Email / Account Enumeration** | Identical `401 ERR_INVALID_CREDENTIALS` on unknown email vs wrong password; `POST /forgot-password` always returns `202`. |
| **Privilege Escalation & Cross-Team Access** | Normalized dynamic scoped RBAC (`scopes`, `role_permissions(effect, scope_id)`, `teams`/`team_members`); deterministic `PermissionResolver` (explicit `deny` wins, widest `allow` rank wins); two-phase enforcement via `PermissionGuard` + `ScopeEvaluatorRegistry`; Redis `rbac:effective:*` invalidated on mutation; never trust client-supplied roles or scopes. |
| **Algorithm Confusion (`alg: none` / `HS256`)** | `jose` `jwtVerify` explicitly pinned to `algorithms: ['RS256']`, `issuer`, and `audience`. |
| **Redis Outage** | Rate-limited auth mutations and denylist checks fail closed (`503 ERR_SERVICE_UNAVAILABLE`) instead of silently disabling security controls. |
| **Sensitive Data in Logs** | Pino `redact` rules + explicit allowlisted metadata when writing `audit_logs`. |
