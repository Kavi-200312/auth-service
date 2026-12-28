# 01 — Requirements & Scope

## Problem Statement

Most portfolio and tutorial authentication services share the same production vulnerabilities:

1. **Unrevokable JWTs & static refresh tokens** — a stolen token stays valid until expiry with no session revocation or theft detection.
2. **Cookie auth without CSRF protection** — `HttpOnly` blocks XSS token reads, not cross-site forged state mutations.
3. **Broken OIDC ("Continue with Google")** — omitting `PKCE`, `state`, or `nonce`, skipping cryptographic ID-token verification, or auto-linking accounts without checking `email_verified === true` (enabling account pre-hijacking).
4. **Hardcoded role checks** — scattering `if (user.role === 'admin')` instead of normalized permission-based RBAC.
5. **No automated security tests** — happy-path tests pass while replay, race, CSRF, and privilege-escalation flaws slip through.

`auth-service` solves these in a focused, standalone microservice suitable for reuse across web apps and downstream services (via `GET /.well-known/jwks.json`).

---

## v1 In-Scope Features

### 1. Core Authentication & Session Lifecycle
- Email/password registration with normalized lowercase email and `Argon2id` hashing.
- Email verification flow using single-use opaque tokens (SHA-256 hashed in DB, 24h TTL).
- Password login with enumeration-safe error messages (`401 ERR_INVALID_CREDENTIALS`).
- Short-lived asymmetric access JWTs (`RS256`, 15m TTL) verifiable by any service via `GET /.well-known/jwks.json` with `kid`-based key rotation.
- Rotating opaque refresh tokens (`HttpOnly` cookie only, SHA-256 hashed in DB, 7d TTL) tied 1:1 to a `session_id` token chain.
- Refresh-token reuse detection: replaying an already-used token revokes the entire `session_id` token chain, marks the session revoked, denylists `sid` in Redis for the remaining access-token TTL, and writes a `TOKEN_REUSE_DETECTED` audit event.
- Session management: list active sessions/devices (`GET /api/v1/sessions`), revoke a specific session (`DELETE /api/v1/sessions/:sessionId`), logout current session (`POST /api/v1/auth/logout`), logout all devices (`POST /api/v1/auth/logout-all`).
- Forgot/reset password flow using single-use opaque tokens (SHA-256 hashed, 30m TTL) that revokes all existing sessions upon password reset.

### 2. Google OIDC ("Continue with Google")
- Authorization Code Flow with `PKCE (S256)`, `state`, and `nonce` via `openid-client`.
- Ephemeral transaction state stored in Redis (`5m TTL`) and bound to an `HttpOnly` `oidc_txn` cookie (anti-login-CSRF), consumed atomically with `GETDEL`.
- Cryptographic ID-token verification against Google's JWKS (`iss`, `aud`, `exp`, `nonce`).
- Separate `oauth_accounts` table (provider-agnostic schema ready for GitHub or other OIDC providers later).
- Safe account linking: only auto-link to an existing local account when Google returns `email_verified === true`; otherwise reject with `409 ERR_OIDC_EMAIL_UNVERIFIED`.
- Manage linked accounts (`GET /api/v1/auth/oidc/accounts`, `DELETE /api/v1/auth/oidc/accounts/:provider`) while blocking removal of the user's last authentication method.

### 3. Dynamic Scoped RBAC & Permission Resolver
- Normalized schema: `users <-> user_roles <-> roles <-> role_permissions(effect, scope_id) <-> permissions` + dynamic `scopes(code, rank)` + `teams`/`team_members`.
- Dynamic scopes (no hardcoded enum): seeded with rank gaps `own (10)`, `team (20)`, `all (100)`. Downstream modules can add custom scopes (e.g., `department (30)`, `branch (40)`) via `POST /api/v1/rbac/scopes` with zero DB migrations.
- System roles seeded out of the box: `user` (`own`), `manager` (`team`), `admin` (`all`).
- Baseline permissions: `users:read`, `users:write`, `sessions:read`, `sessions:revoke`, `roles:manage`, `audit:read`.
- Pure rank-based `PermissionResolver` engine resolving multi-role conflicts deterministically (Default Deny → Explicit `deny` always wins → Widest `allow` scope by `max(scope.rank)` wins).
- Pluggable `ScopeEvaluatorRegistry` with built-in `own`, `team` (backed by `teams`/`team_members`), and `all` evaluators; custom scopes resolve by rank and expose policy decisions to downstream services via `POST /api/v1/rbac/evaluate`.
- Declarative `@RequirePermissions(...)` decorator + `PermissionGuard` reading short-TTL Redis `EffectivePermissionMap` (`rbac:effective:<userId>`), invalidated immediately on role/permission/scope/team mutations.
- Admin endpoints to manage scopes, teams/memberships, roles, role permission grants (`effect` + `scopeCode`), user roles, user listings, and suspend/activate actions.

### 4. Security, Abuse Protections & Observability
- Atomic Redis Lua sliding-window rate limiting with per-IP and per-`(IP + normalized email)` tiers returning `429` + `Retry-After` + `X-RateLimit-*` headers.
- CSRF defense on cookie-authenticated state-mutating requests: `Origin`/`Referer` allowlist validation + double-submit cookie (`csrf_token` cookie matched against `X-CSRF-Token` header).
- `helmet` security headers and strict CORS allowlist (`credentials: true`, no wildcard origin).
- `nestjs-pino` structured JSON logging with `X-Request-Id` correlation and mandatory secret/PII redaction.
- Persistent `audit_logs` table (PostgreSQL) recording security-critical events, exposed via keyset-paginated `GET /api/v1/audit-logs`.

### 5. Verification & Developer Experience
- 40+ automated Jest + Supertest unit, integration, and security/attack tests proving mitigations work.
- Auto-generated OpenAPI/Swagger documentation served at `/docs` via `nestjs-zod` + `@nestjs/swagger`.
- 1-command local infrastructure via `docker compose up -d` (`postgres:16-alpine`, `redis:7-alpine`, `axllent/mailpit`).
- Minimal single-file static HTML demo harness (Phase 6) solely to test "Continue with Google" and browser cookie/CSRF flows interactively.
- Multi-stage production `Dockerfile`.

---

## Explicit v2 Out-of-Scope (Non-Goals for v1)

To keep v1 tight and shippable:
- Full React/Next.js frontend SPA or admin dashboard.
- TOTP / SMS / Email 2FA (MFA).
- WebAuthn / Passkeys.
- SAML 2.0 / Enterprise SSO.
- Multi-tenant organizations / workspace-scoped roles.
- Dynamic ABAC policy DSLs.
- Recursive org-chart trees (e.g., `company -> region -> branch -> department -> team` CTEs).
- Zanzibar / relationship-based access control (ReBAC) graphs.
- Real production SMS or external queue brokers (BullMQ/Kafka).

---

## Non-Functional Security Invariants

| Invariant | Requirement |
| :--- | :--- |
| **Password Hashing** | `Argon2id` (`memoryCost: 65536` KiB, `timeCost: 3`, `parallelism: 1`). Never store plaintext or reversible passwords. |
| **Opaque Token Storage** | Refresh tokens and verification/reset tokens are 32-byte `crypto.randomBytes(32)` (base64url) stored exclusively as `SHA-256` hex digests in PostgreSQL. |
| **JWT Signing & Lifetime** | `RS256` with explicit `kid`, `iss`, `aud`, `iat`, `exp` (15m max), `sub`, `sid`, `jti`, `roles`, `tv`. Never accept `alg: none` or symmetric `HS*`. |
| **Timestamps** | All DB columns use `TIMESTAMPTZ` stored in UTC; expiry/window math compares epoch milliseconds numerically. |
| **Enumeration Safety** | Login failures, forgot-password, and register duplicate handling avoid leaking account existence via distinct timing/error messages where sensitive (forgot-password always returns `202`). |
| **Secret Redaction** | Pino never logs `password`, `token`, `refreshToken`, `codeVerifier`, `authorization`, `cookie`, or `set-cookie` headers. |
| **Layer Separation** | Controllers parse/format only; Services orchestrate business logic & short transactions (<60 LOC); Repositories run parameterized persistence queries only. |
| **Graceful Failure Mode** | Redis outage fails closed on rate-limited auth mutations (`503 ERR_SERVICE_UNAVAILABLE`) or configurable fail-open only for non-auth health checks — never silently disables auth revocation checks. |
| **Timing-Safe Comparisons** | Compare CSRF double-submit tokens and token hashes using `crypto.timingSafeEqual`. |
