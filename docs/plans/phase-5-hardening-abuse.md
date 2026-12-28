# Phase 5 — Hardening, CSRF, Rate Limiting, Audit & OpenAPI

## Goal & Prerequisites
Add edge abuse protections and observability: atomic Redis Lua sliding-window rate limiting, Origin + double-submit CSRF guard, Helmet + strict CORS, persistent `audit_logs` with keyset-paginated read endpoint, and `@nestjs/swagger` OpenAPI UI at `/docs`.

**Prerequisites:** Phase 4 complete and verified.

## Files to Create / Modify
- `src/infrastructure/redis/lua/sliding-window.lua` (loaded cleanly via `RedisService`)
- `src/common/decorators/{rate-limit.decorator.ts,skip-csrf.decorator.ts}`
- `src/common/guards/{rate-limit.guard.ts,csrf.guard.ts}`
- `src/modules/audit/{audit.module.ts,audit.service.ts,audit.repository.ts,audit.controller.ts}`
- `src/modules/audit/dto/list-audit-logs.dto.ts`
- Modify `src/app.module.ts` to register `RateLimitGuard` and `CsrfGuard` ahead of `JwtAuthGuard` and `PermissionGuard`.
- Modify `src/main.ts` to configure `helmet()`, strict `enableCors({ origin: allowlist, credentials: true })`, `cookieParser()`, `patchNestJsSwagger()`, and Swagger UI at `/docs`.
- Modify `auth`, `oidc`, `sessions`, `users`, and `rbac` controllers/services to apply `@RateLimit(...)` / `@SkipCsrf()` decorators and emit `AuditService.record(...)` **strictly outside DB transactions**.
- `test/integration/{rate-limit.e2e-spec.ts,csrf.e2e-spec.ts,audit-logs.e2e-spec.ts}`

## Implementation Details
- **`RateLimitGuard`:**
  - Executes atomic Lua script (`EVALSHA` with `EVAL` fallback on `NOSCRIPT`).
  - Supports single-key (`ip`) and dual-key (`ip` + `ip:sha256(normalizedEmail)`) tiers matching [05-api-contracts.md](../05-api-contracts.md).
  - Sets `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` on every response; sets `Retry-After` (seconds) on `429 ERR_RATE_LIMITED`.
  - Fails closed (`503 ERR_SERVICE_UNAVAILABLE`) on Redis error.
- **`CsrfGuard`:**
  - Applies to `POST`, `PUT`, `PATCH`, `DELETE`.
  - Checks `Origin` header (or `Referer` origin fallback) against `CORS_ALLOWED_ORIGINS` whenever present — blocks spoofed origins even on `@SkipCsrf()` routes like `/login`.
  - For cookie-authenticated requests (and `/auth/refresh` / `/auth/logout`): requires `csrf_token` cookie AND `X-CSRF-Token` header matching via `crypto.timingSafeEqual` (equal byte length check first).
  - Skipped for pure `Authorization: Bearer` requests with no `access_token` / `refresh_token` cookies attached.
- **`AuditService`:**
  - Accepts sanitized allowlisted metadata only (never passes raw request body or headers).
  - Catches and logs DB write errors loudly via Pino without breaking an already-committed auth response.
  - Emits actions: `REGISTER`, `EMAIL_VERIFIED`, `LOGIN_SUCCESS`, `LOGIN_FAILED`, `TOKEN_REFRESHED`, `TOKEN_REUSE_DETECTED`, `LOGOUT`, `LOGOUT_ALL`, `PASSWORD_RESET_REQUESTED`, `PASSWORD_RESET_COMPLETED`, `PASSWORD_CHANGED`, `OAUTH_LINKED`, `OAUTH_UNLINKED`, `SESSION_REVOKED`, `SCOPE_CREATED`, `TEAM_CREATED`, `TEAM_MEMBERS_UPDATED`, `ROLE_CREATED`, `ROLE_PERMISSIONS_UPDATED`, `USER_ROLES_UPDATED`, `USER_STATUS_CHANGED`.
- **Audit Log API (`GET /api/v1/audit-logs`):**
  - Requires `audit:read` (`team` scope filters to team actors via `ScopeEvaluatorRegistry`, `all` unrestricted).
  - Keyset pagination on monotonic `audit_logs.id` (`WHERE id < cursor ORDER BY id DESC LIMIT limit + 1`), capped at `limit <= 100`.
- **OpenAPI (`/docs`):**
  - Configure bearer auth + cookie auth security schemes and `X-CSRF-Token` header documentation.

## Test Matrix
1. `rate-limit.e2e-spec.ts`: 5 logins allowed, 6th returns `429 ERR_RATE_LIMITED` with `Retry-After`; different email from same IP still allowed until IP cap; window reset permits retries; Redis failure returns `503`.
2. `csrf.e2e-spec.ts`: cookie `POST /auth/logout` without `X-CSRF-Token` returns `403 ERR_CSRF_INVALID`; mismatched token returns `403`; spoofed `Origin` returns `403`; valid double-submit + allowed `Origin` returns `204`; pure `Bearer` request without cookies bypasses CSRF token requirement.
3. `audit-logs.e2e-spec.ts`: `user` gets `403`; `admin` lists keyset-paginated events; no `password`/`token`/`refreshToken` ever appears in `metadata`.

## Verification Command
```bash
npm run typecheck && npm run build && npm test
```
