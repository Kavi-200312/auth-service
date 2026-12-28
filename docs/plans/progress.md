# auth-service — Implementation Progress

Track completion phase-by-phase. Only check off an item after its verification command passes.

## Phase 1 — Foundation, Infra & Schema
- [x] Initialize NestJS (Express) + strict TypeScript project & `package.json` scripts
- [x] Add `docker-compose.yml` (`postgres:16-alpine`, `redis:7-alpine`, `axllent/mailpit`) and `.env.example`
- [x] Implement Zod env schema & typed `ConfigService`
- [x] Author `prisma/schema.prisma` (13 tables), initial migration, and idempotent `prisma/seed.ts` (`scopes`, `user`/`manager`/`admin`)
- [x] Configure `nestjs-pino` with secret redaction and `X-Request-Id`
- [x] Implement centralized `*.constants.ts`, `AppException`, and `GlobalExceptionFilter`
- [x] Implement `PrismaModule`, `RedisModule`, and `/health/live` + `/health/ready`
- [x] Configure Jest + `@swc/jest` and pass smoke + health tests

## Phase 2 — Core Auth, Tokens & Sessions
- [ ] Implement `PasswordService` (`Argon2id`)
- [ ] Implement `JwtKeyService` (`jose` `RS256`, `kid`, previous key rotation) + `GET /.well-known/jwks.json`
- [ ] Implement `MailerPort` + `MailpitMailerAdapter`, `ResendMailerAdapter`, `InMemoryMailerAdapter`
- [ ] Implement `register`, `verify-email`, `forgot-password`, `reset-password`
- [ ] Implement `login`, `logout`, `logout-all` with cookie flags (`HttpOnly`, `SameSite=Lax`, `Secure` in prod)
- [ ] Implement atomic `refresh` rotation (`SELECT ... FOR UPDATE` + `session_id` chain reuse revocation + Redis `revoked:sid`)
- [ ] Implement `GET /sessions` and `DELETE /sessions/:sessionId`
- [ ] Pass Phase 2 unit & integration tests

## Phase 3 — RBAC Authorization & User Admin
- [ ] Implement `JwtAuthGuard` (cookie + `Authorization: Bearer` + Redis `sid`/`user` denylist)
- [ ] Implement `@Public()`, `@CurrentUser()`, `@RequirePermissions()` decorators
- [ ] Implement `PermissionGuard` + Redis `EffectivePermissionMap` cache (`rbac:effective:<id>`) & invalidation
- [ ] Implement pure rank-based `PermissionResolver` (explicit `deny` wins, widest `allow` rank wins)
- [ ] Implement pluggable `ScopeEvaluatorRegistry` with built-in `own`, `team`, and `all` evaluators
- [ ] Implement `UsersController`/`Service`/`Repository` (`/me`, `/me/password`, scoped admin list & status suspend)
- [ ] Implement `RbacController`/`Service`/`Repository` (`/scopes`, `/teams`, `/roles`, `/evaluate`, `/roles/:id/permissions`, `/users/:id/roles`)
- [ ] Enforce scoped session access (`own` / `team` / `all`) on `GET /sessions` and `DELETE /sessions/:sessionId`
- [ ] Pass Phase 3 resolver, guard, cache-invalidation, and cross-team isolation tests

## Phase 4 — Google OIDC & Account Linking
- [ ] Implement `OidcTransactionStore` (Redis `oidc:state:<state>`, 5m TTL, `GETDEL`, `oidc_txn` hash binding)
- [ ] Implement `GoogleOidcProvider` using `openid-client` (PKCE `S256`, `state`, `nonce`, JWKS verify)
- [ ] Implement `GET /api/v1/auth/oidc/google` and `/google/callback`
- [ ] Enforce safe account linking (`email_verified === true` required on existing email conflict -> `409`)
- [ ] Implement `GET /accounts` and `DELETE /accounts/:provider` (`ERR_LAST_AUTH_METHOD` guard)
- [ ] Pass Phase 4 mocked OIDC security & linking tests

## Phase 5 — Hardening, CSRF, Rate Limiting, Audit & OpenAPI
- [ ] Implement atomic Redis Lua sliding-window `RateLimitGuard` + `@RateLimit()` tiers + headers
- [ ] Implement `CsrfGuard` (`Origin`/`Referer` allowlist + `timingSafeEqual` double-submit) + `GET /csrf-token`
- [ ] Configure `helmet`, strict CORS allowlist, and `cookie-parser` in `main.ts`
- [ ] Implement `AuditService` + `AuditRepository` + keyset-paginated `GET /api/v1/audit-logs`
- [ ] Wire `AuditService` calls outside DB transactions for all security events
- [ ] Configure `@nestjs/swagger` + `nestjs-zod` OpenAPI UI at `/docs`
- [ ] Pass Phase 5 rate-limit, CSRF, audit & OpenAPI tests

## Phase 6 — Security Test Suite, Demo Harness & Packaging
- [ ] Write 40+ Jest + Supertest attack/security tests under `test/security/`
- [ ] Run concurrency test proving zero inconsistent state on simultaneous `/auth/refresh`
- [ ] Add minimal single-file `public/demo.html` for interactive Google OAuth & CSRF verification
- [ ] Add multi-stage `Dockerfile` and `.dockerignore`
- [ ] Write root `README.md` with architecture diagram, quickstart, env reference, and security guarantees
- [ ] Final full verification (`typecheck && build && test && docker build`) and `git diff` review
