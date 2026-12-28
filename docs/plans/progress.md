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
- [x] Implement `PasswordService` (`Argon2id`)
- [x] Implement `JwtKeyService` (`jose` `RS256`, `kid`, previous key rotation) + `GET /.well-known/jwks.json`
- [x] Implement `MailerPort` + `MailpitMailerAdapter`, `ResendMailerAdapter`, `InMemoryMailerAdapter`
- [x] Implement `register`, `verify-email`, `forgot-password`, `reset-password` (atomic `updateMany` single-use token consume)
- [x] Implement `login`, `logout`, `logout-all` with cookie flags (`HttpOnly`, `SameSite=Lax`, `Secure` in prod)
- [x] Implement atomic `refresh` rotation (`SELECT ... FOR UPDATE` + `session_id` chain reuse revocation + Redis `revoked:sid`)
- [x] Implement `GET /sessions` and `DELETE /sessions/:sessionId`
- [x] Pass Phase 2 unit tests (`password.service`, `jwt-key.service`, `token.service`, `auth-refresh`: 4/4 suites, 19/19 tests)
- [ ] Pass live-Docker PostgreSQL/Redis integration tests (pending Docker Desktop daemon)

## Phase 3 — RBAC Authorization & User Admin
- [x] Implement `JwtAuthGuard` (cookie + `Authorization: Bearer` + Redis `sid`/`user` denylist)
- [x] Implement `@Public()`, `@CurrentUser()`, `@RequirePermissions()` decorators
- [x] Implement `PermissionGuard` + Redis `EffectivePermissionMap` cache (`rbac:effective:<id>`) & invalidation
- [x] Implement pure rank-based `PermissionResolver` (explicit `deny` wins, widest `allow` rank wins)
- [x] Implement pluggable `ScopeEvaluatorRegistry` with built-in `own`, `team`, and `all` evaluators
- [x] Implement `UsersController`/`Service`/`Repository` (`/me`, `/me/password` preserving current session, scoped admin list & status suspend)
- [x] Implement `RbacController`/`Service`/`Repository` (`/scopes`, `/teams`, `/roles`, `/evaluate`, `/roles/:id/permissions`, `/users/:id/roles`)
- [x] Enforce scoped session access (`own` / `team` / `all`) on `GET /sessions` and `DELETE /sessions/:sessionId`
- [x] Pass Phase 3 resolver, guard, and scope-evaluator unit tests (3/3 suites, 21/21 tests)

## Phase 4 — Google OIDC & Account Linking
- [x] Implement `OidcTransactionStore` (Redis `oidc:state:<state>`, 5m TTL, `GETDEL`, `oidc_txn` hash binding)
- [x] Implement `GoogleOidcProvider` using `openid-client` (PKCE `S256`, `state`, `nonce`, JWKS verify)
- [x] Implement `GET /api/v1/auth/oidc/google` and `/google/callback`
- [x] Enforce safe account linking (`email_verified === true` required on existing email conflict -> `409`)
- [x] Implement `GET /accounts` and `DELETE /accounts/:provider` (`ERR_LAST_AUTH_METHOD` guard)
- [x] Pass Phase 4 mocked OIDC security & linking unit tests (`oidc.service.spec.ts`: 14/14 tests)

## Phase 5 — Hardening, CSRF, Rate Limiting, Audit & OpenAPI
- [x] Implement atomic Redis Lua sliding-window `RateLimitGuard` + `@RateLimit()` tiers + headers
- [x] Implement `CsrfGuard` (`Origin`/`Referer` allowlist + `timingSafeEqual` double-submit) + `GET /csrf-token`
- [x] Implement `AuditService` + `AuditRepository` + keyset-paginated `GET /api/v1/audit-logs`
- [x] Pass Phase 5 rate-limit, CSRF & audit unit tests (3/3 suites, 22/22 tests)
- [x] Configure `helmet`, strict CORS allowlist, `cookie-parser`, and `@nestjs/swagger` UI at `/docs` in `main.ts`
- [x] Register global `APP_GUARD` pipeline and wire `AuditService` calls outside DB transactions

## Phase 6 — Security Test Suite, Demo Harness & Packaging
- [x] Write Jest + Supertest attack/security suite under `test/security/` (5/5 suites, 24/24 tests)
- [x] Run serialized concurrency test proving exactly 1 `200` and 1 `401 ERR_TOKEN_REUSE_DETECTED` on simultaneous `/auth/refresh`
- [x] Add minimal single-file `public/demo.html` for interactive Google OAuth & CSRF verification
- [x] Add multi-stage `Dockerfile` and `.dockerignore`
- [x] Write root `README.md` with architecture diagram, quickstart, env reference, and security guarantees
- [x] Add living engineering guide `docs/feature-reference.md`
- [x] Final full verification (`prisma validate`, `prisma generate`, `typecheck`, `build` w/ Lua asset, `jest --runInBand`: 19/19 suites, 120/120 tests)
- [ ] Live Docker verification (`docker compose up -d`, `prisma migrate deploy`, `prisma db seed`, `docker build`, live e2e) — pending Docker Desktop daemon start

## Phase 7 — Pluggable Multi-Provider OAuth 2.0 & OIDC
- [x] Add `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, and `GITHUB_REDIRECT_URI` to env config and `.env.example`
- [x] Add `BaseOAuthProvider`, `BaseOidcProvider`, `GoogleOidcProvider`, `GitHubOAuthProvider`, and `OAuthProviderRegistry`
- [x] Bind `provider` inside `OidcTransactionRecord` / `OidcTransactionStore` (cross-provider state defense)
- [x] Generalize `OidcService`, `OidcController` (`GET /providers`, `GET /:provider`, `GET /:provider/callback` below static routes), and `OidcModule`
- [x] Add unit & security tests (GitHub email resolution, registry, cross-provider state replay, route precedence)
- [x] Update `public/demo.html`, `docs/05-api-contracts.md`, and `docs/feature-reference.md`
