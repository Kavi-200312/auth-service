# auth-service — Implementation Roadmap

All coding executes phase-by-phase from this directory. Each phase ends with a mandatory verification gate before moving to the next phase.

## Phase Overview

| Phase | Plan File | Depends On | Core Deliverables | Verification Gate |
| :---: | :--- | :---: | :--- | :--- |
| **1** | [phase-1-foundation.md](./phase-1-foundation.md) | — | NestJS Express scaffold, Docker Compose, Zod env config, Prisma schema + migration + seed, Pino redaction, error filter, health checks, Jest + `@swc/jest` | `docker compose up -d` healthy, migrate+seed ok, `typecheck && build && test` green |
| **2** | [phase-2-core-auth-sessions.md](./phase-2-core-auth-sessions.md) | Phase 1 | `Argon2id`, `jose` RS256 + JWKS, `MailerPort` (Mailpit/Resend/InMemory), register/verify/login/forgot/reset, rotating refresh tokens (`FOR UPDATE` + reuse revocation), sessions | Unit + integration tests for auth lifecycle & refresh rotation pass |
| **3** | [phase-3-rbac-authorization.md](./phase-3-rbac-authorization.md) | Phase 2 | `JwtAuthGuard` (cookie + Bearer + Redis denylist), `PermissionGuard` + `@RequirePermissions`, Redis perm cache + invalidation, `/users` & `/rbac` admin routes | RBAC guard, cache invalidation & ownership tests pass |
| **4** | [phase-4-oidc-google.md](./phase-4-oidc-google.md) | Phase 3 | `openid-client` Google OIDC (PKCE + `state` + `nonce` + `oidc_txn` cookie), `GETDEL` single-use state, safe `email_verified` linking, `/oidc/accounts` | Mocked OIDC discovery/token/JWKS attack & linking tests pass |
| **5** | [phase-5-hardening-abuse.md](./phase-5-hardening-abuse.md) | Phase 4 | Redis Lua sliding-window `RateLimitGuard`, `CsrfGuard`, Helmet + strict CORS, `AuditService` + `GET /audit-logs`, Swagger `/docs` | Rate-limit, CSRF, audit log & OpenAPI smoke tests pass |
| **6** | [phase-6-security-suite-polish.md](./phase-6-security-suite-polish.md) | Phase 5 | 40+ Jest + Supertest attack/security suite, minimal `public/demo.html`, multi-stage `Dockerfile`, root `README.md` | Full suite green + `docker build` succeeds + diff audit |
| **7** | [phase-7-pluggable-oauth-oidc-providers.md](./phase-7-pluggable-oauth-oidc-providers.md) | Phase 6 | Two-tier `BaseOAuthProvider` / `BaseOidcProvider`, `OAuthProviderRegistry`, `GoogleOidcProvider`, `GitHubOAuthProvider`, provider-bound transaction state, generic `:provider` routes | `typecheck && build && jest --runInBand` green incl. cross-provider & route-precedence tests |

## Execution Protocol

1. Execute **1–2 tasks per batch** inside the active phase — never dump multiple unverified phases in one pass.
2. Mirror exact table/column/error names from [04-database-schema.sql](../04-database-schema.sql) and [05-api-contracts.md](../05-api-contracts.md).
3. Run the phase verification gate before marking items complete in [progress.md](./progress.md):
   ```bash
   npm run typecheck && npm run build && npm test
   ```
4. Commit only after the gate passes and `git diff` is reviewed for layering, redaction, and locking discipline.
