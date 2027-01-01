# auth-service — Documentation

Security-hardened Authentication & Authorization microservice built with **TypeScript, NestJS (Express), PostgreSQL 16, Prisma, Redis 7, `jose`, `openid-client`, `argon2`, Zod, Pino, and Jest (`@swc/jest`)**.

Designed as a production-grade AuthN/AuthZ service demonstrating asymmetric JWT/JWKS, rotating refresh tokens with reuse detection, safe Google OIDC (PKCE + `state` + `nonce`), dynamic scoped RBAC (`scopes`, `teams`, `team_members`, `PermissionResolver`, `ScopeEvaluatorRegistry`), CSRF defense, atomic Redis Lua rate limiting, structured audit logging, and automated security tests.

## Document Index (Reading Order)

| # | Document | Purpose |
| :--- | :--- | :--- |
| 0 | [README.md](./README.md) | Documentation index, system overview diagram, and locked stack summary |
| 1 | [01-requirements-and-scope.md](./01-requirements-and-scope.md) | Problem statement, v1 in-scope features, explicit v2 non-goals, and security invariants |
| 2 | [02-tech-stack-and-adrs.md](./02-tech-stack-and-adrs.md) | Exact dependency list and 8 Architecture Decision Records (ADRs) with trade-offs |
| 3 | [03-architecture-and-security.md](./03-architecture-and-security.md) | Module layout, layering rules, Auth/OIDC/RBAC/CSRF/RateLimit flows, and threat model |
| 4 | [04-database-schema.sql](./04-database-schema.sql) | PostgreSQL 16 DDL (13 tables), sargable indexes, dynamic scope/RBAC seed SQL, and lock/resolver queries |
| 5 | [05-api-contracts.md](./05-api-contracts.md) | REST API contracts, cookie spec, `ERR_*` catalog, rate-limit tiers, and RBAC matrix |
| 6 | [plans/README.md](./plans/README.md) | 6-phase implementation roadmap, dependencies, and verification gates |
| 7 | [plans/progress.md](./plans/progress.md) | Live phase-by-phase checklist tracking completion status |

### Phase Plans

- [Phase 1 — Foundation, Infra & Schema](./plans/phase-1-foundation.md)
- [Phase 2 — Core Auth, Tokens & Sessions](./plans/phase-2-core-auth-sessions.md)
- [Phase 3 — RBAC Authorization & User Admin](./plans/phase-3-rbac-authorization.md)
- [Phase 4 — Google OIDC & Account Linking](./plans/phase-4-oidc-google.md)
- [Phase 5 — Hardening, CSRF, Rate Limiting, Audit & OpenAPI](./plans/phase-5-hardening-abuse.md)
- [Phase 6 — Security Test Suite, Demo Harness & Packaging](./plans/phase-6-security-suite-polish.md)

## High-Level Architecture

```text
Browser / Mobile / Downstream Microservice
   │
   │ HTTPS (HttpOnly cookies or Authorization: Bearer <RS256 JWT>)
   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ NestJS Express API (auth-service)                                    │
│                                                                      │
│  Helmet → Strict CORS → cookie-parser → RequestId/Pino               │
│    → RateLimitGuard (Redis Lua sliding window)                       │
│    → CsrfGuard (Origin/Referer + double-submit cookie)               │
│    → JwtAuthGuard (RS256 via jose + Redis session denylist)          │
│    → PermissionGuard (EffectivePermissionMap + ScopeEvaluatorRegistry)│
│    → Zod ValidationPipe (nestjs-zod)                                 │
│                                                                      │
│  Modules: auth │ oidc │ sessions │ users │ rbac │ audit │ health     │
└───────┬──────────────────┬──────────────────┬────────────────────────┘
        │                  │                  │
        ▼                  ▼                  ▼
  PostgreSQL 16         Redis 7          External Integrations
  (Prisma ORM)          (ephemeral TTL)  ├── MailerPort
  - users               - rate limits    │   ├── Mailpit SMTP (dev)
  - oauth_accounts      - oidc txns (5m) │   ├── Resend API (prod)
  - sessions            - revoked sid    │   └── InMemory (Jest)
  - refresh_tokens      - revoked sid    │   └── InMemory (Jest)
  - roles/permissions   - effective perms└── Google OIDC Discovery
  - scopes / teams                           & JWKS (openid-client)
  - verification_tokens
  - audit_logs
```

## Locked Stack Summary

- **Runtime & Framework:** Node.js >= 20 LTS, TypeScript (strict), NestJS (`@nestjs/platform-express`)
- **Database & Cache:** PostgreSQL 16 (Prisma ORM + explicit `FOR UPDATE` row locking where required), Redis 7 (`ioredis`)
- **Auth & Security:** `argon2` (Argon2id), `jose` (`RS256` JWT + `/.well-known/jwks.json`), `openid-client` (PKCE + `state` + `nonce`), `helmet`, `cookie-parser`
- **Validation & Docs:** `zod` + `nestjs-zod`, `@nestjs/swagger` (`/docs-json`), Scalar (`/docs` via jsDelivr)
- **Email:** `MailerPort` (`MailpitMailerAdapter` dev default, `ResendMailerAdapter` prod, `InMemoryMailerAdapter` tests)
- **Observability:** `nestjs-pino` (`pino` + `pino-pretty` dev) with strict secret redaction
- **Testing:** Jest + `@swc/jest` + `supertest`
- **Local Infra:** Docker Compose (`postgres:16-alpine`, `redis:7-alpine`, `axllent/mailpit`)

Track build status in [plans/progress.md](./plans/progress.md).
