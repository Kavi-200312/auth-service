# 02 — Tech Stack & Architecture Decision Records (ADRs)

## Complete Dependency Table

### Runtime & Framework
| Package | Purpose |
| :--- | :--- |
| `node` (>= 20 LTS) | Runtime (`crypto`, Web APIs, native `fetch`, stable ESM/CJS interop) |
| `typescript` (strict) | Static type safety (`strict: true`, `noUncheckedIndexedAccess: true`) |
| `@nestjs/core`, `@nestjs/common` | Modular DI architecture, guards, interceptors, lifecycle hooks |
| `@nestjs/platform-express` | Express HTTP adapter (cookies, CSRF, Supertest ergonomics) |
| `@nestjs/config` | Environment bootstrap (validated at startup via Zod) |
| `@nestjs/swagger` | OpenAPI 3 specification and schema generation |
| `@scalar/nestjs-api-reference` | Scalar UI at `/docs` via jsDelivr, reading `/docs-json` |
| `reflect-metadata`, `rxjs` | Required NestJS peer dependencies |

### Security, Auth & Validation
| Package | Purpose |
| :--- | :--- |
| `argon2` | `Argon2id` password hashing and verification |
| `jose` | `RS256` JWT signing/verification, JWK export (`/.well-known/jwks.json`), key rotation |
| `openid-client` | Certified OpenID Connect client (Google Discovery, PKCE `S256`, `state`, `nonce`, JWKS verification) |
| `zod` | Runtime input/env validation and static TS type inference |
| `nestjs-zod` | NestJS validation pipe + DTOs + Swagger schema generation from Zod |
| `helmet` | HTTP security headers (`X-Content-Type-Options`, `HSTS`, `Referrer-Policy`, etc.) |
| `cookie-parser` | Parse `HttpOnly` auth cookies, `csrf_token`, and `oidc_txn` |

### Persistence & Email
| Package | Purpose |
| :--- | :--- |
| `@prisma/client`, `prisma` | PostgreSQL 16 schema, migrations, type-safe queries, `$transaction` |
| `ioredis` | Redis 7 client with native Lua scripting (`EVALSHA`), `GETDEL`, and TTL commands |
| `nodemailer` | SMTP transport for local Mailpit dev adapter (`:1025`) |
| `resend` | Production email delivery adapter behind `MailerPort` |

### Observability
| Package | Purpose |
| :--- | :--- |
| `nestjs-pino`, `pino`, `pino-http` | High-throughput structured JSON logging with `X-Request-Id` and header/body redaction |
| `pino-pretty` (dev only) | Human-readable local logs |

### Testing & Tooling
| Package | Purpose |
| :--- | :--- |
| `jest`, `ts-jest` (types), `@swc/core`, `@swc/jest` | Fast Jest execution with full `emitDecoratorMetadata` support |
| `@nestjs/testing` | Testing module factory and DI overrides |
| `supertest`, `@types/supertest` | HTTP/cookie/header integration & attack simulation tests |
| `eslint`, `prettier` | Static lint & formatting |

### Infrastructure (Docker Compose)
| Service | Image | Ports | Role |
| :--- | :--- | :--- | :--- |
| `postgres` | `postgres:16-alpine` | `5432` | Primary source of truth |
| `redis` | `redis:7-alpine` | `6379` | Ephemeral TTL state (rate limits, OIDC txns, denylist, perm cache) |
| `mailpit` | `axllent/mailpit` | `1025` (SMTP), `8025` (UI) | Local email capture with zero external API keys |

> **Explicitly excluded:** `class-validator` / `class-transformer` (replaced by `zod` + `nestjs-zod`), `@nestjs/passport` / `passport-*` (replaced by explicit `jose` + `openid-client` guards/services), `vite` (frontend bundler — replaced by Jest + `@swc/jest` for testing).

---

## Architecture Decision Records (ADRs)

### ADR-001: NestJS with Express Adapter over Fastify
- **Context:** NestJS supports both `@nestjs/platform-express` and `@nestjs/platform-fastify`. An auth service relies heavily on cookie flags, CSRF middleware ordering, `Origin` checks, and HTTP integration tests.
- **Decision:** Use `@nestjs/platform-express`.
- **Trade-offs:** Slightly lower raw RPS ceiling than Fastify, which is irrelevant for an auth service bounded by `Argon2id` CPU cost and Postgres I/O. Gains mature `cookie-parser`, `helmet`, Swagger, and `supertest` compatibility with zero adapter quirks.

### ADR-002: Prisma ORM + Explicit Row Locking for Refresh Rotation
- **Context:** Prisma is widely recognized and gives clean migrations + generated types, but it does not expose a native `.forUpdate()` query builder method. Concurrent refresh requests from two browser tabs will race and falsely trigger refresh-token reuse revocation without row-level locking.
- **Decision:** Keep Prisma as the ORM for all standard CRUD/queries, and execute the refresh-token rotation lookup using a parameterized `$queryRaw` `SELECT ... FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE` inside `prisma.$transaction`.
- **Trade-offs:** One small repository method uses parameterized raw SQL instead of fluent Prisma calls. Gains strong type safety everywhere else and guaranteed race-free refresh rotation without lock-escalation deadlocks.

### ADR-003: PostgreSQL (Source of Truth) vs Redis (Ephemeral TTL State Only)
- **Context:** Marking Redis "optional" encourages brittle in-memory `Map()` fallbacks that break across multiple replicas and behave differently in production.
- **Decision:** Make Redis 7 a required runtime dependency strictly scoped to ephemeral, TTL-bounded state:
  - Sliding-window rate-limit sorted sets (`rl:*`, TTL = window size).
  - OIDC transaction records (`oidc:state:*`, TTL = 5m, single-use `GETDEL`).
  - Revoked session denylist (`revoked:sid:*`, TTL <= 15m access-token lifetime).
  - Effective resolved permission map (`rbac:effective:*`, TTL = 5m, invalidated on role/permission/scope change).
  All durable identity, session, token-chain, scoped RBAC, team, and audit records live exclusively in PostgreSQL.
- **Trade-offs:** One extra container in Docker Compose. Gains multi-instance correctness, zero stale permanent state in Redis, and clean separation of durability concerns.

### ADR-004: `jose` (`RS256` + JWKS) + `openid-client` over `@nestjs/passport`
- **Context:** `@nestjs/passport` hides token extraction, OAuth state/PKCE handling, error formatting, and callback linking inside strategy abstractions that obscure security bugs and complicate testing.
- **Decision:** Use `jose` for `RS256` JWT signing/verification + `/.well-known/jwks.json` and `openid-client` for Google OIDC discovery, PKCE (`S256`), `state`/`nonce` validation, and JWKS verification, wrapped in thin explicit NestJS guards and services.
- **Trade-offs:** Slightly more explicit boilerplate (~150 LOC). Gains complete visibility over every security check, trivial unit mocking, zero Passport session coupling, and strong interview clarity.

### ADR-005: `nestjs-zod` over `class-validator` / `class-transformer`
- **Context:** `class-validator` duplicates runtime schemas, TS types, and Swagger decorators across classes and struggles with strict cross-field refinements and env parsing.
- **Decision:** Use `zod` + `nestjs-zod` as the single source of truth for request DTOs, environment validation, and OpenAPI schema generation.
- **Trade-offs:** Minor learning curve with `createZodDto()`. Eliminates schema/type drift and removes `class-transformer` prototype-pollution/implicit-coercion footguns.

### ADR-006: `MailerPort` Abstraction (Mailpit Dev, Resend Prod, InMemory Test)
- **Context:** Hardcoding Resend breaks local development and reviewer onboarding because free-tier Resend restricts sending to unverified recipients.
- **Decision:** Define a `MailerPort` abstract class/interface with three DI adapters selected via `MAIL_PROVIDER`:
  - `mailpit` (default in dev/Docker): SMTP to `mailpit:1025`, inspect emails at `http://localhost:8025`.
  - `resend` (prod): HTTP API using `RESEND_API_KEY` + verified `MAIL_FROM`.
  - `memory` (tests): captures emails in memory so Jest tests can extract verification/reset tokens deterministically.
- **Trade-offs:** Minimal adapter boilerplate. Guarantees zero-key local runs and deterministic CI tests.

### ADR-007: Jest + `@swc/jest` over Vitest
- **Context:** NestJS DI relies on TypeScript `emitDecoratorMetadata`. Default Vitest (`esbuild`) strips decorator metadata, forcing extra plugins (`unplugin-swc`) and config tweaks.
- **Decision:** Use Jest with `@swc/jest` transform for fast TypeScript compilation with full decorator metadata support.
- **Trade-offs:** Different runner than `mysql-mcp` (Vitest). Zero NestJS DI compatibility issues and faster cold startup than stock `ts-jest`.

### ADR-008: Hybrid Auth (`HttpOnly` Cookie + Optional `Bearer`), Refresh Cookie-Only
- **Context:** Browsers should keep tokens in `HttpOnly` cookies (mitigating XSS exfiltration), while CLIs, mobile apps, and downstream API callers typically pass `Authorization: Bearer <access_token>`.
- **Decision:** Accept the **access token** from either the `access_token` `HttpOnly` cookie or the `Authorization: Bearer` header (never fall back silently when both are malformed; prefer header if explicitly present). Keep the **refresh token** strictly inside an `HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth` cookie — never returned in JSON response bodies.
- **Trade-offs:** Pure mobile native clients without cookie jars would need a dedicated future flow; for web + API clients, this maximizes XSS resistance while keeping microservices easy to call.

### ADR-009: Dynamic Scopes (`scopes` Table with Rank Gaps) + `ScopeEvaluatorRegistry` + Multi-Role `PermissionResolver`
- **Context:** Flat permissions (`users:read`) cannot express *"whose data?"* (`own` vs `team` vs `all`), while hardcoded SQL `CHECK (scope IN ('own', 'team', 'all'))` enums lock the schema to one organizational model. Conversely, dropping `user_roles` to avoid multi-role conflicts removes real-world RBAC semantics (e.g., an employee who is also a team manager or has an explicit restricted role).
- **Decision:** Keep multi-role `user_roles`, store dynamic scopes in a `scopes (id, code UNIQUE, rank UNIQUE)` table seeded with rank gaps (`own=10`, `team=20`, `all=100`), attach `effect ('allow'|'deny')` + `scope_id` to `role_permissions`, resolve conflicts in a pure rank-based `PermissionResolver` (explicit `deny` beats all `allow`s; otherwise `max(scope.rank)`), and enforce scopes through a pluggable `ScopeEvaluatorRegistry` (built-in `own`, `team` via `teams`/`team_members`, and `all`). Expose `POST /api/v1/rbac/evaluate` so downstream microservices can consume dynamic scopes (e.g. `department=30`) without migrating `auth-service`.
- **Trade-offs:** Adds 3 small tables (`scopes`, `teams`, `team_members`) and ~45 LOC of pure resolver logic compared to flat RBAC, while explicitly avoiding recursive org-chart CTEs, ReBAC graphs, and custom policy DSLs. Gains zero-migration scope extensibility and deterministic multi-role conflict resolution.
