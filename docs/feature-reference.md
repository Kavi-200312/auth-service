# Feature Reference — Living Engineering Guide

Concise map of every implemented module, database pattern, Redis key, and security invariant in `auth-service`.

## Module Entry Points

| Module | Key Files | Responsibility |
| :--- | :--- | :--- |
| **Config** | [env.schema.ts](../src/config/env.schema.ts), [config.service.ts](../src/config/config.service.ts) | Fail-fast Zod validation of all environment variables and typed getters |
| **Common** | [constants/](../src/common/constants/auth.constants.ts), [auth.types.ts](../src/common/types/auth.types.ts), [app.exception.ts](../src/common/errors/app.exception.ts), [global-exception.filter.ts](../src/common/filters/global-exception.filter.ts) | Centralized constants, error envelope, shared types, decorators, exception mapping |
| **Guards** | [rate-limit.guard.ts](../src/common/guards/rate-limit.guard.ts), [csrf.guard.ts](../src/common/guards/csrf.guard.ts), [jwt-auth.guard.ts](../src/common/guards/jwt-auth.guard.ts), [permission.guard.ts](../src/common/guards/permission.guard.ts) | Ordered edge-to-RBAC pipeline: Rate Limit -> CSRF -> JWT -> Permission |
| **Infra** | [prisma.service.ts](../src/infrastructure/prisma/prisma.service.ts), [prisma-error.util.ts](../src/infrastructure/prisma/prisma-error.util.ts), [redis.service.ts](../src/infrastructure/redis/redis.service.ts), [sliding-window.lua](../src/infrastructure/redis/lua/sliding-window.lua), [logger.module.ts](../src/infrastructure/logger/logger.module.ts), [mailer.module.ts](../src/infrastructure/mailer/mailer.module.ts) | DB/Redis lifecycle, Lua limiter script, Pino redaction, pluggable mailer adapters |
| **Health** | [health.controller.ts](../src/modules/health/health.controller.ts) | `GET /health/live` and `GET /health/ready` (`@SkipRateLimit()`, bounded 2s pings) |
| **Auth & JWKS** | [auth.controller.ts](../src/modules/auth/auth.controller.ts), [jwks.controller.ts](../src/modules/auth/jwks.controller.ts), [auth.service.ts](../src/modules/auth/auth.service.ts), [auth.repository.ts](../src/modules/auth/auth.repository.ts), [password.service.ts](../src/modules/auth/services/password.service.ts), [jwt-key.service.ts](../src/modules/auth/services/jwt-key.service.ts), [token.service.ts](../src/modules/auth/services/token.service.ts), [cookie.helper.ts](../src/modules/auth/services/cookie.helper.ts) | Argon2id, RS256 signing/JWKS rotation, opaque tokens, `FOR UPDATE` refresh rotation, auth lifecycle |
| **Sessions** | [sessions.controller.ts](../src/modules/sessions/sessions.controller.ts), [sessions.service.ts](../src/modules/sessions/sessions.service.ts), [sessions.repository.ts](../src/modules/sessions/sessions.repository.ts) | Scoped active session listing & revocation + Redis `revoked:sid` |
| **OAuth / OIDC** | [oidc.controller.ts](../src/modules/oidc/oidc.controller.ts), [oidc.service.ts](../src/modules/oidc/oidc.service.ts), [oidc.repository.ts](../src/modules/oidc/oidc.repository.ts), [oidc-transaction.store.ts](../src/modules/oidc/oidc-transaction.store.ts), [providers/base-oauth.provider.ts](../src/modules/oidc/providers/base-oauth.provider.ts), [providers/base-oidc.provider.ts](../src/modules/oidc/providers/base-oidc.provider.ts), [providers/google-oidc.provider.ts](../src/modules/oidc/providers/google-oidc.provider.ts), [providers/github-oauth.provider.ts](../src/modules/oidc/providers/github-oauth.provider.ts), [providers/oauth-provider.registry.ts](../src/modules/oidc/providers/oauth-provider.registry.ts) | Two-tier `BaseOAuthProvider` / `BaseOidcProvider`, DI `OAuthProviderRegistry`, Google OIDC + GitHub OAuth 2.0, provider-bound `GETDEL` state, safe linking, last-method guard |
| **RBAC** | [rbac.controller.ts](../src/modules/rbac/rbac.controller.ts), [rbac.service.ts](../src/modules/rbac/rbac.service.ts), [rbac.repository.ts](../src/modules/rbac/rbac.repository.ts), [permission-resolver.ts](../src/modules/rbac/permission-resolver.ts), [scope-evaluator.registry.ts](../src/modules/rbac/scope-evaluator.registry.ts), [evaluators/](../src/modules/rbac/evaluators/team.scope-evaluator.ts) | Dynamic scopes/roles/permissions/teams, pure rank resolver, cached effective map, policy debugger |
| **Users** | [users.controller.ts](../src/modules/users/users.controller.ts), [users.service.ts](../src/modules/users/users.service.ts), [users.repository.ts](../src/modules/users/users.repository.ts) | `/me`, profile update, password change keeping caller session alive, scoped user list, suspend |
| **Audit** | [audit.controller.ts](../src/modules/audit/audit.controller.ts), [audit.service.ts](../src/modules/audit/audit.service.ts), [audit.repository.ts](../src/modules/audit/audit.repository.ts), [audit-metadata.util.ts](../src/modules/audit/audit-metadata.util.ts) | Recursive secret-stripping audit writer + keyset-paginated `GET /api/v1/audit-logs` |

## Pro Prisma & PostgreSQL 16 Patterns Used

- **13-table normalized schema** ([prisma/schema.prisma](../prisma/schema.prisma), [0001_init/migration.sql](../prisma/migrations/0001_init/migration.sql)): `users`, `oauth_accounts`, `sessions` (no redundant `family_id`), `refresh_tokens`, `scopes`, `roles`, `permissions`, `role_permissions(effect, scope_id)`, `user_roles`, `teams`, `team_members`, `verification_tokens`, `audit_logs`.
- **Partial & sargable indexes:** `idx_sessions_user_active` (`WHERE revoked_at IS NULL`), `idx_refresh_tokens_session_active` (`WHERE revoked_at IS NULL`), `idx_verification_tokens_user_type_active` (`WHERE used_at IS NULL`), plus `CHECK` constraints (`chk_users_email_lowercase`, `chk_scopes_rank_positive`, effect/status/provider/type checks).
- **Single-row `FOR UPDATE` locking:** `AuthRepository` locks only the matching `refresh_tokens` row (`WHERE token_hash = $1 FOR UPDATE`) inside `prisma.runInTransaction` — never locking `users` or `sessions` unnecessarily.
- **Atomic single-use token consume (no TOCTOU):** `AuthRepository.consumeVerificationToken` uses `updateMany({ where: { id, usedAt: null }, data: { usedAt: now } })` and checks `result.count === 1` before allowing email verification or password reset.
- **Atomic `UPDATE ... RETURNING id`:** `UsersRepository.revokeOtherActiveSessions` revokes peer sessions (`id <> currentSessionId`) and returns only their IDs so `UsersService.changePassword` revokes peer `revoked:sid:*` entries without logging out the caller.
- **Explicit `tx` threading & short transactions:** Every repository method accepts optional `tx?: Prisma.TransactionClient`; Redis writes, mail delivery, and `AuditService.record` run strictly after commit.
- **Error translation:** [prisma-error.util.ts](../src/infrastructure/prisma/prisma-error.util.ts) maps `P2002` -> `409 ERR_CONFLICT` and `P2025` -> `404 ERR_NOT_FOUND` (no raw Prisma internals leaked).
- **Keyset pagination:** `AuditRepository.findManyKeyset` (`id < cursor ORDER BY id DESC LIMIT limit + 1`) and `UsersRepository.listUsersKeyset` (`id > cursor ORDER BY id ASC LIMIT limit + 1`) bound list queries cleanly without `OFFSET`.

## Dynamic `PermissionResolver` Rules

Implemented in pure zero-I/O [permission-resolver.ts](../src/modules/rbac/permission-resolver.ts):

1. **Default Deny:** Unmatched permission codes are denied (`403 ERR_FORBIDDEN`).
2. **Explicit `deny` Wins:** Any `effect = 'deny'` grant blocks that permission across all roles regardless of `allow` grants or scope rank.
3. **Widest `allow` Rank Wins:** Among `effect = 'allow'` grants, the highest `scope.rank` wins with zero hardcoded scope names.
4. **Two-Phase Enforcement:** `PermissionGuard` enforces coarse existence/denial via cached `EffectivePermissionMap` and attaches `req.resolvedScopes`; `ScopeEvaluatorRegistry` enforces row/query scope (`own`, `team`, `all`, or `evaluationMode: 'external'` for custom downstream scopes).

## Redis Key Catalog

| Key Pattern | TTL | Writer / Consumer | Purpose |
| :--- | :--- | :--- | :--- |
| `rl:<tier>:ip:<ip>` | Tier window | `RateLimitGuard` (Lua ZSET) | Per-IP sliding-window limit |
| `rl:<tier>:acct:<ip>:<sha256(email)>` | Tier window | `RateLimitGuard` (Lua ZSET) | Dual-key account+IP sliding-window limit |
| `oidc:state:<state>` | `300s` | `OidcTransactionStore` (`GETDEL`) | Single-use PKCE/nonce/`txnHash` transaction |
| `revoked:sid:<sid>` | `900s` | `AuthService`, `SessionsService`, `UsersService` / `JwtAuthGuard` | Immediate session access-JWT revocation |
| `revoked:user:<userId>` | `900s` | `AuthService`, `UsersService` / `JwtAuthGuard` | `tv:<minVersion>` revocation (prevents same-second lockout race; legacy epoch supported) for `logout-all`, password reset, suspend |
| `rbac:effective:<userId>` | `300s` | `RbacService` (`DEL` / chunked pipeline `UNLINK`) | Cached resolved permission map (never uses `KEYS *` / `SCAN`) |

## Core Security Invariants

- **Algorithm pinning:** `jose` verifies `RS256` only with explicit `iss`, `aud`, and `exp`.
- **Fail-closed Redis:** Rate limiter, OIDC state store, JWT revocation `MGET`, and RBAC cache reads return `503 ERR_SERVICE_UNAVAILABLE` on Redis failure.
- **Constant-time comparisons:** `crypto.timingSafeEqual` with explicit byte-length check on CSRF double-submit tokens and OIDC `txnHash`.
- **Zero-secret logging:** Pino `redact` paths cover auth headers, cookies, `set-cookie`, passwords, tokens, `codeVerifier`, `clientSecret`, and `apiKey`; `sanitizeAuditMetadata` recursively omits sensitive keys (including circular-safe traversal).
- **Enumeration safety:** Identical `401 ERR_INVALID_CREDENTIALS` + dummy Argon2id verify on login; `POST /forgot-password` always returns `202`.
- **Safe OIDC linking:** Existing-email conflicts require `email_verified === true`; otherwise `409 ERR_OIDC_EMAIL_UNVERIFIED`. Unlinking the last auth method on a passwordless account fails with `400 ERR_LAST_AUTH_METHOD`.
- **Deduplicated RBAC writes:** `RbacService.setUserRoles` and `setTeamMembers` deduplicate ID arrays before lookup/validation to prevent bogus `404` responses.
