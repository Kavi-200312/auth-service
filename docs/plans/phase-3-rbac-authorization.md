# Phase 3 — Dynamic Scoped RBAC & User Admin

## Goal & Prerequisites
Wire real authentication and dynamic scoped authorization across the API: `JwtAuthGuard` (hybrid cookie/Bearer + Redis revocation check), pure rank-based `PermissionResolver` (multi-role conflict engine), pluggable `ScopeEvaluatorRegistry` (`own`, `team`, `all`), Redis `EffectivePermissionMap` caching with immediate invalidation, scoped session/user enforcement, and `/users` + `/rbac` admin endpoints (`/scopes`, `/teams`, `/roles`, `/evaluate`).

**Prerequisites:** Phase 2 complete and verified.

## Files to Create / Modify
- `src/common/decorators/{public.decorator.ts,current-user.decorator.ts,require-permissions.decorator.ts}`
- `src/common/guards/{jwt-auth.guard.ts,permission.guard.ts}`
- `src/modules/rbac/{rbac.module.ts,rbac.controller.ts,rbac.service.ts,rbac.repository.ts}`
- `src/modules/rbac/permission-resolver.ts` (pure function: default deny → explicit `deny` wins → widest `allow` by `max(scope.rank)`)
- `src/modules/rbac/scope-evaluator.registry.ts` (Strategy registry mapping scope code → evaluator)
- `src/modules/rbac/evaluators/{own,team,all}.scope-evaluator.ts`
- `src/modules/rbac/dto/{create-scope,create-role,set-role-permissions,set-user-roles,create-team,set-team-members,evaluate-policy}.dto.ts`
- `src/modules/users/{users.module.ts,users.controller.ts,users.service.ts,users.repository.ts}`
- `src/modules/users/dto/{update-profile.dto.ts,change-password.dto.ts,update-user-status.dto.ts,list-users.dto.ts}`
- Modify `src/app.module.ts` to register `APP_GUARD` for `JwtAuthGuard` and `PermissionGuard` (order matters).
- Modify `src/modules/auth/auth.controller.ts`, `jwks.controller.ts`, and `health.controller.ts` to mark public routes with `@Public()`.
- Modify `src/modules/sessions/sessions.controller.ts` and `sessions.service.ts` to enforce `@RequirePermissions('sessions:read' | 'sessions:revoke')` via `ScopeEvaluatorRegistry` (`own` / `team` / `all`).
- `test/unit/{permission-resolver.spec.ts,permission.guard.spec.ts}`, `test/integration/rbac.e2e-spec.ts`

## Implementation Details
- **`JwtAuthGuard`:**
  - Bypass when handler/class has `@Public()`.
  - Extract token: check `Authorization: Bearer <token>` first; if absent, fall back to `access_token` cookie.
  - Verify via `JwtKeyService.verifyAccessToken(token)`.
  - Check Redis in one batched `MGET` (`revoked:sid:<sid>`, `revoked:user:<sub>`).
    - If `revoked:sid:<sid>` exists → `401 ERR_SESSION_REVOKED`.
    - If `revoked:user:<sub>` holds epoch seconds >= `claims.iat` → `401 ERR_SESSION_REVOKED`.
    - If Redis throws → fail closed with `503 ERR_SERVICE_UNAVAILABLE`.
  - Attach `AuthenticatedUser` (`id`, `sessionId`, `roles`, `tokenVersion`, `authSource: 'cookie' | 'bearer'`) to `req.user`.
- **`PermissionResolver` (Pure, Zero I/O, ~45 LOC):**
  - Input: `RawRoleGrant[]` (`{ roleName, permissionCode, effect: 'allow' | 'deny', scopeCode, scopeRank }`).
  - Rules: (1) Default Deny, (2) Any `deny` on a permission code blocks that permission completely, (3) Otherwise pick the `allow` grant with the highest `scopeRank`.
  - Output: `EffectivePermissionMap` (`Record<string, { scope: string; rank: number; matchedRole: string }>`).
- **`PermissionGuard` (Phase A — Coarse Check):**
  - Read `@RequirePermissions()` metadata; if empty, allow.
  - Look up `EffectivePermissionMap` in Redis (`rbac:effective:<userId>`, TTL 300s). On miss, run raw-grants query (see [04-database-schema.sql](../04-database-schema.sql)), invoke `PermissionResolver`, and cache JSON.
  - Require every declared permission (`403 ERR_FORBIDDEN` if missing/denied); attach `req.resolvedScopes` for downstream evaluators.
- **`ScopeEvaluatorRegistry` (Phase B — Fine Scope Check):**
  - Built-in evaluators: `own` (`targetUserId === actorId`), `team` (shared `team_id` via `team_members`), `all` (unrestricted).
  - Unregistered custom scopes (e.g., `department=30` added via `POST /rbac/scopes`) are still resolved by rank and returned from `POST /rbac/evaluate` for downstream microservices.
- **Cache Invalidation (Outside DB Transaction):**
  - `PUT /api/v1/rbac/users/:id/roles` → `DEL rbac:effective:<id>`.
  - `PUT /api/v1/rbac/roles/:id/permissions` → query `user_roles` by `role_id` and delete those exact `rbac:effective:<uid>` keys in a Redis pipeline (never `KEYS *` / `SCAN` in hot paths).
- **RBAC Admin Endpoints:** `/scopes` (`GET`, `POST`), `/roles` (`GET`, `POST`, `PUT /:id/permissions`), `/users/:id/roles` (`PUT`), `/teams` (`GET`, `POST`, `PUT /:id/members`), `/evaluate` (`POST` policy debugger returning `{ allowed, scope, rank, matchedRole, reason }`).
- **Users Endpoints:**
  - `GET /me` returns profile + `roles` + resolved `effectivePermissions` + `hasPassword`.
  - `PATCH /me` updates `displayName`.
  - `POST /me/password` verifies `currentPassword` (if `password_hash` exists), updates hash, increments `token_version`, revokes all other sessions, sets Redis `revoked:user:<id>`.
  - `GET /` (`users:read`) uses scope-filtered bounded keyset pagination (`limit` max `100`).
  - `PATCH /:id/status` (`users:write`): suspending sets `status = 'suspended'`, revokes all active sessions, bumps `token_version`, sets Redis `revoked:user:<id>`.

## Test Matrix
1. `permission-resolver.spec.ts`: empty grants → empty map (default deny); `user(own)` + `manager(team)` → `team (20)`; `manager(allow, team)` + `restricted(deny, all)` → denied; custom dynamic scope `department (30)` beats `team (20)` and loses to `all (100)` with zero code changes.
2. `permission.guard.spec.ts`: allows when all permissions present and attaches `resolvedScopes`; rejects `403` when denied/missing; populates Redis `rbac:effective:<id>` on miss; skips DB on cache hit.
3. `rbac.e2e-spec.ts`: `user` gets `403` on `/rbac/*`; `manager` sees/revokes teammate's session (`200`/`204`) but gets `403` on different team's session; `POST /rbac/scopes` adds `department (30)` dynamically without migration; `POST /rbac/evaluate` explains multi-role resolution; assigning roles invalidates cache immediately; suspending a user invalidates unexpired access JWT immediately; `Authorization: Bearer` works on `/users/me`.

## Verification Command
```bash
npm run typecheck && npm run build && npm test
```
