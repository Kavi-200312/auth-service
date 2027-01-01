# 05 — API Contracts

**Base Path:** `/api/v1` (except health and `.well-known` discovery routes at root)  
**Content-Type:** `application/json`  
**Scalar API Reference** (jsDelivr bundle, schema at `/docs-json`) `GET /docs` (auto-generated from `nestjs-zod` DTOs)

---

## Response & Error Envelopes

### Success Envelope
Endpoints return clean typed JSON directly (or `{ data, nextCursor }` for keyset-paginated lists).

### Error Envelope
All non-2xx responses are formatted by `GlobalExceptionFilter`:

```json
{
  "error": {
    "code": "ERR_INVALID_CREDENTIALS",
    "message": "Invalid email or password",
    "requestId": "req_01J...",
    "details": []
  }
}
```

### Centralized Error Codes (`error.constants.ts`)

| Code | HTTP | Meaning |
| :--- | :--- | :--- |
| `ERR_VALIDATION_FAILED` | 400 | Zod schema validation failed (`details` lists fields) |
| `ERR_LAST_AUTH_METHOD` | 400 | Cannot unlink last OAuth provider when user has no password |
| `ERR_INVALID_TOKEN` | 400 | Verification or password-reset token invalid/expired/used |
| `ERR_INVALID_CREDENTIALS` | 401 | Wrong email or password (enumeration-safe) |
| `ERR_UNAUTHORIZED` | 401 | Missing, malformed, expired, or wrong-issuer/audience access JWT |
| `ERR_INVALID_REFRESH_TOKEN` | 401 | Missing, unknown, expired, or revoked refresh token |
| `ERR_TOKEN_REUSE_DETECTED` | 401 | Replayed refresh token; entire session token chain revoked |
| `ERR_SESSION_REVOKED` | 401 | Session was revoked (logout / reuse / admin / password reset) |
| `ERR_CSRF_INVALID` | 403 | Missing/mismatched `X-CSRF-Token` or disallowed `Origin`/`Referer` |
| `ERR_FORBIDDEN` | 403 | Authenticated user lacks required RBAC permission or ownership |
| `ERR_ACCOUNT_SUSPENDED` | 403 | User account status is `suspended` |
| `ERR_NOT_FOUND` | 404 | Target resource (user, role, session, linked account) not found |
| `ERR_CONFLICT` | 409 | Duplicate role/scope/team name or rank conflict |
| `ERR_OIDC_EMAIL_UNVERIFIED` | 409 | Existing email conflict where OIDC provider reports `email_verified !== true` |
| `ERR_OIDC_STATE_INVALID` | 401 | Missing, expired, replayed, or cookie-mismatched OIDC `state` |
| `ERR_RATE_LIMITED` | 429 | Sliding-window rate limit exceeded (`Retry-After` header set) |
| `ERR_SERVICE_UNAVAILABLE` | 503 | Postgres or Redis unavailable (fail-closed) |
| `ERR_INTERNAL` | 500 | Unhandled server error (no SQL/stack leaked) |

---

## Cookie Specification

| Cookie Name | `HttpOnly` | `Secure` | `SameSite` | `Path` | TTL | Purpose |
| :--- | :---: | :---: | :---: | :--- | :--- | :--- |
| `access_token` | Yes | Prod (`NODE_ENV=production`) | `Lax` | `/` | 15m | Short-lived `RS256` JWT |
| `refresh_token` | Yes | Prod | `Lax` | `/api/v1/auth` | 7d | Opaque rotating refresh token |
| `csrf_token` | **No** (JS reads to echo) | Prod | `Lax` | `/` | 7d | Double-submit token echoed in `X-CSRF-Token` |
| `oidc_txn` | Yes | Prod | `Lax` | `/api/v1/auth/oidc` | 5m | Anti-login-CSRF handle bound to Redis `state` |

---

## Endpoints

### Health & Discovery (Root)
| Method | Path | Auth | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/health/live` | Public | Returns `{ status: 'ok' }` when process is up |
| `GET` | `/health/ready` | Public | Pings Postgres (`SELECT 1`) and Redis (`PING`); `503` if down |
| `GET` | `/.well-known/jwks.json` | Public | Publishes active (and optional previous) RSA public keys with `kid` |

### Auth (`/api/v1/auth`)
| Method | Path | Auth / CSRF | Request Body / Notes | Success |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/csrf-token` | Public | Issues/refreshes `csrf_token` cookie and returns `{ csrfToken }` | `200` |
| `POST` | `/register` | Public / Origin check | `{ email, password, displayName }`. Creates user + `user` role + sends verification email via `MailerPort`. Returns safe generic payload (no enumeration). | `201` `{ message, userId }` |
| `POST` | `/verify-email` | Public / Origin check | `{ token }`. Marks `email_verified_at` and marks token used inside tx. | `200` `{ verified: true }` |
| `POST` | `/login` | Public / Origin check | `{ email, password }`. Sets `access_token`, `refresh_token`, `csrf_token` cookies. Returns `{ user, csrfToken }` (refresh token never in JSON). | `200` |
| `POST` | `/refresh` | Refresh cookie / CSRF | Rotates refresh token inside `FOR UPDATE` tx. On reuse, revokes whole `session_id` token chain + clears cookies + `401 ERR_TOKEN_REUSE_DETECTED`. | `200` `{ csrfToken }` |
| `POST` | `/logout` | Auth / CSRF | Revokes current session + refresh family + Redis `revoked:sid:<sid>`, clears auth cookies. | `204` |
| `POST` | `/logout-all` | Auth / CSRF | Revokes all active sessions for `user.id` + increments `token_version` + clears cookies. | `204` |
| `POST` | `/forgot-password` | Public / Origin check | `{ email }`. Always returns `202` regardless of whether email exists; sends reset email if active user found. | `202` |
| `POST` | `/reset-password` | Public / Origin check | `{ token, newPassword }`. Updates `password_hash`, bumps `token_version`, revokes all sessions, consumes token atomically. | `200` `{ reset: true }` |

### OAuth 2.0 / OIDC (`/api/v1/auth/oidc`)
| Method | Path | Auth / CSRF | Notes | Success |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/providers` | Public | Lists registered providers and enabled status (`{ providers: [{ provider, enabled }] }`). Declared above `:provider`. | `200` |
| `GET` | `/accounts` | Auth | Lists linked OAuth providers (`provider`, `providerEmail`, `linkedAt`). Declared above `:provider`. | `200` |
| `DELETE` | `/accounts/:provider` | Auth / CSRF | Unlinks provider; returns `400 ERR_LAST_AUTH_METHOD` if no password and no other provider. Declared above `:provider`. | `204` |
| `GET` | `/:provider` | Public | Supports `google` (OIDC) and `github` (OAuth 2.0). Generates `state`, `nonce`, PKCE `S256`, saves provider-bound record in Redis (5m), sets `oidc_txn` cookie, redirects. | `302` |
| `GET` | `/:provider/callback` | Public (`oidc_txn` cookie) | Consumes Redis state via `GETDEL`, enforces `record.provider === :provider`, verifies `oidc_txn` hash, exchanges code (Google JWKS ID token or GitHub `/user` + `/user/emails`), safely links/creates user, sets auth cookies, redirects to `OIDC_SUCCESS_REDIRECT_URL`. | `302` |

### Sessions (`/api/v1/sessions`)
| Method | Path | Auth / Permission | Notes | Success |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/` | Auth (`sessions:read`) | Scoped via `ScopeEvaluatorRegistry`: `own` returns caller's sessions, `team` returns team members' sessions, `all` returns all active sessions. | `200` |
| `DELETE` | `/:sessionId` | Auth (`sessions:revoke`) | Scoped revocation + Redis `revoked:sid`: `own` self only, `team` team members only, `all` any session. | `204` |

### Users (`/api/v1/users`)
| Method | Path | Auth / Permission | Notes | Success |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/me` | Auth | Returns current user profile, `roles`, resolved `effectivePermissions` (`{ [code]: { scope, rank } }`), `emailVerified`, `hasPassword`. | `200` |
| `PATCH` | `/me` | Auth / CSRF | `{ displayName }` — updates caller's profile. | `200` |
| `POST` | `/me/password` | Auth / CSRF | `{ currentPassword, newPassword }` — sets/changes password (if existing, verifies current password), bumps `token_version`, revokes other sessions. | `204` |
| `GET` | `/` | Auth (`users:read`) | Keyset/limit-bounded user listing filtered by resolved scope (`own`/`team`/`all`). `?cursor=&limit=20&status=`. | `200` |
| `PATCH` | `/:id/status` | Auth + CSRF (`users:write`) | `{ status: 'active' \| 'suspended' }` — suspending revokes all active sessions + bumps `token_version`. | `200` |

### RBAC (`/api/v1/rbac`)
| Method | Path | Auth / Permission | Notes | Success |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/scopes` | Auth (`roles:manage`) | Lists dynamic scopes ordered by `rank ASC`. | `200` |
| `POST` | `/scopes` | Auth + CSRF (`roles:manage`) | `{ code, rank, description }` — registers a new scope (e.g., `department`, rank `30`) with zero DB migrations. | `201` |
| `GET` | `/roles` | Auth (`roles:manage`) | Lists roles with attached `{ permissionCode, effect, scopeCode, rank }` grants. | `200` |
| `POST` | `/roles` | Auth + CSRF (`roles:manage`) | `{ name, description, grants: [{ permissionCode, effect, scopeCode }] }`. | `201` |
| `PUT` | `/roles/:id/permissions` | Auth + CSRF (`roles:manage`) | Replaces role grant set (`{ grants: [{ permissionCode, effect, scopeCode }] }`); invalidates Redis `rbac:effective:*` for affected users. | `200` |
| `PUT` | `/users/:id/roles` | Auth + CSRF (`roles:manage`) | Replaces user's multi-role set (`{ roleIds: [] }`); invalidates Redis `rbac:effective:<id>`. | `200` |
| `GET` | `/teams` | Auth (`roles:manage`) | Lists teams with member counts. | `200` |
| `POST` | `/teams` | Auth + CSRF (`roles:manage`) | `{ name, description }`. | `201` |
| `PUT` | `/teams/:id/members` | Auth + CSRF (`roles:manage`) | Replaces team member list (`{ userIds: [] }`). | `200` |
| `POST` | `/evaluate` | Auth (`roles:manage`) | Policy debugger & downstream evaluator: `{ userId, permissionCode, targetUserId? }` → `{ allowed, scope, rank, matchedRole, reason }`. | `200` |

### Audit Logs (`/api/v1/audit-logs`)
| Method | Path | Auth / Permission | Notes | Success |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/` | Auth (`audit:read`) | Scoped (`team` filters to team actors, `all` unrestricted), keyset-paginated (`?cursor=<id>&limit=50&action=&actorId=`). Max `limit=100`. | `200` |

---

## Rate-Limit Tiers (Redis Lua Sliding Window)

| Tier | Applies To | Limit | Window | Key Strategy |
| :--- | :--- | :---: | :---: | :--- |
| `login` | `POST /auth/login` | 5 | 60s | Dual check: `rl:login:ip:<ip>` (20/60s) + `rl:login:acct:<ip>:<sha256(email)>` (5/60s) |
| `register` | `POST /auth/register` | 5 | 15m | `rl:register:ip:<ip>` |
| `forgot_password` | `POST /auth/forgot-password` | 3 | 15m | Dual check: `rl:forgot:ip:<ip>` (10/15m) + `rl:forgot:acct:<sha256(email)>` (3/15m) |
| `refresh` | `POST /auth/refresh` | 30 | 60s | `rl:refresh:ip:<ip>` |
| `oidc` | `GET /auth/oidc/google*` | 15 | 60s | `rl:oidc:ip:<ip>` |
| `default` | All other `/api/v1/*` | 120 | 60s | `rl:default:ip:<ip>` |

---

## RBAC Permission Matrix (Seeded Roles & Dynamic Scopes)

| Permission | `user` | `manager` | `admin` |
| :--- | :---: | :---: | :---: |
| `users:read` | `own (10)` | `team (20)` | `all (100)` |
| `sessions:read` | `own (10)` | `team (20)` | `all (100)` |
| `sessions:revoke` | `own (10)` | `team (20)` | `all (100)` |
| `audit:read` | — | `team (20)` | `all (100)` |
| `users:write` | — | — | `all (100)` |
| `roles:manage` | — | — | `all (100)` |

---

## Key Security & Edge Scenarios

| Scenario | Expected HTTP | Expected `error.code` |
| :--- | :---: | :--- |
| Replay already-rotated refresh token | `401` | `ERR_TOKEN_REUSE_DETECTED` (entire `session_id` chain revoked) |
| Two tabs refresh same cookie concurrently | `200` then `401` | Winner rotates; loser triggers deterministic reuse handling |
| Login with wrong password vs unknown email | `401` | `ERR_INVALID_CREDENTIALS` (identical message) |
| 6th failed login for same email+IP in 60s | `429` | `ERR_RATE_LIMITED` + `Retry-After` |
| `POST /api/v1/auth/logout` with cookie, no `X-CSRF-Token` | `403` | `ERR_CSRF_INVALID` |
| `POST /api/v1/auth/logout` with spoofed `Origin` | `403` | `ERR_CSRF_INVALID` |
| Google callback with mismatched/replayed `state` | `401` | `ERR_OIDC_STATE_INVALID` |
| Google callback matches existing email, `email_verified=false` | `409` | `ERR_OIDC_EMAIL_UNVERIFIED` |
| `user` role calls `PUT /api/v1/rbac/users/:id/roles` | `403` | `ERR_FORBIDDEN` |
| `manager` revokes session of user in a *different* team | `403` | `ERR_FORBIDDEN` |
| User holds `user` (`own`) + `manager` (`team`) on `users:read` | `200` | Resolved scope = `team (20)` (`max(rank)`) |
| User holds `manager` (`allow, team`) + restricted role (`deny, all`) on `audit:read` | `403` | `ERR_FORBIDDEN` (explicit `deny` always wins) |
| Access JWT signed with wrong key, `HS256`, or wrong `aud` | `401` | `ERR_UNAUTHORIZED` |
| Revoked session's still-unexpired access JWT | `401` | `ERR_SESSION_REVOKED` |
| Unlink Google on OAuth-only user (`password_hash = NULL`) | `400` | `ERR_LAST_AUTH_METHOD` |
