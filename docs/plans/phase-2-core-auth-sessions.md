# Phase 2 — Core Auth, Tokens & Sessions

## Goal & Prerequisites
Implement end-to-end local authentication: `Argon2id` password hashing, `RS256` JWT signing + `/.well-known/jwks.json`, `MailerPort` abstraction, register/email-verify/forgot-reset flows, login, atomic rotating refresh tokens with family reuse revocation, and session listing/revocation.

**Prerequisites:** Phase 1 complete and verified.

## Files to Create / Modify
- `src/infrastructure/mailer/{mailer.port.ts,mailpit-mailer.adapter.ts,resend-mailer.adapter.ts,in-memory-mailer.adapter.ts,mailer.module.ts}`
- `src/modules/sessions/{sessions.module.ts,sessions.controller.ts,sessions.service.ts,sessions.repository.ts}`
- `src/modules/auth/auth.module.ts`
- `src/modules/auth/{auth.controller.ts,jwks.controller.ts}`
- `src/modules/auth/auth.service.ts`
- `src/modules/auth/auth.repository.ts`
- `src/modules/auth/dto/{register,login,verify-email,forgot-password,reset-password}.dto.ts` (Zod schemas via `createZodDto`)
- `src/modules/auth/services/{password.service.ts,jwt-key.service.ts,token.service.ts,cookie.helper.ts}`
- `test/setup/keypair.fixture.ts`
- `test/unit/{password.service.spec.ts,jwt-key.service.spec.ts,token.service.spec.ts}`
- `test/integration/auth-lifecycle.e2e-spec.ts`

## Implementation Details
- **`PasswordService`:** `argon2.hash` / `argon2.verify` with `type: argon2.argon2id`, `memoryCost: 65536`, `timeCost: 3`, `parallelism: 1`.
- **`JwtKeyService`:** Loads `JWT_PRIVATE_KEY_PEM` + `JWT_KEY_ID` and optional `JWT_PREVIOUS_PUBLIC_KEY_PEM` + `JWT_PREVIOUS_KEY_ID` using `jose` (`importPKCS8`, `importSPKI`, `exportJWK`). Exposes `signAccessToken(claims)` (`RS256`, 15m TTL), `verifyAccessToken(token)` (strictly `algorithms: ['RS256']`, `issuer`, `audience`, resolves key by `kid`), and `getPublicJwks()`.
- **`TokenService`:** Generates 32-byte random base64url opaque tokens; `hashOpaqueToken(raw)` returns lowercase SHA-256 hex digest.
- **`MailerPort`:** DI token selected by `MAIL_PROVIDER` (`mailpit` via `nodemailer`, `resend` via `resend`, `memory` storing `{ to, subject, token, html }[]` for tests).
- **Cookie Helper:** Centralizes `setAuthCookies`, `setCsrfCookie`, and `clearAuthCookies` using `auth.constants.ts` (refresh cookie strictly `HttpOnly`, `SameSite=Lax`, `Path=/api/v1/auth`, `Secure` in prod).
- **5-Step Refresh Rotation (`auth.service.ts`):**
  1. Hash incoming raw refresh cookie (`SHA-256`).
  2. Begin `prisma.$transaction`: execute `$queryRaw` `SELECT ... FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE`.
  3. Reject unknown/expired tokens (`401 ERR_INVALID_REFRESH_TOKEN`).
  4. If `used_at != null || revoked_at != null`: revoke all active rows for `session_id` in `refresh_tokens` and revoke `sessions` (`WHERE id = $session_id`), commit, then **outside tx** write `revoked:sid:<sid>` to Redis (TTL 900s), clear cookies, and throw `401 ERR_TOKEN_REUSE_DETECTED`.
  5. Otherwise insert child token (same `session_id`), mark old row `used_at = now()` and `replaced_by_id = new.id`, update `sessions.last_used_at = now()`, commit, return fresh access JWT + new refresh token.
- **Account Enumeration Safety:** Unknown email and wrong password both return `401 ERR_INVALID_CREDENTIALS`; `POST /forgot-password` always returns `202`. Resetting a password increments `users.token_version` and revokes all active sessions + sets Redis `revoked:user:<userId>` marker.
- **Session Endpoints:** `GET /api/v1/sessions` returns active non-revoked sessions with `isCurrent`; `DELETE /api/v1/sessions/:sessionId` revokes session + its `session_id` refresh-token chain + Redis `revoked:sid:<sid>`. (Full scoped guard enforcement wired in Phase 3; design clean method signatures now.)

## Test Matrix
1. `password.service.spec.ts`: hashes with `$argon2id$`, verifies matching password, rejects wrong password.
2. `jwt-key.service.spec.ts`: signs/verifies `RS256`, rejects tampered payload / wrong `aud` / wrong `iss` / `HS256` token, verifies old token during key rotation via `JWT_PREVIOUS_PUBLIC_KEY_PEM`, serves valid JWKS JSON.
3. `auth-lifecycle.e2e-spec.ts`: register → verify email via `InMemoryMailerAdapter` token → login sets cookies (no refresh token in JSON body) → refresh rotates cookie → replaying old refresh token revokes whole `session_id` chain (`401 ERR_TOKEN_REUSE_DETECTED`) → forgot/reset password revokes prior sessions → logout-all clears all sessions.

## Verification Command
```bash
npm run typecheck && npm run build && npm test
```
