# Phase 4 — Google OIDC & Account Linking

## Goal & Prerequisites
Add secure "Continue with Google" login using `openid-client` (Authorization Code + PKCE `S256` + `state` + `nonce`), Redis single-use transaction state bound to an `HttpOnly` cookie, cryptographic ID-token verification via Google's JWKS, safe `email_verified` account linking, and linked-account management.

**Prerequisites:** Phase 3 complete and verified.

## Files to Create / Modify
- `src/modules/oidc/oidc.module.ts`
- `src/modules/oidc/oidc.controller.ts`
- `src/modules/oidc/oidc.service.ts`
- `src/modules/oidc/oidc.repository.ts`
- `src/modules/oidc/oidc-transaction.store.ts` (Redis `oidc:state:<state>` with `SET EX 300` & `GETDEL`)
- `src/modules/oidc/google-oidc.provider.ts` (DI-friendly wrapper around `openid-client` so tests can stub Google Discovery/JWKS cleanly)
- `test/integration/oidc.e2e-spec.ts`

## Implementation Details
- **Start Flow (`GET /api/v1/auth/oidc/google` — `@Public()`):**
  - Generate `state`, `nonce`, `codeVerifier` (`openid-client` helpers), `S256` `codeChallenge`, and random `oidcTxn`.
  - Store `{ nonce, codeVerifier, txnHash: sha256(oidcTxn), createdAt }` in Redis under `oidc:state:<state>` (`EX 300`).
  - Set `oidc_txn` cookie (`HttpOnly`, `SameSite=Lax`, `Path=/api/v1/auth/oidc`, `maxAge: 300_000`, `Secure` in prod).
  - Redirect (`302`) to Google authorization URL requesting `openid email profile`.
- **Callback Flow (`GET /api/v1/auth/oidc/google/callback` — `@Public()`):**
  - Validate `code` and `state` query params and presence of `oidc_txn` cookie.
  - Atomically consume Redis record with `GETDEL oidc:state:<state>`; if missing → clear cookie + `401 ERR_OIDC_STATE_INVALID`.
  - Verify `timingSafeEqual(sha256(oidc_txn), record.txnHash)`; clear `oidc_txn` cookie regardless of outcome.
  - Exchange code using `codeVerifier`, validate ID token signature/issuer/audience/expiry/`nonce` via `openid-client` against Google JWKS.
  - **Safe Account Linking (inside `prisma.$transaction`):**
    1. Existing `oauth_accounts(provider='google', provider_user_id=sub)` → load user, fail `403 ERR_ACCOUNT_SUSPENDED` if suspended.
    2. Else check `users` by lowercase email:
       - Not found → require `email_verified === true` (else `409 ERR_OIDC_EMAIL_UNVERIFIED`), create `users` (`password_hash = null`, `email_verified_at = now()`), create `oauth_accounts`, assign `user` role.
       - Found → require `email_verified === true` (else `409 ERR_OIDC_EMAIL_UNVERIFIED`), insert `oauth_accounts` link for existing user.
    3. Create `sessions` + initial `refresh_tokens` row in the same transaction.
  - Set `access_token`, `refresh_token`, `csrf_token` cookies and redirect (`302`) to `OIDC_SUCCESS_REDIRECT_URL`.
- **Linked Accounts Management:**
  - `GET /api/v1/auth/oidc/accounts` returns user's linked providers.
  - `DELETE /api/v1/auth/oidc/accounts/:provider` checks inside tx: if `user.passwordHash === null` and linked provider count `<= 1`, throw `400 ERR_LAST_AUTH_METHOD`.

## Test Matrix
1. `oidc.e2e-spec.ts` (with mocked `GoogleOidcProvider`):
   - `GET /google` sets `oidc_txn` cookie, stores Redis record with 5m TTL, redirects with `code_challenge_method=S256`, `state`, and `nonce`.
   - Callback with missing/replayed/expired `state` returns `401 ERR_OIDC_STATE_INVALID`.
   - Callback with valid `state` but wrong `oidc_txn` cookie returns `401 ERR_OIDC_STATE_INVALID`.
   - Callback for new Google user (`email_verified: true`) creates user with `password_hash = null`, assigns `user` role, links `oauth_accounts`, issues cookies.
   - Callback matching existing local email with `email_verified: false` returns `409 ERR_OIDC_EMAIL_UNVERIFIED` and does NOT link or issue cookies.
   - Callback matching existing local email with `email_verified: true` safely links account and signs in.
   - Unlinking Google on OAuth-only user fails `400 ERR_LAST_AUTH_METHOD`; succeeds after setting a password via `POST /users/me/password`.

## Verification Command
```bash
npm run typecheck && npm run build && npm test
```
