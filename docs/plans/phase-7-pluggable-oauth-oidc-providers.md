# Phase 7 — Pluggable Multi-Provider OAuth 2.0 & OIDC Architecture

**Status:** Planned (not yet implemented)  
**DB Migration Required:** **No** (`oauth_accounts.provider CHECK (provider IN ('google', 'github'))` and `OAUTH_PROVIDER.GITHUB` already exist in `prisma/migrations/0001_init/migration.sql`).

---

## 1. Architectural Critique (Why Current `src/modules/oidc` Does Not Scale)

### Coupling Issues Found
1. `OidcIdentity.provider` is hardcoded to literal `'google'` (`src/modules/oidc/oidc.types.ts:38`).
2. `OidcService` directly injects `GoogleOidcProvider` and hardcodes `startGoogleFlow()` / `handleGoogleCallback()` (`src/modules/oidc/oidc.service.ts`).
3. `OidcController` hardcodes `@Get('google')` and `@Get('google/callback')` (`src/modules/oidc/oidc.controller.ts`).
4. **Security Gap Once >1 Provider Exists:** `OidcTransactionRecord` does not bind `provider`, so a `state` + `oidc_txn` minted for Google could be replayed against GitHub's callback unless verified.
5. `OidcModule` registers a single concrete provider instead of a DI-driven `OAuthProviderRegistry`.

### Critical Protocol Distinction: Google (OIDC) vs GitHub (OAuth 2.0)

> Do **not** force GitHub into an `openid-client` OIDC-only base class — it will fail at runtime.

| Capability | Google (OpenID Connect) | GitHub (OAuth 2.0) |
| :--- | :--- | :--- |
| Discovery (`/.well-known/openid-configuration`) | Yes | **No** |
| Signed `id_token` + JWKS verification | Yes (`RS256`) | **No** |
| `nonce` claim inside token | Yes | **No** |
| PKCE (`S256`) + `state` | Yes | Yes (supported for OAuth Apps / GitHub Apps) |
| Identity source | Verified `id_token` claims | `POST /login/oauth/access_token` → `GET /user` + `GET /user/emails` |
| Verified email reliability | `claims.email_verified` | Profile `email` is often `null` (private); must read `/user/emails` and prefer `primary && verified` |

---

## 2. Target Architecture: Two-Tier Abstract Class Hierarchy + Registry

```text
                      OidcController (/api/v1/auth/oidc/*)
                                     │
                                     ▼
                                OidcService
                    ┌────────────────┴────────────────┐
                    ▼                                 ▼
          OidcTransactionStore             OAuthProviderRegistry
          (binds provider + state          (Map<OAuthProvider, BaseOAuthProvider>
           + nonce + PKCE + txnHash)        injected via OAUTH_PROVIDERS token)
                                                      │
                                                      ▼
                                        abstract BaseOAuthProvider
                                        - readonly provider
                                        - isConfigured()
                                        - getRedirectUri()
                                        - generatePkceParams()
                                        - deriveDisplayName()
                                        - buildAuthorizationUrl()
                                        - exchangeCode()
                                          ┌───────────┴───────────┐
                                          ▼                       ▼
                              abstract BaseOidcProvider   GitHubOAuthProvider
                              (openid-client wrapper,     (OAuth 2.0 + PKCE S256,
                               discovery, JWKS, nonce)     /access_token, /user,
                                          │                /user/emails)
                                          ▼
                                 GoogleOidcProvider
                              (~35 LOC config subclass)
                              + Future: Microsoft / Okta /
                                Auth0 / Keycloak (~25 LOC)
```

### Tier 1 — `BaseOAuthProvider` (shared by OIDC & OAuth 2.0 providers)
- `abstract readonly provider: OAuthProvider`
- `abstract isConfigured(): boolean`
- `abstract getRedirectUri(): string`
- `generatePkceParams(): OidcPkceParams` (shared `state`, `nonce`, `codeVerifier`, `S256` `codeChallenge` via `openid-client` `generators`)
- `protected deriveDisplayName(rawName: unknown, email: string): string` (shared fallback/truncation logic)
- `abstract buildAuthorizationUrl(params: OidcAuthorizationRequest): Promise<string>`
- `abstract exchangeCode(input: OidcCodeExchangeInput): Promise<OidcIdentity>`

### Tier 2 — `BaseOidcProvider extends BaseOAuthProvider` (template for any OIDC provider)
- Owns `openid-client@5.7.1` `Issuer.discover(config.issuerUrl)`, lazy cached `Client` with poisoned-promise reset, `RS256` JWKS verification (`iss`, `aud`, `exp`, `nonce`), and PKCE `S256`.
- Subclasses only implement:
  ```ts
  protected abstract getOidcConfig(): OidcProviderConfig;
  ```
  where `OidcProviderConfig` carries `{ issuerUrl, scopes, clientId, clientSecret, redirectUri, idTokenSignedResponseAlg? }`.
- `GoogleOidcProvider extends BaseOidcProvider` shrinks to ~35 LOC. Any future standard OIDC provider (Microsoft Entra, Okta, Auth0, Keycloak) is a ~25 LOC subclass.

### GitHub Implementation — `GitHubOAuthProvider extends BaseOAuthProvider`
- Authorization URL: `https://github.com/login/oauth/authorize` with `client_id`, `redirect_uri`, `scope=read:user user:email`, `state`, `code_challenge`, `code_challenge_method=S256`.
- Token exchange: `POST https://github.com/login/oauth/access_token` (`Accept: application/json`, form/JSON body with `client_id`, `client_secret`, `code`, `redirect_uri`, `code_verifier`, `AbortSignal.timeout(5000)`).
- Profile fetch: `GET https://api.github.com/user` and `GET https://api.github.com/user/emails` (`Authorization: Bearer <token>`, `User-Agent: auth-service`, `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`, `AbortSignal.timeout(5000)`).
- Strict email selection rule (preserves pre-hijack defense):
  1. Prefer entry with `primary === true && verified === true` → `emailVerified: true`.
  2. Else first entry with `verified === true` → `emailVerified: true`.
  3. Else fall back to primary/profile email with `emailVerified: false` (downstream `OidcService` rejects existing/new unverified linking with `409 ERR_OIDC_EMAIL_UNVERIFIED`).
- Error mapping: missing/OAuth `error` / non-2xx auth rejection → `401 ERR_OIDC_STATE_INVALID`; missing `id` or `email` → `401 ERR_OIDC_STATE_INVALID`; upstream timeout/5xx → `503 ERR_SERVICE_UNAVAILABLE`.

### `OAuthProviderRegistry`
- Constructed from `@Inject(OAUTH_PROVIDERS) providers: readonly BaseOAuthProvider[]`.
- Rejects duplicate `provider` keys at startup (fail fast).
- `getOrThrow(provider: OAuthProvider): BaseOAuthProvider` (`404 ERR_NOT_FOUND` if unregistered, `503 ERR_SERVICE_UNAVAILABLE` if unconfigured).
- `listConfiguredProviders(): readonly OAuthProviderInfo[]` (`{ provider, enabled }[]`, zero secrets).

---

## 3. Security & Routing Invariants

1. **Cross-Provider State Confusion Defense:** Add `provider: OAuthProvider` to `OidcTransactionRecord` and `oidcTransactionRecordSchema`. `OidcTransactionStore.consumeAndVerify(expectedProvider, state, rawTxn)` consumes via Redis `GETDEL`, verifies `record.provider === expectedProvider`, checks TTL, and verifies `timingSafeEqual(sha256(oidc_txn), record.txnHash)`. A Google `state` replayed at `/github/callback` returns `401 ERR_OIDC_STATE_INVALID`.
2. **Express Route Precedence (Critical):** Declare static routes **above** parameterized `:provider` routes in `OidcController`:
   - `@Public() @Get('providers')` — provider discovery (`{ providers: [{ provider, enabled }] }`)
   - `@Get('accounts')` — list linked accounts
   - `@Delete('accounts/:provider')` — unlink account
   - `@Public() @Get(':provider')` — start login flow (validated by `OidcProviderParamDto`)
   - `@Public() @Get(':provider/callback')` — handle callback (validated by `OidcProviderParamDto`)
   *(Putting `:provider` above `accounts` or `providers` would swallow those paths.)*
3. **Backward Compatibility:** `/api/v1/auth/oidc/google` and `/api/v1/auth/oidc/google/callback` remain identical URLs; `/api/v1/auth/oidc/github` and `/api/v1/auth/oidc/github/callback` work automatically.
4. **Shared Security Pipeline Unchanged:** Existing `emailVerified === true` gate before `findUserByEmail`, `users` row `FOR UPDATE` inside `unlinkAccount`, `GETDEL` single-use state, `oidc_txn` cookie binding, and post-commit audit logging apply uniformly to **every** provider.
5. **Env Config:** Add optional `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, and `GITHUB_REDIRECT_URI` to `env.schema.ts`, `config.service.ts`, and `.env.example`.

---

## 4. Exact File Plan

### Create
- `src/modules/oidc/providers/base-oauth.provider.ts`
- `src/modules/oidc/providers/base-oidc.provider.ts`
- `src/modules/oidc/providers/google-oidc.provider.ts`
- `src/modules/oidc/providers/github-oauth.provider.ts`
- `src/modules/oidc/providers/oauth-provider.registry.ts`
- `test/unit/github-oauth.provider.spec.ts`
- `test/unit/oauth-provider-registry.spec.ts`

### Delete (Moved)
- `src/modules/oidc/google-oidc.provider.ts`

### Modify
- `src/config/env.schema.ts`, `src/config/config.service.ts`, `.env.example`
- `src/modules/oidc/oidc.constants.ts` (add `OAUTH_PROVIDERS` Symbol, GitHub URLs, headers, API version, scopes)
- `src/modules/oidc/oidc.types.ts` (widen `OidcIdentity.provider` to `OAuthProvider`; add `provider` to `OidcTransactionRecord`; add `OidcProviderConfig`, `OAuthProviderInfo`, `GitHubTokenResponse`, `GitHubUserProfile`, `GitHubEmailEntry`)
- `src/modules/oidc/oidc.dto.ts` (add `provider: z.enum(OIDC_PROVIDER_VALUES)` to `oidcTransactionRecordSchema`)
- `src/modules/oidc/oidc-transaction.store.ts` (bind & verify `provider` on save and `consumeAndVerify`)
- `src/modules/oidc/oidc.service.ts` (replace Google-specific methods with generic `startFlow(provider)`, `handleCallback(provider, input)`, `listProviders()`)
- `src/modules/oidc/oidc.controller.ts` (route ordering + `GET /providers`, `GET /:provider`, `GET /:provider/callback`)
- `src/modules/oidc/oidc.module.ts` (wire `GoogleOidcProvider`, `GitHubOAuthProvider`, `OAUTH_PROVIDERS`, `OAuthProviderRegistry`)
- `public/demo.html` (add "Continue with GitHub" button alongside Google)
- `test/unit/oidc.service.spec.ts`, `test/security/oidc-attacks.spec.ts`
- `docs/05-api-contracts.md`, `docs/feature-reference.md`

---

## 5. Adding a 3rd Provider Later (3-Step Recipe)

Adding Microsoft Entra / Okta / Auth0 / Keycloak requires **zero edits** to `OidcController`, `OidcService`, `OidcTransactionStore`, or `OidcRepository`:
1. Add the provider code to `OAUTH_PROVIDER` (`auth.constants.ts`), `oauth_accounts` CHECK constraint (new migration), and optional env vars (`env.schema.ts` / `config.service.ts`).
2. Create a ~25 LOC subclass of `BaseOidcProvider` (or `BaseOAuthProvider` for non-OIDC providers) under `src/modules/oidc/providers/`.
3. Register the class in `OidcModule`'s `providers` and `OAUTH_PROVIDERS` factory array.

---

## 6. Test Matrix

1. `oauth-provider-registry.spec.ts`: registers multiple providers, throws on duplicate provider at boot, `getOrThrow` returns registered instance / throws `404` for unknown provider, `listConfiguredProviders` reflects `isConfigured()` accurately.
2. `github-oauth.provider.spec.ts`:
   - `buildAuthorizationUrl` includes `code_challenge_method=S256`, `state`, `scope=read:user user:email`.
   - Selects `primary && verified` email over secondary verified / unverified entries.
   - Falls back to secondary `verified` email when primary is unverified.
   - Returns `emailVerified: false` when no email is verified (so `OidcService` blocks linking with `409`).
   - Maps OAuth error / missing token / missing `id` to `401 ERR_OIDC_STATE_INVALID`.
   - Maps upstream 5xx / timeout to `503 ERR_SERVICE_UNAVAILABLE`.
3. `oidc.service.spec.ts` & `oidc-attacks.spec.ts`:
   - **Cross-provider state replay:** `state` minted for `google` replayed against `/api/v1/auth/oidc/github/callback` returns `401 ERR_OIDC_STATE_INVALID` and consumes state.
   - **Route precedence:** `GET /api/v1/auth/oidc/providers` and `GET /api/v1/auth/oidc/accounts` are NOT captured by `:provider`.
   - GitHub user creation (`passwordHash: null`) and verified linking work identically to Google.
   - Concurrent dual-provider unlink (`google` + `github`) still enforces `400 ERR_LAST_AUTH_METHOD`.

---

## 7. Verification Gate & Incremental Commit Plan

Verification:
```bash
npm run typecheck && npm run build && npx jest --runInBand
```

Commits (3 logical commits):
1. `feat(oidc): add BaseOAuthProvider, BaseOidcProvider, GitHubOAuthProvider, and OAuthProviderRegistry`
2. `refactor(oidc): bind provider to transaction state and generalize controller/service routing`
3. `test(oidc,docs): add GitHub/registry/cross-provider tests, demo button, and API/feature docs`
