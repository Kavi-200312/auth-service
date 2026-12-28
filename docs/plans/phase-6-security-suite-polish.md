# Phase 6 — Security Test Suite, Demo Harness & Packaging

## Goal & Prerequisites
Consolidate a comprehensive 40+ automated attack/security test suite proving every security claim in the README, add a tiny static HTML demo harness for interactive Google OAuth & cookie/CSRF testing, package a multi-stage production `Dockerfile`, and write the showcase root `README.md`.

**Prerequisites:** Phase 5 complete and verified.

## Files to Create / Modify
- `test/security/` (organized attack suites totaling 40+ assertions across Phases 1–6):
  - `test/security/token-replay-and-race.spec.ts` (replay revoked `session_id` chain, **concurrent `Promise.all` double-refresh race**, expired token, tampered cookie)
  - `test/security/jwt-attacks.spec.ts` (`alg: none`, `HS256` confusion, wrong `iss`, wrong `aud`, expired `exp`, unknown `kid`, revoked `sid`, bumped `tv`, key-rotation overlap)
  - `test/security/csrf-and-origin.spec.ts` (missing header, wrong length, spoofed `Origin`, `Referer` fallback, Bearer-only bypass)
  - `test/security/oidc-attacks.spec.ts` (replayed `state`, missing/wrong `oidc_txn`, unverified email conflict `409`, invalid `nonce`, last-auth-method unlink guard)
  - `test/security/rbac-and-enumeration.spec.ts` (privilege escalation on every admin route, cross-team `manager` session revoke blocked, multi-role `deny` beating `allow`, suspended user immediate rejection, identical login error for unknown vs wrong password, `forgot-password` always `202`, Pino log redaction spy)
- `public/demo.html` (minimal ~80-line static HTML page: Register, Login, "Continue with Google", Refresh, Fetch `/me`, Logout, live CSRF cookie read — zero framework/build step)
- `Dockerfile` (multi-stage: `deps` -> `build` -> slim non-root `runner` running `dist/main.js`)
- `.dockerignore`
- `README.md` (architecture diagram, security guarantees, quickstart with Docker Compose, Mailpit UI, env table, test counts, v2 roadmap)

## Implementation Details
- **Concurrency Race Test:** Fire `Promise.all([agent.post('/api/v1/auth/refresh'), agent.post('/api/v1/auth/refresh')])` with the identical refresh cookie against live Postgres; assert **exactly one `200` and one `401`**, zero 500s/deadlocks, and consistent `refresh_tokens` chain state in Postgres.
- **Log Redaction Test:** Intercept Pino output stream during `register`, `login`, and `refresh`; assert stdout JSON never contains raw password, raw refresh token, raw access JWT, or `Set-Cookie` value.
- **Dockerfile:** Run as non-root `node` user, `NODE_ENV=production`, `prisma generate` during build, no dev dependencies or `.env` baked into final image.

## Test Matrix
- Full automated suite (`npm test`): **40+ passing tests** across unit, integration, and `test/security/` attack specs.
- Manual smoke check (documented in `README.md`): `docker compose up -d` → migrate + seed → open `http://localhost:3000/docs` and `http://localhost:8025` (Mailpit) → verify `public/demo.html` login/refresh/CSRF flow.

## Verification Command
```bash
npm run typecheck && npm run build && npm test
docker build -t auth-service:local .
```
