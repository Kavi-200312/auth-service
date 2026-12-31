# Scalar and NestJS OpenAPI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Serve one Scalar UI with a verified, automatically generated authentication API contract.

**Architecture:** Keep @nestjs/swagger for route discovery and metadata. Pass the nestjs-zod cleaned document to the official Scalar middleware through /docs-json. Keep Swagger UI disabled.

**Tech Stack:** NestJS, Express, Helmet, nestjs-zod, @nestjs/swagger, @scalar/nestjs-api-reference, Jest, Supertest.

**Spec:** [API contracts](../../05-api-contracts.md) and the requested Scalar UI migration.

## Global Constraints

- Preserve /docs, /docs-json and /docs-yaml. Keep global Helmet defaults on service endpoints.
- Keep the pinned browser bundle and per-response nonce. Cloud publication requires a destination and separate deployment configuration.

## Decision and evidence

Scalar accepts any OpenAPI source. Removing @nestjs/swagger here would require replacing createDocument, DocumentBuilder and decorators in auth, JWKS, OIDC, sessions and audit controllers. Zod DTOs alone cannot describe routes or their authorization metadata. A separately maintained static schema adds drift risk. Revisit removal only if an independently validated contract becomes authoritative.

npm ls swagger-ui-dist shows @nestjs/swagger 11.4.8 installs swagger-ui-dist 5.34.1 transitively. The ui:false option disables serving that UI. Removing the transitive package manually would break reproducible installs.

The installed DocumentBuilder.addCookieAuth defaults to scheme ID cookie. Audit uses @ApiCookieAuth('access_token'), which references a different ID. The browser cookie name and OpenAPI scheme ID have separate roles. The previous smoke test used a dummy schema and could not detect this.

[NestJS OpenAPI](https://docs.nestjs.com/openapi/introduction) · [Scalar NestJS](https://scalar.com/products/api-references/integrations/nestjs)

## Review Focus

- Dangling cookie security references
- Missing Zod request schemas
- Prefix drift on health routes
- Cached nonces across requests
- Middleware intercepting unrelated subpaths

### Task 1 — Verify the generated contract

**Files:** src/main.ts, new src/openapi.ts, src/modules/audit/audit.controller.ts, new test/openapi.e2e-spec.ts.

**Interface:** configureOpenApi(app: NestExpressApplication): void owns document generation and route registration. Call after global prefix setup.

- [x] Move existing docs registration unchanged into configureOpenApi. Use the same function in a Nest test app with the production prefix exclusions.
- [x] Add Supertest assertions for /docs-json and /docs-yaml, /health/live, prefixed auth routes, required login fields from the DTO and every operation security key resolving in components.securitySchemes.
- [x] Run npm run test:e2e -- --runInBand. Confirm the audit reference fails for access_token. Record any other failures separately.
- [x] Use @ApiCookieAuth() with the default scheme ID. Assert components.securitySchemes.cookie.name equals COOKIE_NAMES.ACCESS_TOKEN. Remove the controller constant import if unused.
- [x] Repeat the test command and require all contract assertions to pass. Review git diff before committing the contract fix.

### Task 2 — Verify Scalar delivery

**Files:** src/openapi.ts, test/openapi.e2e-spec.ts, README.md, docs/02-tech-stack-and-adrs.md, docs/05-api-contracts.md, docs/README.md.

**Interface:** GET /docs and /docs/ render Scalar using /docs-json.

- [x] Test both URLs for Scalar initialization and matching CSP script nonces. Require distinct nonces across requests. Assert /docs/unknown returns 404 and /health/live retains the default script policy.
- [x] Run npm run test:e2e -- --runInBand and confirm the current prefix middleware serves /docs/unknown.
- [x] Register an exact Express GET route using the typed adapter instance. Forward Helmet callback errors to next. Preserve the pinned CDN and request-specific nonce.
- [x] Update active documentation to identify the generator, renderer and CDN requirement. Preserve historical plans.
- [x] Run npm run build, npm run test:e2e -- --runInBand and git diff --check. Require zero failures. Open /docs in a browser, verify populated operations and login fields, check for CSP errors and execute GET /health/live from Scalar.
- [x] Review git diff against both tasks before committing the route and documentation changes.
