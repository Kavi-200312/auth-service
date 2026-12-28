# Phase 1 — Foundation, Infra & Schema

## Goal & Prerequisites
Bootstrap a runnable, strictly typed NestJS (Express) service with Docker Compose backing services (`postgres`, `redis`, `mailpit`), validated env config, Prisma schema/migration/seed, Pino logging with secret redaction, unified error handling, health probes, and fast Jest (`@swc/jest`) test execution.

**Prerequisites:** None.

## Files to Create / Modify
- `package.json`, `tsconfig.json`, `tsconfig.build.json`, `nest-cli.json`, `jest.config.ts`, `.env.example`, `.gitignore`
- `docker-compose.yml` (`postgres:16-alpine`, `redis:7-alpine`, `axllent/mailpit`)
- `prisma/schema.prisma` (mirroring all 13 tables in [04-database-schema.sql](../04-database-schema.sql))
- `prisma/seed.ts` (idempotent dynamic scopes `own=10`/`team=20`/`all=100`, system roles `user`/`manager`/`admin`, 6 baseline permissions, scoped `role_permissions`)
- `src/config/env.schema.ts`, `src/config/config.service.ts`
- `src/common/constants/{auth,error,rbac,redis,audit}.constants.ts`
- `src/common/errors/app.exception.ts`
- `src/common/filters/global-exception.filter.ts`
- `src/common/types/auth.types.ts`
- `src/infrastructure/logger/logger.module.ts`
- `src/infrastructure/prisma/{prisma.module.ts,prisma.service.ts}`
- `src/infrastructure/redis/{redis.module.ts,redis.service.ts}`
- `src/modules/health/{health.module.ts,health.controller.ts}`
- `src/app.module.ts`, `src/main.ts`
- `test/unit/env-schema.spec.ts`, `test/unit/exception-filter.spec.ts`, `test/integration/health.e2e-spec.ts`

## Implementation Details
- **Strict TypeScript:** Enable `strict: true`, `noUncheckedIndexedAccess: true`, `emitDecoratorMetadata: true`, `experimentalDecorators: true`.
- **Scripts:** `build`, `start:prod`, `start:dev`, `typecheck` (`tsc --noEmit`), `test`, `test:e2e`, `prisma:generate`, `prisma:migrate`, `prisma:seed`.
- **Env Validation (`env.schema.ts`):** Validate `NODE_ENV`, `PORT`, `DATABASE_URL`, `REDIS_URL`, `CORS_ALLOWED_ORIGINS`, `JWT_PRIVATE_KEY_PEM`, `JWT_PUBLIC_KEY_PEM`, `JWT_KEY_ID`, optional `JWT_PREVIOUS_*`, `JWT_ISSUER`, `JWT_AUDIENCE`, `MAIL_PROVIDER` (`mailpit` | `resend` | `memory`), `SMTP_HOST`/`PORT`, `RESEND_API_KEY`, `MAIL_FROM`, `GOOGLE_CLIENT_ID`/`SECRET`/`REDIRECT_URI`, `OIDC_SUCCESS_REDIRECT_URL`. Fail fast at boot on invalid/missing required variables.
- **Prisma Schema:** Use `UUID` (`@db.Uuid`), `TIMESTAMPTZ` (`@db.Timestamptz`), `CHAR(64)` (`@db.Char(64)`), `BIGSERIAL` on `audit_logs.id`, exact unique & partial indexes (add partial `WHERE revoked_at IS NULL` / `WHERE used_at IS NULL` indexes directly in the generated SQL migration file since Prisma DSL does not emit partial `WHERE` clauses natively).
- **Pino Redaction:** Configure `nestjs-pino` `redact` paths for `req.headers.authorization`, `req.headers.cookie`, `res.headers['set-cookie']`, `*.password`, `*.currentPassword`, `*.newPassword`, `*.token`, `*.refreshToken`, `*.codeVerifier`, `*.clientSecret`, `*.apiKey`. Generate/propagate `X-Request-Id`.
- **Global Exception Filter:** Map `AppException`, `ZodValidationException`, and unknown errors into the standard `{ error: { code, message, requestId, details } }` envelope. Never leak stack traces or SQL messages in responses.
- **Health Checks:** `GET /health/live` returns `200 { status: 'ok' }`; `GET /health/ready` checks Postgres `SELECT 1` and Redis `PING` with timeout, returning `503` if either fails.
- **Jest + `@swc/jest`:** Configure `transform` using `@swc/jest` with `jsc.parser.decorators: true` and `jsc.transform.decoratorMetadata: true` so NestJS DI works identically to `tsc`.

## Test Matrix
1. `env-schema.spec.ts`: rejects missing `DATABASE_URL`/`REDIS_URL`, invalid `MAIL_PROVIDER`, missing `RESEND_API_KEY` when `MAIL_PROVIDER=resend`.
2. `exception-filter.spec.ts`: maps `AppException` to exact HTTP status & code; maps unexpected `Error` containing SQL text to sanitized `500 ERR_INTERNAL`.
3. `health.e2e-spec.ts`: `GET /health/live` returns `200`; `GET /health/ready` returns `200` when Postgres & Redis are up and `503` when Redis ping rejects.

## Verification Command
```bash
docker compose up -d
npx prisma migrate dev --name init && npx prisma db seed
npm run typecheck && npm run build && npm test
```
