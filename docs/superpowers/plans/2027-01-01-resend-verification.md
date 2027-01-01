# Resend Verification Email Implementation Plan

> **For agentic workers:** Use executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Allow an existing unverified user to request a fresh verification email.

**Architecture:** Add a public, rate-limited endpoint using the existing email validation and mail builder. Store a new hashed, time-limited verification token and return the same response for unknown, verified, or inactive accounts.

**Tech Stack:** NestJS, Prisma, Zod, Jest.

**Spec:** User request and existing registration and verification flows.

## Global Constraints

- Preserve existing user changes in `src/modules/auth/auth.controller.ts`.
- Never expose raw tokens in API responses or logs.
- Send mail outside database transactions.

## Review Focus

- Unknown, verified, and inactive accounts must receive the same response.
- Concurrent resend requests and verification must not silently invalidate a newly delivered link.
- Expired and used tokens must remain invalid.
- Invalid email input must fail validation.
- Delivery failures must not expose whether an account exists.

### Task 1: Resend endpoint and token lifecycle

**Files:** Modify `src/modules/auth/auth.controller.ts`, `src/modules/auth/auth.service.ts`, `src/modules/auth/auth.types.ts`, `src/common/constants/auth.constants.ts`, `README.md`; add focused tests under `test/unit` and endpoint tests as needed.

**Interfaces:** `POST /api/v1/auth/resend-verification` accepts the existing `ForgotPasswordDto` email shape and returns HTTP 202 with a generic message. `AuthService.resendVerification(dto: ForgotPasswordDto): Promise<ForgotPasswordResult>` provides the operation.

- [ ] Add tests covering unverified, unknown, verified, inactive, malformed email and mail failure behavior, token expiry and concurrency-related behavior.
- [x] Run the focused tests and confirm they fail because the service method does not exist.
- [x] Implement the endpoint, reuse token and email helpers, and add abuse throttling. Preserve valid previous verification links until their natural expiry to avoid concurrent resend invalidation races; the existing verification path continues enforcing expiration and single use.
- [x] Run focused tests and typecheck; inspect output.
- [ ] Update the endpoint list and test instructions in `README.md` (endpoint list updated; test instructions outstanding).
- [x] Review the diff against this plan and run the relevant test suite and build.
