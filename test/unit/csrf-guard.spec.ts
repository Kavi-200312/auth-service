import type { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { COOKIE_NAMES, HEADER_NAMES } from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { AppException } from '../../src/common/errors/app.exception';
import { CsrfGuard } from '../../src/common/guards/csrf.guard';
import type { AppConfigService } from '../../src/config/config.service';

const ALLOWED_ORIGINS = ['https://app.example.com', 'http://localhost:3000'];

function createGuard(skipCsrf = false): CsrfGuard {
  const reflector = {
    getAllAndOverride: jest.fn().mockReturnValue(skipCsrf),
  } as unknown as Reflector;
  const config = {
    corsAllowedOrigins: ALLOWED_ORIGINS,
  } as unknown as AppConfigService;
  return new CsrfGuard(reflector, config);
}

function createContext(options: {
  method?: string;
  headers?: Record<string, string | string[]>;
  cookies?: Record<string, string>;
}): ExecutionContext {
  const request = {
    method: options.method ?? 'POST',
    headers: options.headers ?? {},
    cookies: options.cookies ?? {},
  };

  return {
    getHandler: () => ({}),
    getClass: () => class DummyController {},
    switchToHttp: () => ({
      getRequest: () => request,
    }),
  } as unknown as ExecutionContext;
}

describe('CsrfGuard', () => {
  it('bypasses safe HTTP methods', () => {
    const guard = createGuard();
    for (const method of ['GET', 'HEAD', 'OPTIONS']) {
      expect(
        guard.canActivate(
          createContext({
            method,
            headers: { [HEADER_NAMES.ORIGIN]: 'https://evil.example.com' },
          }),
        ),
      ).toBe(true);
    }
  });

  it('rejects unsafe cookie request when X-CSRF-Token header is missing', () => {
    const guard = createGuard();
    const ctx = createContext({
      headers: { [HEADER_NAMES.ORIGIN]: 'https://app.example.com' },
      cookies: {
        [COOKIE_NAMES.ACCESS_TOKEN]: 'jwt',
        [COOKIE_NAMES.CSRF_TOKEN]: 'valid-token',
      },
    });

    expect(() => guard.canActivate(ctx)).toThrow(AppException);
    try {
      guard.canActivate(ctx);
    } catch (err) {
      expect(err).toMatchObject({ code: ERROR_CODES.ERR_CSRF_INVALID });
      expect((err as AppException).getStatus()).toBe(403);
    }
  });

  it('rejects wrong-length and mismatched CSRF tokens', () => {
    const guard = createGuard();
    const wrongLength = createContext({
      headers: {
        [HEADER_NAMES.ORIGIN]: 'https://app.example.com',
        [HEADER_NAMES.CSRF_TOKEN]: 'short',
      },
      cookies: { [COOKIE_NAMES.CSRF_TOKEN]: 'much-longer-token' },
    });
    expect(() => guard.canActivate(wrongLength)).toThrow(AppException);

    const mismatched = createContext({
      headers: {
        [HEADER_NAMES.ORIGIN]: 'https://app.example.com',
        [HEADER_NAMES.CSRF_TOKEN]: 'aaaa-bbbb-cccc',
      },
      cookies: { [COOKIE_NAMES.CSRF_TOKEN]: 'aaaa-bbbb-dddd' },
    });
    expect(() => guard.canActivate(mismatched)).toThrow(AppException);
  });

  it('rejects spoofed Origin even when @SkipCsrf() is set', () => {
    const guard = createGuard(true);
    const ctx = createContext({
      headers: { [HEADER_NAMES.ORIGIN]: 'https://attacker.example.com' },
    });

    expect(() => guard.canActivate(ctx)).toThrow(AppException);
    try {
      guard.canActivate(ctx);
    } catch (err) {
      expect(err).toMatchObject({ code: ERROR_CODES.ERR_CSRF_INVALID });
      expect((err as AppException).getStatus()).toBe(403);
    }
  });

  it('rejects Origin: null', () => {
    const guard = createGuard(true);
    const ctx = createContext({
      headers: { [HEADER_NAMES.ORIGIN]: 'null' },
    });

    expect(() => guard.canActivate(ctx)).toThrow(AppException);
  });

  it('uses Referer origin fallback when Origin header is absent', () => {
    const guard = createGuard();
    const allowedCtx = createContext({
      headers: {
        [HEADER_NAMES.REFERER]: 'https://app.example.com/settings?tab=security',
        [HEADER_NAMES.CSRF_TOKEN]: 'token-123',
      },
      cookies: { [COOKIE_NAMES.CSRF_TOKEN]: 'token-123' },
    });
    expect(guard.canActivate(allowedCtx)).toBe(true);

    const spoofedCtx = createContext({
      headers: {
        [HEADER_NAMES.REFERER]: 'https://evil.example.com/phish',
        [HEADER_NAMES.CSRF_TOKEN]: 'token-123',
      },
      cookies: { [COOKIE_NAMES.CSRF_TOKEN]: 'token-123' },
    });
    expect(() => guard.canActivate(spoofedCtx)).toThrow(AppException);
  });

  it('bypasses double-submit check for pure Bearer auth without auth cookies', () => {
    const guard = createGuard();
    const ctx = createContext({
      headers: {
        [HEADER_NAMES.AUTHORIZATION]: 'Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig',
      },
    });
    expect(guard.canActivate(ctx)).toBe(true);
  });

  it('enforces double-submit check when Bearer header is sent alongside refresh_token cookie', () => {
    const guard = createGuard();
    const ctx = createContext({
      headers: {
        [HEADER_NAMES.AUTHORIZATION]: 'Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig',
      },
      cookies: {
        [COOKIE_NAMES.REFRESH_TOKEN]: 'opaque-refresh',
        [COOKIE_NAMES.CSRF_TOKEN]: 'csrf-abc',
      },
    });
    expect(() => guard.canActivate(ctx)).toThrow(AppException);
  });

  it('allows valid double-submit CSRF token with an allowed Origin', () => {
    const guard = createGuard();
    const ctx = createContext({
      headers: {
        [HEADER_NAMES.ORIGIN]: 'http://localhost:3000',
        [HEADER_NAMES.CSRF_TOKEN]: 'csrf-match-value-123456',
      },
      cookies: {
        [COOKIE_NAMES.ACCESS_TOKEN]: 'jwt',
        [COOKIE_NAMES.CSRF_TOKEN]: 'csrf-match-value-123456',
      },
    });
    expect(guard.canActivate(ctx)).toBe(true);
  });
});
