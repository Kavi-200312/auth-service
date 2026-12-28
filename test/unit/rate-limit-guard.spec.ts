import { createHash } from 'node:crypto';
import type { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  HEADER_NAMES,
  METADATA_KEYS,
  RATE_LIMIT_TIERS,
} from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { AppException } from '../../src/common/errors/app.exception';
import { RateLimitGuard } from '../../src/common/guards/rate-limit.guard';
import type { RateLimitConfig } from '../../src/common/types/auth.types';
import type { RedisService } from '../../src/infrastructure/redis/redis.service';

interface MockResponse {
  headers: Record<string, string>;
  setHeader: jest.Mock<void, [string, string]>;
}

function createContext(
  requestOverrides: Partial<{
    ip: string;
    body: unknown;
    socket: { remoteAddress?: string };
  }> = {},
): { context: ExecutionContext; response: MockResponse } {
  const headers: Record<string, string> = {};
  const response: MockResponse = {
    headers,
    setHeader: jest.fn((name: string, value: string) => {
      headers[name.toLowerCase()] = value;
    }),
  };

  const request = {
    ip: '203.0.113.10',
    body: {},
    socket: { remoteAddress: '203.0.113.10' },
    ...requestOverrides,
  };

  const context = {
    getHandler: () => ({}),
    getClass: () => class DummyController {},
    switchToHttp: () => ({
      getRequest: () => request,
      getResponse: () => response,
    }),
  } as unknown as ExecutionContext;

  return { context, response };
}

function createInMemoryRedisMock() {
  const counters = new Map<string, number>();
  const evalsha = jest.fn(
    async (_sha: string, _numKeys: number, key: string, _now: number, windowMs: number, limit: number) => {
      const current = counters.get(key) ?? 0;
      if (current >= limit) {
        return [0, 0, Math.min(windowMs, 42_500)];
      }
      counters.set(key, current + 1);
      return [1, limit - current - 1, windowMs];
    },
  );
  const evalFn = jest.fn(
    async (_script: string, _numKeys: number, key: string, _now: number, windowMs: number, limit: number) => {
      const current = counters.get(key) ?? 0;
      if (current >= limit) {
        return [0, 0, Math.min(windowMs, 42_500)];
      }
      counters.set(key, current + 1);
      return [1, limit - current - 1, windowMs];
    },
  );

  const redisService = {
    getClient: () => ({
      evalsha,
      eval: evalFn,
    }),
  } as unknown as RedisService;

  return { redisService, evalsha, evalFn, counters };
}

describe('RateLimitGuard', () => {
  it('allows requests under the default tier limit and sets rate-limit headers', async () => {
    const reflector = { getAllAndOverride: jest.fn().mockReturnValue(undefined) } as unknown as Reflector;
    const { redisService, evalsha } = createInMemoryRedisMock();
    const guard = new RateLimitGuard(reflector, redisService);
    const { context, response } = createContext();

    await expect(guard.canActivate(context)).resolves.toBe(true);

    expect(evalsha).toHaveBeenCalledWith(
      expect.any(String),
      1,
      'rl:default:ip:203.0.113.10',
      expect.any(Number),
      RATE_LIMIT_TIERS.DEFAULT.windowSeconds * 1000,
      RATE_LIMIT_TIERS.DEFAULT.limit,
      expect.any(String),
    );
    expect(response.headers[HEADER_NAMES.RATE_LIMIT_LIMIT]).toBe('120');
    expect(response.headers[HEADER_NAMES.RATE_LIMIT_REMAINING]).toBe('119');
    expect(Number(response.headers[HEADER_NAMES.RATE_LIMIT_RESET])).toBeGreaterThan(0);
    expect(response.headers[HEADER_NAMES.RETRY_AFTER]).toBeUndefined();
  });

  it('rejects the 6th login attempt for the same IP+email with 429 and Retry-After', async () => {
    const loginConfig: RateLimitConfig = {
      tier: RATE_LIMIT_TIERS.LOGIN.name,
      limit: RATE_LIMIT_TIERS.LOGIN.limit,
      ipLimit: RATE_LIMIT_TIERS.LOGIN.ipLimit,
      windowSeconds: RATE_LIMIT_TIERS.LOGIN.windowSeconds,
    };
    const reflector = {
      getAllAndOverride: jest.fn((key: string) =>
        key === METADATA_KEYS.RATE_LIMIT ? loginConfig : undefined,
      ),
    } as unknown as Reflector;
    const { redisService } = createInMemoryRedisMock();
    const guard = new RateLimitGuard(reflector, redisService);

    for (let i = 0; i < 5; i += 1) {
      const email = i % 2 === 0 ? 'Alice@Example.com ' : 'alice@example.com';
      const { context, response } = createContext({ body: { email } });
      await expect(guard.canActivate(context)).resolves.toBe(true);
      expect(response.headers[HEADER_NAMES.RATE_LIMIT_LIMIT]).toBe('5');
      expect(response.headers[HEADER_NAMES.RATE_LIMIT_REMAINING]).toBe(String(4 - i));
    }

    const sixth = createContext({ body: { email: 'alice@example.com' } });
    await expect(guard.canActivate(sixth.context)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_RATE_LIMITED,
    });
    expect(sixth.response.headers[HEADER_NAMES.RATE_LIMIT_REMAINING]).toBe('0');
    expect(sixth.response.headers[HEADER_NAMES.RETRY_AFTER]).toBe('43');
  });

  it('isolates dual-key buckets per normalized email hash on the same IP', async () => {
    const loginConfig: RateLimitConfig = {
      tier: RATE_LIMIT_TIERS.LOGIN.name,
      limit: 5,
      ipLimit: 20,
      windowSeconds: 60,
    };
    const reflector = {
      getAllAndOverride: jest.fn((key: string) =>
        key === METADATA_KEYS.RATE_LIMIT ? loginConfig : undefined,
      ),
    } as unknown as Reflector;
    const { redisService, evalsha } = createInMemoryRedisMock();
    const guard = new RateLimitGuard(reflector, redisService);

    for (let i = 0; i < 5; i += 1) {
      const { context } = createContext({ body: { email: 'alice@example.com' } });
      await guard.canActivate(context);
    }

    const bob = createContext({ body: { email: 'bob@example.com' } });
    await expect(guard.canActivate(bob.context)).resolves.toBe(true);
    expect(bob.response.headers[HEADER_NAMES.RATE_LIMIT_REMAINING]).toBe('4');

    const bobHash = createHash('sha256').update('bob@example.com').digest('hex');
    expect(evalsha).toHaveBeenCalledWith(
      expect.any(String),
      1,
      `rl:login:acct:203.0.113.10:${bobHash}`,
      expect.any(Number),
      60_000,
      5,
      expect.any(String),
    );
  });

  it('stops before checking account bucket when IP limit is already exhausted', async () => {
    const loginConfig: RateLimitConfig = {
      tier: RATE_LIMIT_TIERS.LOGIN.name,
      limit: 5,
      ipLimit: 1,
      windowSeconds: 60,
    };
    const reflector = {
      getAllAndOverride: jest.fn((key: string) =>
        key === METADATA_KEYS.RATE_LIMIT ? loginConfig : undefined,
      ),
    } as unknown as Reflector;
    const { redisService, evalsha } = createInMemoryRedisMock();
    const guard = new RateLimitGuard(reflector, redisService);

    const first = createContext({ body: { email: 'alice@example.com' } });
    await expect(guard.canActivate(first.context)).resolves.toBe(true);
    evalsha.mockClear();

    const second = createContext({ body: { email: 'bob@example.com' } });
    await expect(guard.canActivate(second.context)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_RATE_LIMITED,
    });
    expect(evalsha).toHaveBeenCalledTimes(1);
    expect(second.response.headers[HEADER_NAMES.RATE_LIMIT_LIMIT]).toBe('1');
    expect(second.response.headers[HEADER_NAMES.RETRY_AFTER]).toBe('43');
  });

  it('falls back to EVAL when EVALSHA fails with NOSCRIPT', async () => {
    const reflector = { getAllAndOverride: jest.fn().mockReturnValue(undefined) } as unknown as Reflector;
    const evalsha = jest.fn().mockRejectedValueOnce(new Error('NOSCRIPT No matching script.'));
    const evalFn = jest.fn().mockResolvedValueOnce([1, 119, 60_000]);
    const redisService = {
      getClient: () => ({ evalsha, eval: evalFn }),
    } as unknown as RedisService;
    const guard = new RateLimitGuard(reflector, redisService);
    const { context, response } = createContext();

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(evalsha).toHaveBeenCalledTimes(1);
    expect(evalFn).toHaveBeenCalledTimes(1);
    expect(evalFn.mock.calls[0]?.[0]).toContain('ZREMRANGEBYSCORE');
    expect(response.headers[HEADER_NAMES.RATE_LIMIT_REMAINING]).toBe('119');
  });

  it('fails closed with 503 ERR_SERVICE_UNAVAILABLE on Redis outage', async () => {
    const reflector = { getAllAndOverride: jest.fn().mockReturnValue(undefined) } as unknown as Reflector;
    const evalsha = jest.fn().mockRejectedValue(new Error('ECONNREFUSED'));
    const evalFn = jest.fn();
    const redisService = {
      getClient: () => ({ evalsha, eval: evalFn }),
    } as unknown as RedisService;
    const guard = new RateLimitGuard(reflector, redisService);
    const { context } = createContext();

    await expect(guard.canActivate(context)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_SERVICE_UNAVAILABLE,
    });
    try {
      await guard.canActivate(context);
    } catch (err) {
      expect(err).toBeInstanceOf(AppException);
      expect((err as AppException).getStatus()).toBe(503);
    }
    expect(evalFn).not.toHaveBeenCalled();
  });

  it('bypasses Redis completely when @SkipRateLimit() metadata is set (protects health probes)', async () => {
    const reflector = {
      getAllAndOverride: jest.fn((key: string) =>
        key === METADATA_KEYS.SKIP_RATE_LIMIT ? true : undefined,
      ),
    } as unknown as Reflector;
    const evalsha = jest.fn().mockRejectedValue(new Error('ECONNREFUSED'));
    const redisService = {
      getClient: () => ({ evalsha }),
    } as unknown as RedisService;
    const guard = new RateLimitGuard(reflector, redisService);
    const { context } = createContext();

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(evalsha).not.toHaveBeenCalled();
  });
});
