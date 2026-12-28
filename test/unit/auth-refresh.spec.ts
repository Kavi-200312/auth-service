import type { Prisma } from '@prisma/client';
import type { Response } from 'express';
import {
  COOKIE_NAMES,
  COOKIE_PATHS,
  SESSION_REVOKE_REASON,
  USER_STATUS,
} from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { REDIS_KEYS, REDIS_TTL_SECONDS } from '../../src/common/constants/redis.constants';
import type { AppConfigService } from '../../src/config/config.service';
import type { MailerPort } from '../../src/infrastructure/mailer/mailer.port';
import type { PrismaService } from '../../src/infrastructure/prisma/prisma.service';
import type { RedisService } from '../../src/infrastructure/redis/redis.service';
import type { AuthRepository } from '../../src/modules/auth/auth.repository';
import { AuthService } from '../../src/modules/auth/auth.service';
import type { LockedRefreshTokenRow, UserAuthRecord } from '../../src/modules/auth/auth.types';
import { clearAuthCookies, setAuthCookies } from '../../src/modules/auth/services/cookie.helper';
import type { JwtKeyService } from '../../src/modules/auth/services/jwt-key.service';
import type { PasswordService } from '../../src/modules/auth/services/password.service';
import { TokenService } from '../../src/modules/auth/services/token.service';
import type { SessionsRepository } from '../../src/modules/sessions/sessions.repository';

describe('AuthService.rotateRefreshToken & cookie.helper', () => {
  const tokenService = new TokenService();
  const fakeTx = {} as Prisma.TransactionClient;
  const activeUser: UserAuthRecord = {
    id: 'user-uuid-1',
    email: 'alice@example.com',
    passwordHash: 'hash',
    displayName: 'Alice',
    status: USER_STATUS.ACTIVE,
    emailVerifiedAt: new Date('2026-01-01T00:00:00.000Z'),
    tokenVersion: 3,
    roles: ['user'],
  };

  function createHarness() {
    const events: string[] = [];

    const prisma = {
      runInTransaction: jest.fn(async <T>(fn: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T> => {
        events.push('tx:begin');
        const result = await fn(fakeTx);
        events.push('tx:commit');
        return result;
      }),
    };
    const redis = {
      setEx: jest.fn(async (key: string, ttl: number, value: string): Promise<'OK'> => {
        events.push(`redis:setEx:${key}:${ttl}:${value}`);
        return 'OK';
      }),
    };
    const authRepo = {
      lockRefreshTokenByHash: jest.fn<Promise<LockedRefreshTokenRow | null>, [string, Prisma.TransactionClient]>(),
      findUserByIdWithRoles: jest.fn<Promise<UserAuthRecord | null>, [string, Prisma.TransactionClient]>(),
      createRefreshToken: jest.fn(async () => ({ id: 'new-token-id' })),
      markRefreshTokenRotated: jest.fn(async () => undefined),
      findVerificationTokenByHash: jest.fn(),
      consumeVerificationToken: jest.fn<Promise<boolean>, [string, Date, Prisma.TransactionClient]>(),
      markEmailVerified: jest.fn(async () => undefined),
      invalidateUserVerificationTokens: jest.fn(async () => undefined),
      updatePasswordAndBumpTokenVersion: jest.fn(async () => 4),
    };
    const sessionsRepo = {
      revokeSessionChain: jest.fn(async () => {
        events.push('db:revokeSessionChain');
      }),
      revokeAllUserSessions: jest.fn(async () => 0),
      touchSession: jest.fn<Promise<void>, [string, Date, Date, Prisma.TransactionClient]>(
        async () => undefined,
      ),
    };
    const jwtKeyService = {
      signAccessToken: jest.fn(async () => 'signed-access-jwt'),
    };
    const config = {
      appBaseUrl: 'http://localhost:3000',
    } as AppConfigService;
    const mailer = { send: jest.fn() } as unknown as MailerPort;
    const passwordService = {
      hash: jest.fn(async () => 'new-argon2-hash'),
      verify: jest.fn(),
    } as unknown as PasswordService;

    const service = new AuthService(
      config,
      prisma as unknown as PrismaService,
      redis as unknown as RedisService,
      mailer,
      authRepo as unknown as AuthRepository,
      sessionsRepo as unknown as SessionsRepository,
      passwordService,
      jwtKeyService as unknown as JwtKeyService,
      tokenService,
    );

    return { service, events, prisma, redis, authRepo, sessionsRepo, jwtKeyService };
  }

  it('rotates a valid unused refresh token atomically inside a transaction', async () => {
    const h = createHarness();
    const rawToken = 'raw-valid-refresh-token';
    const expectedHash = tokenService.hashOpaqueToken(rawToken);
    const futureExpiry = new Date(Date.now() + 60_000);

    h.authRepo.lockRefreshTokenByHash.mockResolvedValue({
      id: 'old-token-id',
      session_id: 'session-uuid-1',
      user_id: activeUser.id,
      token_hash: expectedHash,
      used_at: null,
      revoked_at: null,
      expires_at: futureExpiry,
    });
    h.authRepo.findUserByIdWithRoles.mockResolvedValue(activeUser);

    const result = await h.service.rotateRefreshToken(rawToken);

    expect(result.accessToken).toBe('signed-access-jwt');
    expect(result.refreshToken).not.toBe(rawToken);
    expect(result.csrfToken).toMatch(/^[A-Za-z0-9_-]{43}$/);

    expect(h.authRepo.lockRefreshTokenByHash).toHaveBeenCalledWith(expectedHash, fakeTx);
    expect(h.authRepo.createRefreshToken).toHaveBeenCalledWith(
      expect.objectContaining({
        sessionId: 'session-uuid-1',
        userId: activeUser.id,
        tokenHash: tokenService.hashOpaqueToken(result.refreshToken),
      }),
      fakeTx,
    );
    expect(h.authRepo.markRefreshTokenRotated).toHaveBeenCalledWith(
      'old-token-id',
      'new-token-id',
      expect.any(Date),
      fakeTx,
    );
    expect(h.sessionsRepo.touchSession).toHaveBeenCalledWith(
      'session-uuid-1',
      expect.any(Date),
      expect.any(Date),
      fakeTx,
    );
    const touchedCall = h.sessionsRepo.touchSession.mock.calls[0];
    expect(touchedCall).toBeDefined();
    expect(touchedCall![2].getTime()).toBeGreaterThan(touchedCall![1].getTime());
    expect(h.redis.setEx).not.toHaveBeenCalled();
  });

  it('revokes entire session chain and denylists sid in Redis strictly AFTER commit on replay', async () => {
    const h = createHarness();
    const rawToken = 'replayed-refresh-token';
    const hash = tokenService.hashOpaqueToken(rawToken);

    h.authRepo.lockRefreshTokenByHash.mockResolvedValue({
      id: 'used-token-id',
      session_id: 'session-compromised',
      user_id: activeUser.id,
      token_hash: hash,
      used_at: new Date(Date.now() - 5_000),
      revoked_at: null,
      expires_at: new Date(Date.now() + 60_000),
    });

    await expect(h.service.rotateRefreshToken(rawToken)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_TOKEN_REUSE_DETECTED,
    });

    expect(h.sessionsRepo.revokeSessionChain).toHaveBeenCalledWith(
      'session-compromised',
      SESSION_REVOKE_REASON.REUSE_DETECTED,
      expect.any(Date),
      fakeTx,
    );
    expect(h.redis.setEx).toHaveBeenCalledWith(
      REDIS_KEYS.revokedSession('session-compromised'),
      REDIS_TTL_SECONDS.REVOKED_SESSION,
      '1',
    );
    // Redis denylist MUST happen after transaction commit.
    expect(h.events).toEqual([
      'tx:begin',
      'db:revokeSessionChain',
      'tx:commit',
      `redis:setEx:${REDIS_KEYS.revokedSession('session-compromised')}:900:1`,
    ]);
  });

  it('rejects expired refresh token without revoking session or touching Redis', async () => {
    const h = createHarness();
    const rawToken = 'expired-refresh-token';

    h.authRepo.lockRefreshTokenByHash.mockResolvedValue({
      id: 'expired-token-id',
      session_id: 'session-uuid-1',
      user_id: activeUser.id,
      token_hash: tokenService.hashOpaqueToken(rawToken),
      used_at: null,
      revoked_at: null,
      expires_at: new Date(Date.now() - 1_000),
    });

    await expect(h.service.rotateRefreshToken(rawToken)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_INVALID_REFRESH_TOKEN,
    });
    expect(h.sessionsRepo.revokeSessionChain).not.toHaveBeenCalled();
    expect(h.redis.setEx).not.toHaveBeenCalled();
  });

  it('rejects missing or unknown refresh token with ERR_INVALID_REFRESH_TOKEN', async () => {
    const h = createHarness();
    h.authRepo.lockRefreshTokenByHash.mockResolvedValue(null);

    await expect(h.service.rotateRefreshToken(undefined)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_INVALID_REFRESH_TOKEN,
    });
    await expect(h.service.rotateRefreshToken('unknown-token')).rejects.toMatchObject({
      code: ERROR_CODES.ERR_INVALID_REFRESH_TOKEN,
    });
  });

  it('rejects rotation for suspended user with ERR_ACCOUNT_SUSPENDED', async () => {
    const h = createHarness();
    const rawToken = 'suspended-user-token';

    h.authRepo.lockRefreshTokenByHash.mockResolvedValue({
      id: 'tok-1',
      session_id: 'session-1',
      user_id: activeUser.id,
      token_hash: tokenService.hashOpaqueToken(rawToken),
      used_at: null,
      revoked_at: null,
      expires_at: new Date(Date.now() + 60_000),
    });
    h.authRepo.findUserByIdWithRoles.mockResolvedValue({
      ...activeUser,
      status: USER_STATUS.SUSPENDED,
    });

    await expect(h.service.rotateRefreshToken(rawToken)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_ACCOUNT_SUSPENDED,
    });
    expect(h.authRepo.createRefreshToken).not.toHaveBeenCalled();
  });

  it('sets and clears auth cookies with expected HttpOnly, SameSite, Path, and Secure attributes', () => {
    const res = {
      cookie: jest.fn(),
      clearCookie: jest.fn(),
    } as unknown as Response;

    setAuthCookies(
      res,
      { accessToken: 'acc', refreshToken: 'ref', csrfToken: 'csrf' },
      true,
    );

    expect(res.cookie).toHaveBeenCalledWith(
      COOKIE_NAMES.ACCESS_TOKEN,
      'acc',
      expect.objectContaining({
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        path: COOKIE_PATHS.ROOT,
      }),
    );
    expect(res.cookie).toHaveBeenCalledWith(
      COOKIE_NAMES.REFRESH_TOKEN,
      'ref',
      expect.objectContaining({
        httpOnly: true,
        secure: true,
        sameSite: 'lax',
        path: COOKIE_PATHS.AUTH,
      }),
    );
    expect(res.cookie).toHaveBeenCalledWith(
      COOKIE_NAMES.CSRF_TOKEN,
      'csrf',
      expect.objectContaining({
        httpOnly: false,
        secure: true,
        sameSite: 'lax',
        path: COOKIE_PATHS.ROOT,
      }),
    );

    clearAuthCookies(res, true);
    expect(res.clearCookie).toHaveBeenCalledWith(
      COOKIE_NAMES.REFRESH_TOKEN,
      expect.objectContaining({ httpOnly: true, secure: true, sameSite: 'lax', path: COOKIE_PATHS.AUTH }),
    );
  });

  it('rejects concurrent double-consume on verifyEmail with ERR_INVALID_TOKEN', async () => {
    const h = createHarness();
    h.authRepo.findVerificationTokenByHash.mockResolvedValue({
      id: 'verify-tok-1',
      userId: activeUser.id,
      expiresAt: new Date(Date.now() + 60_000),
      usedAt: null,
    });
    h.authRepo.consumeVerificationToken.mockResolvedValue(false);

    await expect(h.service.verifyEmail({ token: 'raw-verify-token' })).rejects.toMatchObject({
      code: ERROR_CODES.ERR_INVALID_TOKEN,
    });
    expect(h.authRepo.markEmailVerified).not.toHaveBeenCalled();
  });

  it('rejects concurrent double-consume on resetPassword with ERR_INVALID_TOKEN', async () => {
    const h = createHarness();
    h.authRepo.findVerificationTokenByHash.mockResolvedValue({
      id: 'reset-tok-1',
      userId: activeUser.id,
      expiresAt: new Date(Date.now() + 60_000),
      usedAt: null,
    });
    h.authRepo.consumeVerificationToken.mockResolvedValue(false);

    await expect(
      h.service.resetPassword({ token: 'raw-reset-token', newPassword: 'NewPassword123!' }),
    ).rejects.toMatchObject({
      code: ERROR_CODES.ERR_INVALID_TOKEN,
    });
    expect(h.authRepo.updatePasswordAndBumpTokenVersion).not.toHaveBeenCalled();
    expect(h.sessionsRepo.revokeAllUserSessions).not.toHaveBeenCalled();
    expect(h.redis.setEx).not.toHaveBeenCalled();
  });

  it('writes tv:<tokenVersion> to Redis on resetPassword outside the DB transaction', async () => {
    const h = createHarness();
    h.authRepo.findVerificationTokenByHash.mockResolvedValue({
      id: 'reset-tok-ok',
      userId: activeUser.id,
      expiresAt: new Date(Date.now() + 60_000),
      usedAt: null,
    });
    h.authRepo.consumeVerificationToken.mockResolvedValue(true);
    h.authRepo.updatePasswordAndBumpTokenVersion.mockResolvedValue(4);

    await expect(
      h.service.resetPassword({ token: 'raw-reset-token', newPassword: 'NewPassword123!' }),
    ).resolves.toEqual({ reset: true });

    expect(h.redis.setEx).toHaveBeenCalledWith(
      REDIS_KEYS.revokedUser(activeUser.id),
      REDIS_TTL_SECONDS.REVOKED_USER,
      'tv:4',
    );
  });
});
