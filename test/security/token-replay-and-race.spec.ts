import type { INestApplication } from '@nestjs/common';
import { APP_FILTER, APP_PIPE } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import type { Prisma } from '@prisma/client';
import cookieParser from 'cookie-parser';
import { ZodValidationPipe } from 'nestjs-zod';
import request from 'supertest';
import { AUDIT_ACTIONS } from '../../src/common/constants/audit.constants';
import { COOKIE_NAMES, COOKIE_PATHS, USER_STATUS } from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { REDIS_KEYS } from '../../src/common/constants/redis.constants';
import { GlobalExceptionFilter } from '../../src/common/filters/global-exception.filter';
import { AppConfigService } from '../../src/config/config.service';
import { InMemoryMailerAdapter } from '../../src/infrastructure/mailer/in-memory-mailer.adapter';
import { MailerPort } from '../../src/infrastructure/mailer/mailer.port';
import { PrismaService } from '../../src/infrastructure/prisma/prisma.service';
import { RedisService } from '../../src/infrastructure/redis/redis.service';
import { AuditService } from '../../src/modules/audit/audit.service';
import { AuthController } from '../../src/modules/auth/auth.controller';
import { AuthRepository } from '../../src/modules/auth/auth.repository';
import { AuthService } from '../../src/modules/auth/auth.service';
import type { UserAuthRecord } from '../../src/modules/auth/auth.types';
import { JwtKeyService } from '../../src/modules/auth/services/jwt-key.service';
import { PasswordService } from '../../src/modules/auth/services/password.service';
import { TokenService } from '../../src/modules/auth/services/token.service';
import { SessionsRepository } from '../../src/modules/sessions/sessions.repository';
import { generateRsaKeyPair } from '../setup/keypair.fixture';

interface InMemoryRefreshRow {
  id: string;
  session_id: string;
  user_id: string;
  token_hash: string;
  used_at: Date | null;
  revoked_at: Date | null;
  expires_at: Date;
  replaced_by_id: string | null;
  revoke_reason: string | null;
}

function extractCookieValue(setCookies: readonly string[], name: string): string | undefined {
  const match = setCookies.find((entry) => entry.startsWith(`${name}=`));
  return match ? match.slice(name.length + 1).split(';', 1)[0] : undefined;
}

describe('Security: refresh token replay detection and concurrent race serialization', () => {
  const keyPair = generateRsaKeyPair();
  const userRecord: UserAuthRecord = {
    id: '11111111-1111-4111-8111-111111111111',
    email: 'alice@example.com',
    passwordHash: '',
    displayName: 'Alice',
    status: USER_STATUS.ACTIVE,
    emailVerifiedAt: new Date('2026-01-01T00:00:00.000Z'),
    tokenVersion: 1,
    roles: ['user'],
  };

  let app: INestApplication;
  let tokenCounter = 0;
  let lockChain = Promise.resolve();

  const refreshRows = new Map<string, InMemoryRefreshRow>();
  const revokedSessions = new Set<string>();
  const redisStore = new Map<string, string>();
  const auditEvents: { action: string; actorId?: string | null; metadata?: unknown }[] = [];

  const prismaMock = {
    runInTransaction: async <T>(fn: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T> => {
      // Serialize transactions to mirror Postgres row-level FOR UPDATE lock semantics.
      let release!: () => void;
      const previous = lockChain;
      lockChain = new Promise<void>((resolve) => {
        release = resolve;
      });
      await previous;
      try {
        return await fn({} as Prisma.TransactionClient);
      } finally {
        release();
      }
    },
  };

  const redisMock = {
    setEx: jest.fn(async (key: string, _ttl: number, val: string): Promise<'OK'> => {
      redisStore.set(key, val);
      return 'OK';
    }),
  };

  const authRepoMock = {
    findUserByEmail: jest.fn(async (email: string) =>
      email === userRecord.email ? userRecord : null,
    ),
    findUserByIdWithRoles: jest.fn(async (id: string) => (id === userRecord.id ? userRecord : null)),
    createRefreshToken: jest.fn(
      async (input: { sessionId: string; userId: string; tokenHash: string; expiresAt: Date }) => {
        const id = `rt-${++tokenCounter}`;
        refreshRows.set(input.tokenHash, {
          id,
          session_id: input.sessionId,
          user_id: input.userId,
          token_hash: input.tokenHash,
          used_at: null,
          revoked_at: null,
          expires_at: input.expiresAt,
          replaced_by_id: null,
          revoke_reason: null,
        });
        return { id };
      },
    ),
    updateLastLogin: jest.fn(async () => undefined),
    lockRefreshTokenByHash: jest.fn(async (tokenHash: string) => {
      await new Promise((resolve) => setImmediate(resolve));
      const row = refreshRows.get(tokenHash);
      return row ? { ...row } : null;
    }),
    markRefreshTokenRotated: jest.fn(
      async (id: string, replacedById: string, now: Date) => {
        for (const row of refreshRows.values()) {
          if (row.id === id) {
            row.used_at = now;
            row.replaced_by_id = replacedById;
          }
        }
      },
    ),
  };

  const sessionsRepoMock = {
    createSession: jest.fn(async (input: { userId: string; expiresAt: Date }) => ({
      id: `sess-${++tokenCounter}`,
      userId: input.userId,
      ipAddress: null,
      userAgent: null,
      createdAt: new Date(),
      lastUsedAt: new Date(),
      expiresAt: input.expiresAt,
      revokedAt: null,
    })),
    touchSession: jest.fn(async () => undefined),
    revokeSessionChain: jest.fn(async (sessionId: string, reason: string, now: Date) => {
      revokedSessions.add(sessionId);
      for (const row of refreshRows.values()) {
        if (row.session_id === sessionId && row.revoked_at === null) {
          row.revoked_at = now;
          row.revoke_reason = reason;
        }
      }
    }),
  };

  const auditMock = {
    record: jest.fn(async (event: { action: string; actorId?: string | null; metadata?: unknown }) => {
      auditEvents.push(event);
    }),
  };

  const configMock = {
    isProduction: false,
    appBaseUrl: 'http://localhost:3000',
    jwtKeyId: 'kid-1',
    jwtPrivateKeyPem: keyPair.privateKeyPem,
    jwtPublicKeyPem: keyPair.publicKeyPem,
    jwtIssuer: 'https://auth.example.test',
    jwtAudience: 'auth-service-clients',
  };

  beforeAll(async () => {
    const passwordService = new PasswordService();
    (userRecord as { passwordHash: string }).passwordHash = await passwordService.hash(
      'StrongPass!2026',
    );

    const moduleRef = await Test.createTestingModule({
      controllers: [AuthController],
      providers: [
        AuthService,
        PasswordService,
        JwtKeyService,
        TokenService,
        { provide: AppConfigService, useValue: configMock },
        { provide: PrismaService, useValue: prismaMock },
        { provide: RedisService, useValue: redisMock },
        { provide: MailerPort, useClass: InMemoryMailerAdapter },
        { provide: AuthRepository, useValue: authRepoMock },
        { provide: SessionsRepository, useValue: sessionsRepoMock },
        { provide: AuditService, useValue: auditMock },
        { provide: APP_PIPE, useClass: ZodValidationPipe },
        { provide: APP_FILTER, useClass: GlobalExceptionFilter },
      ],
    }).compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    app.setGlobalPrefix('api/v1');
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    refreshRows.clear();
    revokedSessions.clear();
    redisStore.clear();
    auditEvents.length = 0;
    tokenCounter = 0;
    jest.clearAllMocks();
  });

  async function loginAndGetRefreshCookie(): Promise<{ refreshCookie: string; sessionId: string }> {
    const res = await request(app.getHttpServer())
      .post('/api/v1/auth/login')
      .send({ email: 'alice@example.com', password: 'StrongPass!2026' })
      .expect(200);

    expect(res.body).not.toHaveProperty('refreshToken');
    expect(res.body).not.toHaveProperty('accessToken');
    expect(res.body.csrfToken).toBeTruthy();

    const setCookies = res.headers['set-cookie'] as unknown as string[];
    const refreshHeader = setCookies.find((entry) =>
      entry.startsWith(`${COOKIE_NAMES.REFRESH_TOKEN}=`),
    );
    expect(refreshHeader).toContain('HttpOnly');
    expect(refreshHeader).toContain('SameSite=Lax');
    expect(refreshHeader).toContain(`Path=${COOKIE_PATHS.AUTH}`);

    const refreshCookie = extractCookieValue(setCookies, COOKIE_NAMES.REFRESH_TOKEN)!;
    const firstRow = [...refreshRows.values()][0]!;
    return { refreshCookie, sessionId: firstRow.session_id };
  }

  it('revokes entire session chain and emits TOKEN_REUSE_DETECTED when rotated token is replayed', async () => {
    const { refreshCookie: initialToken, sessionId } = await loginAndGetRefreshCookie();

    const rotateRes = await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${COOKIE_NAMES.REFRESH_TOKEN}=${initialToken}`)
      .expect(200);
    expect(rotateRes.body).not.toHaveProperty('refreshToken');

    const replayRes = await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${COOKIE_NAMES.REFRESH_TOKEN}=${initialToken}`)
      .expect(401);

    expect(replayRes.body.error.code).toBe(ERROR_CODES.ERR_TOKEN_REUSE_DETECTED);
    expect(revokedSessions.has(sessionId)).toBe(true);
    expect(redisStore.get(REDIS_KEYS.revokedSession(sessionId))).toBe('1');
    expect(
      auditEvents.some((event) => event.action === AUDIT_ACTIONS.TOKEN_REUSE_DETECTED),
    ).toBe(true);
    for (const row of refreshRows.values()) {
      expect(row.revoked_at).not.toBeNull();
    }
  });

  it('serializes concurrent double-refresh so exactly 1 succeeds (200) and 1 detects reuse (401)', async () => {
    const { refreshCookie, sessionId } = await loginAndGetRefreshCookie();

    const [first, second] = await Promise.all([
      request(app.getHttpServer())
        .post('/api/v1/auth/refresh')
        .set('Cookie', `${COOKIE_NAMES.REFRESH_TOKEN}=${refreshCookie}`),
      request(app.getHttpServer())
        .post('/api/v1/auth/refresh')
        .set('Cookie', `${COOKIE_NAMES.REFRESH_TOKEN}=${refreshCookie}`),
    ]);

    const statuses = [first.status, second.status].sort((a, b) => a - b);
    expect(statuses).toEqual([200, 401]);

    const loser = first.status === 401 ? first : second;
    expect(loser.body.error.code).toBe(ERROR_CODES.ERR_TOKEN_REUSE_DETECTED);
    expect(revokedSessions.has(sessionId)).toBe(true);
    expect(redisStore.get(REDIS_KEYS.revokedSession(sessionId))).toBe('1');
  });

  it('rejects expired refresh tokens with 401 ERR_INVALID_REFRESH_TOKEN and clears cookies', async () => {
    const { refreshCookie } = await loginAndGetRefreshCookie();
    for (const row of refreshRows.values()) {
      row.expires_at = new Date(Date.now() - 1000);
    }

    const res = await request(app.getHttpServer())
      .post('/api/v1/auth/refresh')
      .set('Cookie', `${COOKIE_NAMES.REFRESH_TOKEN}=${refreshCookie}`)
      .expect(401);

    expect(res.body.error.code).toBe(ERROR_CODES.ERR_INVALID_REFRESH_TOKEN);
    const setCookies = res.headers['set-cookie'] as unknown as string[];
    expect(setCookies.find((entry) => entry.startsWith(`${COOKIE_NAMES.REFRESH_TOKEN}=`))).toContain(
      'Expires=Thu, 01 Jan 1970',
    );
  });
});
