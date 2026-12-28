import type { INestApplication } from '@nestjs/common';
import { APP_FILTER, APP_PIPE } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import type { Prisma } from '@prisma/client';
import cookieParser from 'cookie-parser';
import { ZodValidationPipe } from 'nestjs-zod';
import request from 'supertest';
import { COOKIE_NAMES, OAUTH_PROVIDER } from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { GlobalExceptionFilter } from '../../src/common/filters/global-exception.filter';
import { AppConfigService } from '../../src/config/config.service';
import { PrismaService } from '../../src/infrastructure/prisma/prisma.service';
import { RedisService } from '../../src/infrastructure/redis/redis.service';
import { OAuthProviderRegistry } from '../../src/modules/oidc/providers/oauth-provider.registry';
import type { BaseOAuthProvider } from '../../src/modules/oidc/providers/base-oauth.provider';
import { OidcTransactionStore } from '../../src/modules/oidc/oidc-transaction.store';
import { OIDC_SESSION_ISSUER } from '../../src/modules/oidc/oidc.constants';
import { OidcController } from '../../src/modules/oidc/oidc.controller';
import { OidcRepository } from '../../src/modules/oidc/oidc.repository';
import { OidcService } from '../../src/modules/oidc/oidc.service';
import type { OidcIdentity } from '../../src/modules/oidc/oidc.types';

describe('Security: OIDC attacks, unverified linking oracle defense, and unlink lock', () => {
  const redisStore = new Map<string, string>();
  const fakeRedis = {
    setEx: jest.fn(async (key: string, _ttl: number, value: string): Promise<'OK'> => {
      redisStore.set(key, value);
      return 'OK';
    }),
    getDel: jest.fn(async (key: string): Promise<string | null> => {
      const value = redisStore.get(key) ?? null;
      redisStore.delete(key);
      return value;
    }),
  };

  const prismaMock = {
    runInTransaction: jest.fn(<T>(fn: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T> =>
      fn({} as Prisma.TransactionClient),
    ),
  };

  const repositoryMock = {
    findOauthAccountWithUser: jest.fn(),
    findUserByEmail: jest.fn(),
    createOidcUserWithAccount: jest.fn(),
    linkOauthAccount: jest.fn(),
    listAccounts: jest.fn(),
    unlinkAccount: jest.fn(),
  };

  const googleProviderMock = {
    provider: OAUTH_PROVIDER.GOOGLE,
    isConfigured: jest.fn(() => true),
    getRedirectUri: jest.fn(() => 'http://localhost:3000/api/v1/auth/oidc/google/callback'),
    generatePkceParams: jest.fn(() => ({
      state: 'sec-state-123456',
      nonce: 'sec-nonce-123456',
      codeVerifier: 'sec-verifier-123456',
      codeChallenge: 'sec-challenge-123456',
    })),
    buildAuthorizationUrl: jest.fn(async () => 'https://accounts.google.com/o/oauth2/v2/auth'),
    exchangeCode: jest.fn<Promise<OidcIdentity>, [unknown]>(),
  };

  const githubProviderMock = {
    provider: OAUTH_PROVIDER.GITHUB,
    isConfigured: jest.fn(() => true),
    getRedirectUri: jest.fn(() => 'http://localhost:3000/api/v1/auth/oidc/github/callback'),
    generatePkceParams: jest.fn(() => ({
      state: 'gh-sec-state-123456',
      nonce: 'gh-sec-nonce-123456',
      codeVerifier: 'gh-sec-verifier-123456',
      codeChallenge: 'gh-sec-challenge-123456',
    })),
    buildAuthorizationUrl: jest.fn(async () => 'https://github.com/login/oauth/authorize'),
    exchangeCode: jest.fn<Promise<OidcIdentity>, [unknown]>(),
  };

  const providerRegistry = new OAuthProviderRegistry([
    googleProviderMock as unknown as BaseOAuthProvider,
    githubProviderMock as unknown as BaseOAuthProvider,
  ]);

  const sessionIssuerMock = {
    issueSessionCookies: jest.fn(async () => ({
      accessToken: 'jwt-access',
      refreshToken: 'opaque-refresh',
      csrfToken: 'csrf-token',
      sessionId: 'sess-oidc-1',
    })),
  };

  let app: INestApplication;
  let oidcService: OidcService;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [OidcController],
      providers: [
        OidcService,
        OidcTransactionStore,
        { provide: PrismaService, useValue: prismaMock },
        { provide: OidcRepository, useValue: repositoryMock },
        { provide: RedisService, useValue: fakeRedis },
        { provide: OAuthProviderRegistry, useValue: providerRegistry },
        {
          provide: AppConfigService,
          useValue: {
            isProduction: false,
            oidcSuccessRedirectUrl: 'http://localhost:3000/demo.html',
            appBaseUrl: 'http://localhost:3000',
          },
        },
        { provide: OIDC_SESSION_ISSUER, useValue: sessionIssuerMock },
        { provide: APP_PIPE, useClass: ZodValidationPipe },
        { provide: APP_FILTER, useClass: GlobalExceptionFilter },
      ],
    }).compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    app.setGlobalPrefix('api/v1');
    await app.init();

    oidcService = moduleRef.get(OidcService);
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    redisStore.clear();
    jest.clearAllMocks();
  });

  it('rejects replayed, missing, and cookie-mismatched OIDC states with 401 ERR_OIDC_STATE_INVALID', async () => {
    const { state, txnToken } = await oidcService.startFlow(OAUTH_PROVIDER.GOOGLE);

    const missingRes = await request(app.getHttpServer())
      .get('/api/v1/auth/oidc/google/callback?code=c1')
      .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=${txnToken}`)
      .expect(401);
    expect(missingRes.body.error.code).toBe(ERROR_CODES.ERR_OIDC_STATE_INVALID);

    const mismatchRes = await request(app.getHttpServer())
      .get(`/api/v1/auth/oidc/google/callback?code=c1&state=${state}`)
      .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=tampered-handle`)
      .expect(401);
    expect(mismatchRes.body.error.code).toBe(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    expect(redisStore.size).toBe(0);

    const replayRes = await request(app.getHttpServer())
      .get(`/api/v1/auth/oidc/google/callback?code=c1&state=${state}`)
      .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=${txnToken}`)
      .expect(401);
    expect(replayRes.body.error.code).toBe(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    expect(googleProviderMock.exchangeCode).not.toHaveBeenCalled();
  });

  it('rejects cross-provider state replay (Google state sent to GitHub callback)', async () => {
    const { state, txnToken } = await oidcService.startFlow(OAUTH_PROVIDER.GOOGLE);

    const crossRes = await request(app.getHttpServer())
      .get(`/api/v1/auth/oidc/github/callback?code=c1&state=${state}`)
      .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=${txnToken}`)
      .expect(401);

    expect(crossRes.body.error.code).toBe(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    expect(redisStore.size).toBe(0);
    expect(githubProviderMock.exchangeCode).not.toHaveBeenCalled();
  });

  it('blocks unverified email BEFORE email lookup to prevent pre-hijack and existence oracle', async () => {
    const { state, txnToken } = await oidcService.startFlow(OAUTH_PROVIDER.GOOGLE);
    googleProviderMock.exchangeCode.mockResolvedValue({
      provider: OAUTH_PROVIDER.GOOGLE,
      providerUserId: 'google-unverified',
      email: 'target@example.com',
      emailVerified: false,
      displayName: 'Target',
    });
    repositoryMock.findOauthAccountWithUser.mockResolvedValue(null);

    await expect(
      oidcService.handleCallback(OAUTH_PROVIDER.GOOGLE, {
        code: 'code-1',
        state,
        txnCookie: txnToken,
        ipAddress: '127.0.0.1',
        userAgent: 'jest',
      }),
    ).rejects.toMatchObject({ code: ERROR_CODES.ERR_OIDC_EMAIL_UNVERIFIED });

    expect(repositoryMock.findUserByEmail).not.toHaveBeenCalled();
    expect(repositoryMock.linkOauthAccount).not.toHaveBeenCalled();
    expect(sessionIssuerMock.issueSessionCookies).not.toHaveBeenCalled();
  });

  it('serializes concurrent dual-provider unlink on passwordless user via FOR UPDATE lock', async () => {
    const linked = [
      { id: 'oa-google', provider: OAUTH_PROVIDER.GOOGLE },
      { id: 'oa-github', provider: OAUTH_PROVIDER.GITHUB },
    ];
    let lockChain = Promise.resolve();
    const repo = new OidcRepository({} as PrismaService);

    const runSerialized = async (provider: 'google' | 'github'): Promise<void> => {
      let release!: () => void;
      const previous = lockChain;
      lockChain = new Promise<void>((resolve) => {
        release = resolve;
      });
      await previous;
      try {
        const txMock = {
          $queryRaw: jest.fn(async () => [{ id: 'u1', password_hash: null }]),
          oauthAccount: {
            findMany: jest.fn(async () => [...linked]),
            delete: jest.fn(async ({ where }: { where: { userId_provider: { provider: string } } }) => {
              const idx = linked.findIndex((item) => item.provider === where.userId_provider.provider);
              if (idx >= 0) {
                linked.splice(idx, 1);
              }
            }),
          },
        };
        await repo.unlinkAccount(txMock as unknown as Prisma.TransactionClient, 'u1', provider);
      } finally {
        release();
      }
    };

    const results = await Promise.allSettled([
      runSerialized(OAUTH_PROVIDER.GOOGLE),
      runSerialized(OAUTH_PROVIDER.GITHUB),
    ]);

    const fulfilled = results.filter((item) => item.status === 'fulfilled');
    const rejected = results.filter((item): item is PromiseRejectedResult => item.status === 'rejected');
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect((rejected[0]!.reason as { code: string }).code).toBe(ERROR_CODES.ERR_LAST_AUTH_METHOD);
    expect(linked).toHaveLength(1);
  });
});
