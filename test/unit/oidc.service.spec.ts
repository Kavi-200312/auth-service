import type { INestApplication } from '@nestjs/common';
import { APP_FILTER, APP_PIPE } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import type { Prisma } from '@prisma/client';
import cookieParser from 'cookie-parser';
import { createHash } from 'crypto';
import { ZodValidationPipe } from 'nestjs-zod';
import request from 'supertest';
import {
  COOKIE_NAMES,
  COOKIE_PATHS,
  OAUTH_PROVIDER,
  USER_STATUS,
} from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { REDIS_KEYS, REDIS_TTL_SECONDS } from '../../src/common/constants/redis.constants';
import { AppException } from '../../src/common/errors/app.exception';
import { GlobalExceptionFilter } from '../../src/common/filters/global-exception.filter';
import type { AuthenticatedUser, RequestWithUser } from '../../src/common/types/auth.types';
import { AppConfigService } from '../../src/config/config.service';
import { PrismaService } from '../../src/infrastructure/prisma/prisma.service';
import { RedisService } from '../../src/infrastructure/redis/redis.service';
import { OAuthProviderRegistry } from '../../src/modules/oidc/providers/oauth-provider.registry';
import type { BaseOAuthProvider } from '../../src/modules/oidc/providers/base-oauth.provider';
import { OidcTransactionStore } from '../../src/modules/oidc/oidc-transaction.store';
import { OIDC_TXN_COOKIE_MAX_AGE_MS } from '../../src/modules/oidc/oidc.constants';
import { OidcController } from '../../src/modules/oidc/oidc.controller';
import { OidcRepository } from '../../src/modules/oidc/oidc.repository';
import {
  OIDC_SESSION_ISSUER,
  OidcService,
  type OidcIssuedSession,
  type OidcSessionIssuer,
} from '../../src/modules/oidc/oidc.service';
import type { OidcIdentity } from '../../src/modules/oidc/oidc.types';

const REDIRECT_URI = 'http://localhost:3000/api/v1/auth/oidc/google/callback';
const SUCCESS_URL = 'http://localhost:3000/dashboard';
const TEST_USER_ID = '11111111-1111-4111-8111-111111111111';
const TEST_ROLE_ID = '22222222-2222-4222-8222-222222222222';
const TEST_SESSION: OidcIssuedSession = {
  accessToken: 'signed-access-jwt',
  refreshToken: 'opaque-refresh-token',
  csrfToken: 'csrf-double-submit-token',
  sessionId: '33333333-3333-4333-8333-333333333333',
};

const TEST_ACTOR: AuthenticatedUser = {
  id: TEST_USER_ID,
  sessionId: TEST_SESSION.sessionId,
  tokenId: '44444444-4444-4444-8444-444444444444',
  roles: ['user'],
  tokenVersion: 1,
  issuedAt: Math.floor(Date.now() / 1000),
};

function createFakeRedis(): {
  service: Pick<RedisService, 'setEx' | 'getDel'>;
  store: Map<string, string>;
  setExMock: jest.Mock<Promise<'OK'>, [string, number, string]>;
  getDelMock: jest.Mock<Promise<string | null>, [string]>;
} {
  const store = new Map<string, string>();
  const setExMock = jest.fn(async (key: string, _ttl: number, value: string): Promise<'OK'> => {
    store.set(key, value);
    return 'OK';
  });
  const getDelMock = jest.fn(async (key: string): Promise<string | null> => {
    const existing = store.get(key) ?? null;
    store.delete(key);
    return existing;
  });
  return {
    service: { setEx: setExMock, getDel: getDelMock },
    store,
    setExMock,
    getDelMock,
  };
}

function extractCookieValue(setCookies: readonly string[], name: string): string | undefined {
  const prefix = `${name}=`;
  const match = setCookies.find((header) => header.startsWith(prefix));
  if (!match) {
    return undefined;
  }
  return match.slice(prefix.length).split(';', 1)[0];
}

function findSetCookieHeader(setCookies: readonly string[], name: string): string | undefined {
  return setCookies.find((header) => header.startsWith(`${name}=`));
}

describe('Phase 4 Google OIDC module', () => {
  const fakeRedis = createFakeRedis();
  const txMarker = {} as Prisma.TransactionClient;

  const prismaMock = {
    runInTransaction: jest.fn(<T>(fn: (tx: Prisma.TransactionClient) => Promise<T>): Promise<T> =>
      fn(txMarker),
    ),
    oauthAccount: {
      findMany: jest.fn(),
    },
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
    getRedirectUri: jest.fn<string, []>(),
    generatePkceParams: jest.fn(),
    buildAuthorizationUrl: jest.fn(),
    exchangeCode: jest.fn<Promise<OidcIdentity>, [unknown]>(),
  };

  const githubProviderMock = {
    provider: OAUTH_PROVIDER.GITHUB,
    isConfigured: jest.fn(() => true),
    getRedirectUri: jest.fn(() => 'http://localhost:3000/api/v1/auth/oidc/github/callback'),
    generatePkceParams: jest.fn(() => ({
      state: 'gh-state-1234567890abcdef',
      nonce: 'gh-nonce-1234567890abcdef',
      codeVerifier: 'gh-verifier-1234567890abcdef',
      codeChallenge: 'gh-challenge-S256-value',
    })),
    buildAuthorizationUrl: jest.fn(
      async (params: { state: string; codeChallenge: string; redirectUri: string }) => {
        const url = new URL('https://github.com/login/oauth/authorize');
        url.searchParams.set('redirect_uri', params.redirectUri);
        url.searchParams.set('state', params.state);
        url.searchParams.set('code_challenge', params.codeChallenge);
        url.searchParams.set('code_challenge_method', 'S256');
        return url.toString();
      },
    ),
    exchangeCode: jest.fn<Promise<OidcIdentity>, [unknown]>(),
  };

  const providerRegistry = new OAuthProviderRegistry([
    googleProviderMock as unknown as BaseOAuthProvider,
    githubProviderMock as unknown as BaseOAuthProvider,
  ]);

  const sessionIssuerMock: OidcSessionIssuer = {
    issueSessionCookies: jest.fn<
      Promise<OidcIssuedSession>,
      [string, string | null, string | null]
    >(),
  };

  const configMock = {
    isProduction: false,
    oidcSuccessRedirectUrl: SUCCESS_URL,
    appBaseUrl: 'http://localhost:3000',
  };

  let app: INestApplication;
  let oidcService: OidcService;
  let txnStore: OidcTransactionStore;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [OidcController],
      providers: [
        OidcService,
        OidcTransactionStore,
        { provide: PrismaService, useValue: prismaMock },
        { provide: OidcRepository, useValue: repositoryMock },
        { provide: RedisService, useValue: fakeRedis.service },
        { provide: OAuthProviderRegistry, useValue: providerRegistry },
        { provide: AppConfigService, useValue: configMock },
        { provide: OIDC_SESSION_ISSUER, useValue: sessionIssuerMock },
        { provide: APP_PIPE, useClass: ZodValidationPipe },
        { provide: APP_FILTER, useClass: GlobalExceptionFilter },
      ],
    }).compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    app.use((req: RequestWithUser, _res: unknown, next: () => void) => {
      req.user = TEST_ACTOR;
      next();
    });
    app.setGlobalPrefix('api/v1');
    await app.init();

    oidcService = moduleRef.get(OidcService);
    txnStore = moduleRef.get(OidcTransactionStore);
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    fakeRedis.store.clear();
    jest.clearAllMocks();
    configMock.isProduction = false;
    googleProviderMock.getRedirectUri.mockReturnValue(REDIRECT_URI);
    googleProviderMock.generatePkceParams.mockReturnValue({
      state: 'state-1234567890abcdef',
      nonce: 'nonce-1234567890abcdef',
      codeVerifier: 'verifier-1234567890abcdef',
      codeChallenge: 'challenge-S256-value',
    });
    googleProviderMock.buildAuthorizationUrl.mockImplementation(
      async (params: {
        state: string;
        nonce: string;
        codeChallenge: string;
        redirectUri: string;
      }): Promise<string> => {
        const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
        url.searchParams.set('scope', 'openid email profile');
        url.searchParams.set('response_type', 'code');
        url.searchParams.set('redirect_uri', params.redirectUri);
        url.searchParams.set('state', params.state);
        url.searchParams.set('nonce', params.nonce);
        url.searchParams.set('code_challenge', params.codeChallenge);
        url.searchParams.set('code_challenge_method', 'S256');
        return url.toString();
      },
    );
    (sessionIssuerMock.issueSessionCookies as jest.Mock).mockResolvedValue(TEST_SESSION);
  });

  describe('GET /api/v1/auth/oidc/google', () => {
    it('redirects 302 with S256 PKCE, stores Redis state with 300s TTL, and sets HttpOnly oidc_txn cookie', async () => {
      configMock.isProduction = true;

      const res = await request(app.getHttpServer()).get('/api/v1/auth/oidc/google').expect(302);

      const location = new URL(res.headers['location'] as string);
      expect(location.origin).toBe('https://accounts.google.com');
      expect(location.searchParams.get('code_challenge_method')).toBe('S256');
      expect(location.searchParams.get('code_challenge')).toBe('challenge-S256-value');
      expect(location.searchParams.get('state')).toBe('state-1234567890abcdef');
      expect(location.searchParams.get('nonce')).toBe('nonce-1234567890abcdef');

      const setCookies = res.headers['set-cookie'] as unknown as string[];
      const txnHeader = findSetCookieHeader(setCookies, COOKIE_NAMES.OIDC_TXN);
      expect(txnHeader).toBeDefined();
      expect(txnHeader).toContain('HttpOnly');
      expect(txnHeader).toContain('SameSite=Lax');
      expect(txnHeader).toContain(`Path=${COOKIE_PATHS.OIDC}`);
      expect(txnHeader).toContain(`Max-Age=${OIDC_TXN_COOKIE_MAX_AGE_MS / 1000}`);
      expect(txnHeader).toContain('Secure');

      const rawTxn = extractCookieValue(setCookies, COOKIE_NAMES.OIDC_TXN);
      expect(rawTxn).toBeTruthy();

      expect(fakeRedis.setExMock).toHaveBeenCalledTimes(1);
      const [key, ttl, serialized] = fakeRedis.setExMock.mock.calls[0]!;
      expect(key).toBe(REDIS_KEYS.oidcState('state-1234567890abcdef'));
      expect(ttl).toBe(REDIS_TTL_SECONDS.OIDC_STATE);
      expect(ttl).toBe(300);

      const stored = JSON.parse(serialized) as {
        provider: string;
        nonce: string;
        codeVerifier: string;
        txnHash: string;
        createdAt: number;
      };
      expect(stored.provider).toBe(OAUTH_PROVIDER.GOOGLE);
      expect(stored.nonce).toBe('nonce-1234567890abcdef');
      expect(stored.codeVerifier).toBe('verifier-1234567890abcdef');
      expect(stored.txnHash).toBe(createHash('sha256').update(rawTxn!, 'utf8').digest('hex'));
    });
  });

  describe('GET /api/v1/auth/oidc/google/callback', () => {
    it('rejects missing or replayed state with 401 ERR_OIDC_STATE_INVALID and clears oidc_txn cookie', async () => {
      const startRes = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/google')
        .expect(302);
      const rawTxn = extractCookieValue(
        startRes.headers['set-cookie'] as unknown as string[],
        COOKIE_NAMES.OIDC_TXN,
      )!;

      // Missing state param
      const missingRes = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/google/callback?code=auth-code')
        .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=${rawTxn}`)
        .expect(401);
      expect(missingRes.body.error.code).toBe(ERROR_CODES.ERR_OIDC_STATE_INVALID);
      expect(
        findSetCookieHeader(
          missingRes.headers['set-cookie'] as unknown as string[],
          COOKIE_NAMES.OIDC_TXN,
        ),
      ).toContain('Expires=Thu, 01 Jan 1970');

      // First valid callback consumes state via GETDEL
      googleProviderMock.exchangeCode.mockResolvedValue({
        provider: OAUTH_PROVIDER.GOOGLE,
        providerUserId: 'google-sub-1',
        email: 'new@example.com',
        emailVerified: true,
        displayName: 'New User',
      });
      repositoryMock.findOauthAccountWithUser.mockResolvedValue(null);
      repositoryMock.findUserByEmail.mockResolvedValue(null);
      repositoryMock.createOidcUserWithAccount.mockResolvedValue(TEST_USER_ID);

      await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/google/callback?code=auth-code&state=state-1234567890abcdef')
        .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=${rawTxn}`)
        .expect(302);

      // Second replay with same state must fail 401 ERR_OIDC_STATE_INVALID
      const replayRes = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/google/callback?code=auth-code&state=state-1234567890abcdef')
        .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=${rawTxn}`)
        .expect(401);
      expect(replayRes.body.error.code).toBe(ERROR_CODES.ERR_OIDC_STATE_INVALID);
      expect(googleProviderMock.exchangeCode).toHaveBeenCalledTimes(1);
    });

    it('rejects mismatched oidc_txn cookie with 401 ERR_OIDC_STATE_INVALID and consumes state', async () => {
      await request(app.getHttpServer()).get('/api/v1/auth/oidc/google').expect(302);

      const res = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/google/callback?code=auth-code&state=state-1234567890abcdef')
        .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=wrong-cookie-value`)
        .expect(401);

      expect(res.body.error.code).toBe(ERROR_CODES.ERR_OIDC_STATE_INVALID);
      expect(fakeRedis.getDelMock).toHaveBeenCalledTimes(1);
      expect(fakeRedis.store.size).toBe(0);
      expect(googleProviderMock.exchangeCode).not.toHaveBeenCalled();
      expect(
        findSetCookieHeader(
          res.headers['set-cookie'] as unknown as string[],
          COOKIE_NAMES.OIDC_TXN,
        ),
      ).toContain('Expires=Thu, 01 Jan 1970');
    });

    it('creates a new verified Google user, issues auth cookies, clears oidc_txn, and redirects', async () => {
      const startRes = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/google')
        .expect(302);
      const rawTxn = extractCookieValue(
        startRes.headers['set-cookie'] as unknown as string[],
        COOKIE_NAMES.OIDC_TXN,
      )!;

      googleProviderMock.exchangeCode.mockResolvedValue({
        provider: OAUTH_PROVIDER.GOOGLE,
        providerUserId: 'google-sub-new',
        email: 'Alice@Example.COM',
        emailVerified: true,
        displayName: 'Alice',
      });
      repositoryMock.findOauthAccountWithUser.mockResolvedValue(null);
      repositoryMock.findUserByEmail.mockResolvedValue(null);
      repositoryMock.createOidcUserWithAccount.mockResolvedValue(TEST_USER_ID);

      const res = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/google/callback?code=auth-code&state=state-1234567890abcdef')
        .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=${rawTxn}`)
        .expect(302);

      expect(res.headers['location']).toBe(SUCCESS_URL);
      expect(repositoryMock.createOidcUserWithAccount).toHaveBeenCalledWith(txMarker, {
        provider: OAUTH_PROVIDER.GOOGLE,
        providerUserId: 'google-sub-new',
        email: 'alice@example.com',
        emailVerified: true,
        displayName: 'Alice',
      });
      expect(sessionIssuerMock.issueSessionCookies).toHaveBeenCalledWith(
        TEST_USER_ID,
        expect.any(String),
        null,
      );

      const setCookies = res.headers['set-cookie'] as unknown as string[];
      expect(findSetCookieHeader(setCookies, COOKIE_NAMES.ACCESS_TOKEN)).toContain('HttpOnly');
      expect(findSetCookieHeader(setCookies, COOKIE_NAMES.REFRESH_TOKEN)).toContain(
        `Path=${COOKIE_PATHS.AUTH}`,
      );
      expect(findSetCookieHeader(setCookies, COOKIE_NAMES.CSRF_TOKEN)).not.toContain('HttpOnly');
      expect(findSetCookieHeader(setCookies, COOKIE_NAMES.OIDC_TXN)).toContain(
        'Expires=Thu, 01 Jan 1970',
      );
    });

    it('forwards RFC 9207 iss query param to exchangeCode when present', async () => {
      const startRes = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/google')
        .expect(302);
      const rawTxn = extractCookieValue(
        startRes.headers['set-cookie'] as unknown as string[],
        COOKIE_NAMES.OIDC_TXN,
      )!;

      googleProviderMock.exchangeCode.mockResolvedValue({
        provider: OAUTH_PROVIDER.GOOGLE,
        providerUserId: 'google-sub-iss',
        email: 'iss@example.com',
        emailVerified: true,
        displayName: 'Iss User',
      });
      repositoryMock.findOauthAccountWithUser.mockResolvedValue(null);
      repositoryMock.findUserByEmail.mockResolvedValue(null);
      repositoryMock.createOidcUserWithAccount.mockResolvedValue(TEST_USER_ID);

      await request(app.getHttpServer())
        .get(
          '/api/v1/auth/oidc/google/callback?code=auth-code&state=state-1234567890abcdef&iss=https://accounts.google.com',
        )
        .set('Cookie', `${COOKIE_NAMES.OIDC_TXN}=${rawTxn}`)
        .expect(302);

      expect(googleProviderMock.exchangeCode).toHaveBeenCalledWith(
        expect.objectContaining({
          code: 'auth-code',
          state: 'state-1234567890abcdef',
          iss: 'https://accounts.google.com',
        }),
      );
    });

    it('rejects existing email with emailVerified: false using 409 ERR_OIDC_EMAIL_UNVERIFIED', async () => {
      const { state, txnToken } = await oidcService.startFlow(OAUTH_PROVIDER.GOOGLE);
      googleProviderMock.exchangeCode.mockResolvedValue({
        provider: OAUTH_PROVIDER.GOOGLE,
        providerUserId: 'google-sub-unverified',
        email: 'victim@example.com',
        emailVerified: false,
        displayName: 'Victim',
      });
      repositoryMock.findOauthAccountWithUser.mockResolvedValue(null);
      repositoryMock.findUserByEmail.mockResolvedValue({
        id: TEST_USER_ID,
        status: USER_STATUS.ACTIVE,
        emailVerifiedAt: new Date(),
      });

      await expect(
        oidcService.handleCallback(OAUTH_PROVIDER.GOOGLE, {
          code: 'auth-code',
          state,
          txnCookie: txnToken,
          ipAddress: '127.0.0.1',
          userAgent: 'jest',
        }),
      ).rejects.toMatchObject({ code: ERROR_CODES.ERR_OIDC_EMAIL_UNVERIFIED });

      expect(repositoryMock.linkOauthAccount).not.toHaveBeenCalled();
      expect(sessionIssuerMock.issueSessionCookies).not.toHaveBeenCalled();
    });

    it('links existing active user when emailVerified is true and issues session', async () => {
      const { state, txnToken } = await oidcService.startFlow(OAUTH_PROVIDER.GOOGLE);
      googleProviderMock.exchangeCode.mockResolvedValue({
        provider: OAUTH_PROVIDER.GOOGLE,
        providerUserId: 'google-sub-link',
        email: 'existing@example.com',
        emailVerified: true,
        displayName: 'Existing User',
      });
      repositoryMock.findOauthAccountWithUser.mockResolvedValue(null);
      repositoryMock.findUserByEmail.mockResolvedValue({
        id: TEST_USER_ID,
        status: USER_STATUS.ACTIVE,
        emailVerifiedAt: new Date(),
      });

      const result = await oidcService.handleCallback(OAUTH_PROVIDER.GOOGLE, {
        code: 'auth-code',
        state,
        txnCookie: txnToken,
        ipAddress: '127.0.0.1',
        userAgent: 'jest',
      });

      expect(result.linked).toBe(true);
      expect(result.created).toBe(false);
      expect(result.userId).toBe(TEST_USER_ID);
      expect(repositoryMock.linkOauthAccount).toHaveBeenCalledTimes(1);
      expect(sessionIssuerMock.issueSessionCookies).toHaveBeenCalledWith(
        TEST_USER_ID,
        '127.0.0.1',
        'jest',
      );
    });

    it('rejects suspended user on existing link with 403 ERR_ACCOUNT_SUSPENDED', async () => {
      const { state, txnToken } = await oidcService.startFlow(OAUTH_PROVIDER.GOOGLE);
      googleProviderMock.exchangeCode.mockResolvedValue({
        provider: OAUTH_PROVIDER.GOOGLE,
        providerUserId: 'google-sub-suspended',
        email: 'suspended@example.com',
        emailVerified: true,
        displayName: 'Suspended User',
      });
      repositoryMock.findOauthAccountWithUser.mockResolvedValue({
        id: 'oauth-1',
        user: {
          id: TEST_USER_ID,
          status: USER_STATUS.SUSPENDED,
          email: 'suspended@example.com',
        },
      });

      await expect(
        oidcService.handleCallback(OAUTH_PROVIDER.GOOGLE, {
          code: 'auth-code',
          state,
          txnCookie: txnToken,
          ipAddress: '127.0.0.1',
          userAgent: 'jest',
        }),
      ).rejects.toMatchObject({ code: ERROR_CODES.ERR_ACCOUNT_SUSPENDED });

      expect(sessionIssuerMock.issueSessionCookies).not.toHaveBeenCalled();
    });
  });

  describe('OidcTransactionStore edge cases', () => {
    it('rejects corrupted Redis payload with ERR_OIDC_STATE_INVALID', async () => {
      await fakeRedis.setExMock(REDIS_KEYS.oidcState('bad-json'), 300, '{not-json');

      await expect(
        txnStore.consumeAndVerify(OAUTH_PROVIDER.GOOGLE, 'bad-json', 'any-token'),
      ).rejects.toMatchObject({
        code: ERROR_CODES.ERR_OIDC_STATE_INVALID,
      });
    });

    it('rejects expired record timestamp even if Redis key still exists', async () => {
      await fakeRedis.setExMock(
        REDIS_KEYS.oidcState('expired-ts'),
        300,
        JSON.stringify({
          provider: OAUTH_PROVIDER.GOOGLE,
          nonce: 'n',
          codeVerifier: 'v',
          txnHash: txnStore.hashTxnToken('t'),
          createdAt: Date.now() - (REDIS_TTL_SECONDS.OIDC_STATE * 1000 + 5000),
        }),
      );

      await expect(
        txnStore.consumeAndVerify(OAUTH_PROVIDER.GOOGLE, 'expired-ts', 't'),
      ).rejects.toMatchObject({
        code: ERROR_CODES.ERR_OIDC_STATE_INVALID,
      });
    });

    it('rejects cross-provider state replay (google state consumed as github)', async () => {
      const { state, txnToken } = await oidcService.startFlow(OAUTH_PROVIDER.GOOGLE);

      await expect(
        txnStore.consumeAndVerify(OAUTH_PROVIDER.GITHUB, state, txnToken),
      ).rejects.toMatchObject({
        code: ERROR_CODES.ERR_OIDC_STATE_INVALID,
      });
    });
  });

  describe('OidcRepository direct persistence invariants', () => {
    const repo = new OidcRepository(prismaMock as unknown as PrismaService);

    it('createOidcUserWithAccount creates user with passwordHash: null, links oauth_accounts, assigns user role', async () => {
      const txMock = {
        role: { findUnique: jest.fn().mockResolvedValue({ id: TEST_ROLE_ID }) },
        user: { create: jest.fn().mockResolvedValue({ id: TEST_USER_ID }) },
        oauthAccount: { create: jest.fn().mockResolvedValue({ id: 'oa-1' }) },
        userRole: { create: jest.fn().mockResolvedValue({ userId: TEST_USER_ID }) },
      };

      const userId = await repo.createOidcUserWithAccount(
        txMock as unknown as Prisma.TransactionClient,
        {
          provider: OAUTH_PROVIDER.GOOGLE,
          providerUserId: 'sub-42',
          email: 'brandnew@example.com',
          emailVerified: true,
          displayName: 'Brand New',
        },
      );

      expect(userId).toBe(TEST_USER_ID);
      expect(txMock.user.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          email: 'brandnew@example.com',
          passwordHash: null,
          displayName: 'Brand New',
          status: USER_STATUS.ACTIVE,
          emailVerifiedAt: expect.any(Date),
        }),
        select: { id: true },
      });
      expect(txMock.oauthAccount.create).toHaveBeenCalledWith({
        data: {
          userId: TEST_USER_ID,
          provider: OAUTH_PROVIDER.GOOGLE,
          providerUserId: 'sub-42',
          providerEmail: 'brandnew@example.com',
          emailVerified: true,
        },
      });
      expect(txMock.userRole.create).toHaveBeenCalledWith({
        data: { userId: TEST_USER_ID, roleId: TEST_ROLE_ID },
      });
    });

    it('unlinkAccount throws 400 ERR_LAST_AUTH_METHOD when passwordHash is null and providerCount <= 1', async () => {
      const txMock = {
        $queryRaw: jest.fn().mockResolvedValue([{ id: TEST_USER_ID, password_hash: null }]),
        oauthAccount: {
          findMany: jest
            .fn()
            .mockResolvedValue([{ id: 'oa-1', provider: OAUTH_PROVIDER.GOOGLE }]),
          delete: jest.fn(),
        },
      };

      await expect(
        repo.unlinkAccount(
          txMock as unknown as Prisma.TransactionClient,
          TEST_USER_ID,
          OAUTH_PROVIDER.GOOGLE,
        ),
      ).rejects.toMatchObject({ code: ERROR_CODES.ERR_LAST_AUTH_METHOD });

      expect(txMock.oauthAccount.delete).not.toHaveBeenCalled();
    });

    it('unlinkAccount deletes provider when user has a passwordHash', async () => {
      const txMock = {
        $queryRaw: jest
          .fn()
          .mockResolvedValue([{ id: TEST_USER_ID, password_hash: '$argon2id$hash' }]),
        oauthAccount: {
          findMany: jest
            .fn()
            .mockResolvedValue([{ id: 'oa-1', provider: OAUTH_PROVIDER.GOOGLE }]),
          delete: jest.fn().mockResolvedValue({ id: 'oa-1' }),
        },
      };

      await repo.unlinkAccount(
        txMock as unknown as Prisma.TransactionClient,
        TEST_USER_ID,
        OAUTH_PROVIDER.GOOGLE,
      );

      expect(txMock.oauthAccount.delete).toHaveBeenCalledWith({
        where: {
          userId_provider: { userId: TEST_USER_ID, provider: OAUTH_PROVIDER.GOOGLE },
        },
      });
    });
  });

  describe('Linked accounts and provider discovery endpoints', () => {
    it('GET /api/v1/auth/oidc/providers returns enabled status without colliding with :provider', async () => {
      const res = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/providers')
        .expect(200);

      expect(res.body).toEqual({
        providers: [
          { provider: OAUTH_PROVIDER.GOOGLE, enabled: true },
          { provider: OAUTH_PROVIDER.GITHUB, enabled: true },
        ],
      });
    });

    it('GET /api/v1/auth/oidc/accounts returns linked providers', async () => {
      const linkedAt = new Date('2026-01-01T00:00:00.000Z');
      repositoryMock.listAccounts.mockResolvedValue([
        {
          provider: OAUTH_PROVIDER.GOOGLE,
          providerEmail: 'alice@example.com',
          emailVerified: true,
          linkedAt,
        },
      ]);

      const res = await request(app.getHttpServer())
        .get('/api/v1/auth/oidc/accounts')
        .expect(200);

      expect(res.body).toEqual([
        {
          provider: OAUTH_PROVIDER.GOOGLE,
          providerEmail: 'alice@example.com',
          emailVerified: true,
          linkedAt: linkedAt.toISOString(),
        },
      ]);
    });

    it('DELETE /api/v1/auth/oidc/accounts/:provider validates enum and surfaces ERR_LAST_AUTH_METHOD', async () => {
      const invalidRes = await request(app.getHttpServer())
        .delete('/api/v1/auth/oidc/accounts/facebook')
        .expect(400);
      expect(invalidRes.body.error.code).toBe(ERROR_CODES.ERR_VALIDATION_FAILED);

      repositoryMock.unlinkAccount.mockRejectedValue(
        new AppException(ERROR_CODES.ERR_LAST_AUTH_METHOD),
      );
      const lastMethodRes = await request(app.getHttpServer())
        .delete('/api/v1/auth/oidc/accounts/google')
        .expect(400);
      expect(lastMethodRes.body.error.code).toBe(ERROR_CODES.ERR_LAST_AUTH_METHOD);
    });
  });
});
