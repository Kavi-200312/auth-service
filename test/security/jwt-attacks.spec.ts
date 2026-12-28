import { Controller, Get, type INestApplication } from '@nestjs/common';
import { APP_FILTER, APP_GUARD } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { SignJWT } from 'jose';
import { createPrivateKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import cookieParser from 'cookie-parser';
import request from 'supertest';
import { COOKIE_NAMES, HEADER_NAMES } from '../../src/common/constants/auth.constants';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { REDIS_KEYS } from '../../src/common/constants/redis.constants';
import { CurrentUser } from '../../src/common/decorators/current-user.decorator';
import { GlobalExceptionFilter } from '../../src/common/filters/global-exception.filter';
import { ACCESS_TOKEN_VERIFIER, JwtAuthGuard } from '../../src/common/guards/jwt-auth.guard';
import type { AuthenticatedUser } from '../../src/common/types/auth.types';
import { AppConfigService } from '../../src/config/config.service';
import { RedisService } from '../../src/infrastructure/redis/redis.service';
import { JwtKeyService } from '../../src/modules/auth/services/jwt-key.service';

@Controller('probe')
class JwtProbeController {
  @Get('protected')
  protected(@CurrentUser() user: AuthenticatedUser): AuthenticatedUser {
    return user;
  }
}

function generateRsaPemPair(): { privateKeyPem: string; publicKeyPem: string } {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

describe('Security: JWT attacks and revocation checks', () => {
  const activePair = generateRsaPemPair();
  const previousPair = generateRsaPemPair();
  const attackerPair = generateRsaPemPair();
  const ISSUER = 'https://auth.example.test';
  const AUDIENCE = 'auth-service-clients';

  const redisStore = new Map<string, string>();
  const mgetMock = jest.fn<Promise<(string | null)[]>, string[]>(async (...keys: string[]) =>
    keys.map((key) => redisStore.get(key) ?? null),
  );
  const redisMock = {
    getClient: () => ({ mget: mgetMock }),
  };

  let app: INestApplication;
  let activeKeyService: JwtKeyService;
  let previousKeyService: JwtKeyService;
  let attackerKeyService: JwtKeyService;

  beforeAll(async () => {
    const activeConfig = {
      jwtKeyId: 'kid-active',
      jwtPrivateKeyPem: activePair.privateKeyPem,
      jwtPublicKeyPem: activePair.publicKeyPem,
      jwtPreviousKeyId: 'kid-previous',
      jwtPreviousPublicKeyPem: previousPair.publicKeyPem,
      jwtIssuer: ISSUER,
      jwtAudience: AUDIENCE,
    };
    const previousConfig = {
      jwtKeyId: 'kid-previous',
      jwtPrivateKeyPem: previousPair.privateKeyPem,
      jwtPublicKeyPem: previousPair.publicKeyPem,
      jwtPreviousKeyId: undefined,
      jwtPreviousPublicKeyPem: undefined,
      jwtIssuer: ISSUER,
      jwtAudience: AUDIENCE,
    };
    const attackerConfig = {
      jwtKeyId: 'kid-attacker',
      jwtPrivateKeyPem: attackerPair.privateKeyPem,
      jwtPublicKeyPem: attackerPair.publicKeyPem,
      jwtPreviousKeyId: undefined,
      jwtPreviousPublicKeyPem: undefined,
      jwtIssuer: ISSUER,
      jwtAudience: AUDIENCE,
    };

    activeKeyService = new JwtKeyService(activeConfig as unknown as AppConfigService);
    previousKeyService = new JwtKeyService(previousConfig as unknown as AppConfigService);
    attackerKeyService = new JwtKeyService(attackerConfig as unknown as AppConfigService);

    const moduleRef = await Test.createTestingModule({
      controllers: [JwtProbeController],
      providers: [
        { provide: JwtKeyService, useValue: activeKeyService },
        { provide: ACCESS_TOKEN_VERIFIER, useValue: activeKeyService },
        { provide: RedisService, useValue: redisMock },
        { provide: APP_GUARD, useClass: JwtAuthGuard },
        { provide: APP_FILTER, useClass: GlobalExceptionFilter },
      ],
    }).compile();

    app = moduleRef.createNestApplication();
    app.use(cookieParser());
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    redisStore.clear();
    mgetMock.mockClear();
  });

  it('rejects alg: none unsigned JWT with 401 ERR_UNAUTHORIZED', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({
        sub: 'user-1',
        sid: 'sid-1',
        jti: 'jti-1',
        iss: ISSUER,
        aud: AUDIENCE,
        roles: ['admin'],
        tv: 1,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 900,
      }),
    ).toString('base64url');

    const res = await request(app.getHttpServer())
      .get('/probe/protected')
      .set(HEADER_NAMES.AUTHORIZATION, `Bearer ${header}.${payload}.`)
      .expect(401);

    expect(res.body.error.code).toBe(ERROR_CODES.ERR_UNAUTHORIZED);
  });

  it('rejects HS256 algorithm confusion signed with RSA public key', async () => {
    const hs256Token = await new SignJWT({
      sid: 'sid-1',
      roles: ['admin'],
      tv: 1,
    })
      .setProtectedHeader({ alg: 'HS256', kid: 'kid-active' })
      .setSubject('user-1')
      .setJti('jti-1')
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .setExpirationTime('15m')
      .sign(Buffer.from(activePair.publicKeyPem, 'utf8'));

    const res = await request(app.getHttpServer())
      .get('/probe/protected')
      .set(HEADER_NAMES.AUTHORIZATION, `Bearer ${hs256Token}`)
      .expect(401);

    expect(res.body.error.code).toBe(ERROR_CODES.ERR_UNAUTHORIZED);
  });

  it('rejects wrong issuer, wrong audience, expired exp, and unknown kid', async () => {
    const wrongIss = await new SignJWT({ sid: 'sid-1', roles: ['user'], tv: 1 })
      .setProtectedHeader({ alg: 'RS256', kid: 'kid-active' })
      .setSubject('user-1')
      .setJti('jti-iss')
      .setIssuer('https://evil.example')
      .setAudience(AUDIENCE)
      .setIssuedAt()
      .setExpirationTime('15m')
      .sign(generateKeyObj(activePair.privateKeyPem));

    const wrongAud = await new SignJWT({ sid: 'sid-1', roles: ['user'], tv: 1 })
      .setProtectedHeader({ alg: 'RS256', kid: 'kid-active' })
      .setSubject('user-1')
      .setJti('jti-aud')
      .setIssuer(ISSUER)
      .setAudience('other-api')
      .setIssuedAt()
      .setExpirationTime('15m')
      .sign(generateKeyObj(activePair.privateKeyPem));

    const expired = await new SignJWT({ sid: 'sid-1', roles: ['user'], tv: 1 })
      .setProtectedHeader({ alg: 'RS256', kid: 'kid-active' })
      .setSubject('user-1')
      .setJti('jti-exp')
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setIssuedAt(Math.floor(Date.now() / 1000) - 1200)
      .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
      .sign(generateKeyObj(activePair.privateKeyPem));

    const unknownKid = await attackerKeyService.signAccessToken({
      sub: 'user-1',
      sid: 'sid-1',
      jti: 'jti-kid',
      roles: ['admin'],
      tv: 1,
    });

    for (const token of [wrongIss, wrongAud, expired, unknownKid]) {
      const res = await request(app.getHttpServer())
        .get('/probe/protected')
        .set(HEADER_NAMES.AUTHORIZATION, `Bearer ${token}`)
        .expect(401);
      expect(res.body.error.code).toBe(ERROR_CODES.ERR_UNAUTHORIZED);
    }
  });

  it('accepts valid token signed by previous RSA key during key rotation overlap', async () => {
    const token = await previousKeyService.signAccessToken({
      sub: 'user-rotate',
      sid: 'sid-rotate',
      jti: 'jti-rotate',
      roles: ['user'],
      tv: 1,
    });

    const res = await request(app.getHttpServer())
      .get('/probe/protected')
      .set('Cookie', `${COOKIE_NAMES.ACCESS_TOKEN}=${token}`)
      .expect(200);

    expect(res.body.id).toBe('user-rotate');
    expect(res.body.sessionId).toBe('sid-rotate');
  });

  it('rejects revoked session ID and revoked user timestamp markers with 401 ERR_SESSION_REVOKED', async () => {
    const token = await activeKeyService.signAccessToken({
      sub: 'user-revoked',
      sid: 'sid-revoked',
      jti: 'jti-revoked',
      roles: ['user'],
      tv: 1,
    });

    redisStore.set(REDIS_KEYS.revokedSession('sid-revoked'), '1');
    const sidRes = await request(app.getHttpServer())
      .get('/probe/protected')
      .set(HEADER_NAMES.AUTHORIZATION, `Bearer ${token}`)
      .expect(401);
    expect(sidRes.body.error.code).toBe(ERROR_CODES.ERR_SESSION_REVOKED);

    redisStore.clear();
    redisStore.set(REDIS_KEYS.revokedUser('user-revoked'), String(Math.floor(Date.now() / 1000) + 5));
    const userRes = await request(app.getHttpServer())
      .get('/probe/protected')
      .set(HEADER_NAMES.AUTHORIZATION, `Bearer ${token}`)
      .expect(401);
    expect(userRes.body.error.code).toBe(ERROR_CODES.ERR_SESSION_REVOKED);
  });

  it('fails closed with 503 ERR_SERVICE_UNAVAILABLE when Redis denylist check fails', async () => {
    const token = await activeKeyService.signAccessToken({
      sub: 'user-1',
      sid: 'sid-1',
      jti: 'jti-1',
      roles: ['user'],
      tv: 1,
    });
    mgetMock.mockRejectedValueOnce(new Error('Redis connection dropped'));

    const res = await request(app.getHttpServer())
      .get('/probe/protected')
      .set(HEADER_NAMES.AUTHORIZATION, `Bearer ${token}`)
      .expect(503);

    expect(res.body.error.code).toBe(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
  });

  it('enforces tv:<n> revocation without locking out same-second tokens issued at the new version', async () => {
    const oldVersionToken = await activeKeyService.signAccessToken({
      sub: 'user-tv',
      sid: 'sid-old',
      jti: 'jti-old',
      roles: ['user'],
      tv: 1,
    });
    const newVersionToken = await activeKeyService.signAccessToken({
      sub: 'user-tv',
      sid: 'sid-new',
      jti: 'jti-new',
      roles: ['user'],
      tv: 2,
    });

    redisStore.set(REDIS_KEYS.revokedUser('user-tv'), 'tv:2');

    const oldRes = await request(app.getHttpServer())
      .get('/probe/protected')
      .set(HEADER_NAMES.AUTHORIZATION, `Bearer ${oldVersionToken}`)
      .expect(401);
    expect(oldRes.body.error.code).toBe(ERROR_CODES.ERR_SESSION_REVOKED);

    const newRes = await request(app.getHttpServer())
      .get('/probe/protected')
      .set(HEADER_NAMES.AUTHORIZATION, `Bearer ${newVersionToken}`)
      .expect(200);
    expect(newRes.body.tokenVersion).toBe(2);
  });

  it('rejects malformed Authorization header without falling back to a valid access_token cookie', async () => {
    const validCookieToken = await activeKeyService.signAccessToken({
      sub: 'user-cookie',
      sid: 'sid-cookie',
      jti: 'jti-cookie',
      roles: ['user'],
      tv: 1,
    });

    const res = await request(app.getHttpServer())
      .get('/probe/protected')
      .set(HEADER_NAMES.AUTHORIZATION, 'Basic dXNlcjpwYXNz')
      .set('Cookie', `${COOKIE_NAMES.ACCESS_TOKEN}=${validCookieToken}`)
      .expect(401);

    expect(res.body.error.code).toBe(ERROR_CODES.ERR_UNAUTHORIZED);
  });
});

function generateKeyObj(privatePem: string): KeyObject {
  return createPrivateKey(privatePem);
}
