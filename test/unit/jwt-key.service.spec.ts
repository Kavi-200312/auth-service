import { SignJWT } from 'jose';
import { ERROR_CODES } from '../../src/common/constants/error.constants';
import { AppException } from '../../src/common/errors/app.exception';
import type { AppConfigService } from '../../src/config/config.service';
import { JwtKeyService } from '../../src/modules/auth/services/jwt-key.service';
import { generateRsaKeyPair } from '../setup/keypair.fixture';

function createConfigStub(overrides: {
  keyId: string;
  privateKeyPem: string;
  publicKeyPem: string;
  previousKeyId?: string;
  previousPublicKeyPem?: string;
  issuer?: string;
  audience?: string;
}): AppConfigService {
  return {
    jwtKeyId: overrides.keyId,
    jwtPrivateKeyPem: overrides.privateKeyPem,
    jwtPublicKeyPem: overrides.publicKeyPem,
    jwtPreviousKeyId: overrides.previousKeyId,
    jwtPreviousPublicKeyPem: overrides.previousPublicKeyPem,
    jwtIssuer: overrides.issuer ?? 'https://auth.test.local',
    jwtAudience: overrides.audience ?? 'auth-service-clients',
  } as AppConfigService;
}

describe('JwtKeyService', () => {
  const activePair = generateRsaKeyPair();
  const previousPair = generateRsaKeyPair();

  it('signs and verifies RS256 access tokens with expected claims', async () => {
    const service = new JwtKeyService(
      createConfigStub({
        keyId: 'key-active-1',
        privateKeyPem: activePair.privateKeyPem,
        publicKeyPem: activePair.publicKeyPem,
      }),
    );
    await service.onModuleInit();

    const token = await service.signAccessToken({
      sub: 'user-1',
      sid: 'session-1',
      jti: 'jti-1',
      roles: ['user'],
      tv: 2,
    });

    const claims = await service.verifyAccessToken(token);
    expect(claims.sub).toBe('user-1');
    expect(claims.sid).toBe('session-1');
    expect(claims.jti).toBe('jti-1');
    expect(claims.iss).toBe('https://auth.test.local');
    expect(claims.aud).toBe('auth-service-clients');
    expect(claims.roles).toEqual(['user']);
    expect(claims.tv).toBe(2);
    expect(claims.exp - claims.iat).toBe(900);
  });

  it('rejects tampered tokens', async () => {
    const service = new JwtKeyService(
      createConfigStub({
        keyId: 'key-active-1',
        privateKeyPem: activePair.privateKeyPem,
        publicKeyPem: activePair.publicKeyPem,
      }),
    );
    await service.onModuleInit();

    const token = await service.signAccessToken({
      sub: 'user-1',
      sid: 'session-1',
      jti: 'jti-1',
      roles: ['user'],
      tv: 1,
    });
    const parts = token.split('.');
    const tampered = `${parts[0]}.${Buffer.from('{"sub":"admin","sid":"s","jti":"j","roles":["admin"],"tv":1}').toString('base64url')}.${parts[2]}`;

    await expect(service.verifyAccessToken(tampered)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_UNAUTHORIZED,
    });
  });

  it('rejects HS256 algorithm confusion tokens', async () => {
    const service = new JwtKeyService(
      createConfigStub({
        keyId: 'key-active-1',
        privateKeyPem: activePair.privateKeyPem,
        publicKeyPem: activePair.publicKeyPem,
      }),
    );
    await service.onModuleInit();

    const hsToken = await new SignJWT({ sid: 's1', roles: ['admin'], tv: 1 })
      .setProtectedHeader({ alg: 'HS256', kid: 'key-active-1' })
      .setSubject('user-1')
      .setJti('j1')
      .setIssuer('https://auth.test.local')
      .setAudience('auth-service-clients')
      .setIssuedAt()
      .setExpirationTime('15m')
      .sign(new TextEncoder().encode('super-secret-symmetric-key'));

    await expect(service.verifyAccessToken(hsToken)).rejects.toBeInstanceOf(AppException);
    await expect(service.verifyAccessToken(hsToken)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_UNAUTHORIZED,
    });
  });

  it('rejects tokens with wrong issuer or wrong audience', async () => {
    const issuerService = new JwtKeyService(
      createConfigStub({
        keyId: 'key-active-1',
        privateKeyPem: activePair.privateKeyPem,
        publicKeyPem: activePair.publicKeyPem,
        issuer: 'https://evil.local',
      }),
    );
    const audienceService = new JwtKeyService(
      createConfigStub({
        keyId: 'key-active-1',
        privateKeyPem: activePair.privateKeyPem,
        publicKeyPem: activePair.publicKeyPem,
        audience: 'wrong-audience',
      }),
    );
    const verifier = new JwtKeyService(
      createConfigStub({
        keyId: 'key-active-1',
        privateKeyPem: activePair.privateKeyPem,
        publicKeyPem: activePair.publicKeyPem,
      }),
    );
    await Promise.all([
      issuerService.onModuleInit(),
      audienceService.onModuleInit(),
      verifier.onModuleInit(),
    ]);

    const badIssToken = await issuerService.signAccessToken({
      sub: 'user-1',
      sid: 'session-1',
      jti: 'jti-1',
      roles: ['user'],
      tv: 1,
    });
    const badAudToken = await audienceService.signAccessToken({
      sub: 'user-1',
      sid: 'session-1',
      jti: 'jti-2',
      roles: ['user'],
      tv: 1,
    });

    await expect(verifier.verifyAccessToken(badIssToken)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_UNAUTHORIZED,
    });
    await expect(verifier.verifyAccessToken(badAudToken)).rejects.toMatchObject({
      code: ERROR_CODES.ERR_UNAUTHORIZED,
    });
  });

  it('verifies tokens signed by previous key during key rotation and exposes both public keys in JWKS', async () => {
    const oldSigner = new JwtKeyService(
      createConfigStub({
        keyId: 'key-old-0',
        privateKeyPem: previousPair.privateKeyPem,
        publicKeyPem: previousPair.publicKeyPem,
      }),
    );
    const rotatedService = new JwtKeyService(
      createConfigStub({
        keyId: 'key-active-1',
        privateKeyPem: activePair.privateKeyPem,
        publicKeyPem: activePair.publicKeyPem,
        previousKeyId: 'key-old-0',
        previousPublicKeyPem: previousPair.publicKeyPem,
      }),
    );
    await Promise.all([oldSigner.onModuleInit(), rotatedService.onModuleInit()]);

    const oldToken = await oldSigner.signAccessToken({
      sub: 'user-1',
      sid: 'session-1',
      jti: 'jti-old',
      roles: ['user'],
      tv: 1,
    });

    const claims = await rotatedService.verifyAccessToken(oldToken);
    expect(claims.sub).toBe('user-1');

    const jwks = await rotatedService.getPublicJwks();
    expect(jwks.keys).toHaveLength(2);
    expect(jwks.keys.map((key) => key.kid)).toEqual(['key-active-1', 'key-old-0']);
    for (const key of jwks.keys) {
      expect(key.kty).toBe('RSA');
      expect(key.use).toBe('sig');
      expect(key.alg).toBe('RS256');
      expect(key.d).toBeUndefined();
      expect(key.p).toBeUndefined();
      expect(key.q).toBeUndefined();
    }
  });
});
