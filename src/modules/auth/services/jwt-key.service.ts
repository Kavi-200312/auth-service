import { Injectable, OnModuleInit } from '@nestjs/common';
import {
  SignJWT,
  decodeProtectedHeader,
  exportJWK,
  importPKCS8,
  importSPKI,
  jwtVerify,
  type JWTPayload,
  type KeyLike,
} from 'jose';
import { AUTH_TTL_SECONDS, JWT_ALGORITHM } from '../../../common/constants/auth.constants';
import { ERROR_CODES } from '../../../common/constants/error.constants';
import { AppException } from '../../../common/errors/app.exception';
import type { JwtClaims } from '../../../common/types/auth.types';
import { AppConfigService } from '../../../config/config.service';
import type { AccessTokenInput, JwksDocument, LoadedKeyState, PublicJwk } from '../auth.types';

@Injectable()
export class JwtKeyService implements OnModuleInit {
  private initPromise: Promise<LoadedKeyState> | null = null;

  constructor(private readonly config: AppConfigService) {}

  async onModuleInit(): Promise<void> {
    await this.ensureLoaded();
  }

  async signAccessToken(input: AccessTokenInput): Promise<string> {
    const state = await this.ensureLoaded();
    const nowSeconds = Math.floor(Date.now() / 1000);

    return new SignJWT({
      sid: input.sid,
      roles: [...input.roles],
      tv: input.tv,
    })
      .setProtectedHeader({
        alg: JWT_ALGORITHM,
        kid: state.activeKeyId,
        typ: 'JWT',
      })
      .setSubject(input.sub)
      .setJti(input.jti)
      .setIssuer(this.config.jwtIssuer)
      .setAudience(this.config.jwtAudience)
      .setIssuedAt(nowSeconds)
      .setExpirationTime(nowSeconds + AUTH_TTL_SECONDS.ACCESS_TOKEN)
      .sign(state.signingKey);
  }

  async verifyAccessToken(token: string): Promise<JwtClaims> {
    const state = await this.ensureLoaded();

    let header: { alg?: unknown; kid?: unknown };
    try {
      header = decodeProtectedHeader(token);
    } catch {
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }

    if (header.alg !== JWT_ALGORITHM || typeof header.kid !== 'string') {
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }

    const verifyKey = state.verifyKeys.get(header.kid);
    if (!verifyKey) {
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }

    try {
      const { payload } = await jwtVerify(token, verifyKey, {
        algorithms: [JWT_ALGORITHM],
        issuer: this.config.jwtIssuer,
        audience: this.config.jwtAudience,
      });
      return this.parseClaims(payload);
    } catch {
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }
  }

  async getPublicJwks(): Promise<JwksDocument> {
    const state = await this.ensureLoaded();
    return state.jwks;
  }

  private ensureLoaded(): Promise<LoadedKeyState> {
    if (!this.initPromise) {
      this.initPromise = this.loadKeys().catch((err: unknown) => {
        // Clear poisoned promise so transient key-load failures can recover.
        this.initPromise = null;
        throw err;
      });
    }
    return this.initPromise;
  }

  private async loadKeys(): Promise<LoadedKeyState> {
    const activeKeyId = this.config.jwtKeyId;
    const signingKey = await importPKCS8(this.config.jwtPrivateKeyPem, JWT_ALGORITHM);
    const activePublicKey = await importSPKI(this.config.jwtPublicKeyPem, JWT_ALGORITHM);
    const verifyKeys = new Map<string, KeyLike>([[activeKeyId, activePublicKey]]);

    const activeJwk: PublicJwk = {
      ...(await exportJWK(activePublicKey)),
      kid: activeKeyId,
      use: 'sig',
      alg: JWT_ALGORITHM,
    };
    const keys: PublicJwk[] = [activeJwk];

    const prevKeyId = this.config.jwtPreviousKeyId;
    const prevPublicPem = this.config.jwtPreviousPublicKeyPem;
    if (prevKeyId && prevPublicPem) {
      const prevPublicKey = await importSPKI(prevPublicPem, JWT_ALGORITHM);
      verifyKeys.set(prevKeyId, prevPublicKey);
      keys.push({
        ...(await exportJWK(prevPublicKey)),
        kid: prevKeyId,
        use: 'sig',
        alg: JWT_ALGORITHM,
      });
    }

    return {
      activeKeyId,
      signingKey,
      verifyKeys,
      jwks: { keys },
    };
  }

  private parseClaims(payload: JWTPayload): JwtClaims {
    const { sub, sid, jti, iss, aud, roles, tv, iat, exp } = payload;
    if (
      typeof sub !== 'string' ||
      typeof sid !== 'string' ||
      typeof jti !== 'string' ||
      typeof iss !== 'string' ||
      typeof aud !== 'string' ||
      !Array.isArray(roles) ||
      !roles.every((role): role is string => typeof role === 'string') ||
      typeof tv !== 'number' ||
      !Number.isInteger(tv) ||
      typeof iat !== 'number' ||
      typeof exp !== 'number'
    ) {
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }

    return { sub, sid, jti, iss, aud, roles, tv, iat, exp };
  }
}
