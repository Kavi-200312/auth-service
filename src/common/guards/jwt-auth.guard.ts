import { CanActivate, ExecutionContext, Inject, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { COOKIE_NAMES, HEADER_NAMES, METADATA_KEYS } from '../constants/auth.constants';
import { ERROR_CODES } from '../constants/error.constants';
import { REDIS_KEYS } from '../constants/redis.constants';
import { AppException } from '../errors/app.exception';
import type { JwtClaims, RequestWithUser } from '../types/auth.types';
import { RedisService } from '../../infrastructure/redis/redis.service';

export const ACCESS_TOKEN_VERIFIER = Symbol('ACCESS_TOKEN_VERIFIER');

export interface AccessTokenVerifier {
  verifyAccessToken(token: string): Promise<JwtClaims>;
}

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    @Inject(ACCESS_TOKEN_VERIFIER)
    private readonly accessTokenVerifier: AccessTokenVerifier,
    private readonly redis: RedisService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const isPublic = this.reflector.getAllAndOverride<boolean | undefined>(
      METADATA_KEYS.IS_PUBLIC,
      [context.getHandler(), context.getClass()],
    );
    if (isPublic) {
      return true;
    }

    const request = context.switchToHttp().getRequest<RequestWithUser>();
    const token = this.extractAccessToken(request);
    if (!token) {
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }

    let claims: JwtClaims;
    try {
      claims = await this.accessTokenVerifier.verifyAccessToken(token);
    } catch (error) {
      if (error instanceof AppException) {
        throw error;
      }
      throw new AppException(ERROR_CODES.ERR_UNAUTHORIZED);
    }

    await this.assertSessionNotRevoked(claims);

    request.user = {
      id: claims.sub,
      sessionId: claims.sid,
      tokenId: claims.jti,
      roles: claims.roles,
      tokenVersion: claims.tv,
      issuedAt: claims.iat,
    };
    return true;
  }

  private extractAccessToken(request: RequestWithUser): string | null {
    const authHeader = request.headers?.[HEADER_NAMES.AUTHORIZATION];
    if (authHeader !== undefined) {
      // Never fall back to cookies when an explicit Authorization header is malformed (ADR-008).
      const headerValue = Array.isArray(authHeader) ? authHeader[0] : authHeader;
      if (
        typeof headerValue === 'string' &&
        headerValue.startsWith(HEADER_NAMES.BEARER_PREFIX)
      ) {
        const bearerToken = headerValue.slice(HEADER_NAMES.BEARER_PREFIX.length).trim();
        return bearerToken.length > 0 ? bearerToken : null;
      }
      return null;
    }

    const cookies: unknown = request.cookies;
    if (typeof cookies === 'object' && cookies !== null) {
      const rawCookie = (cookies as Record<string, unknown>)[COOKIE_NAMES.ACCESS_TOKEN];
      if (typeof rawCookie === 'string' && rawCookie.length > 0) {
        return rawCookie;
      }
    }
    return null;
  }

  private async assertSessionNotRevoked(claims: JwtClaims): Promise<void> {
    let values: (string | null)[];
    try {
      // Single Redis round-trip checks both per-session and user-wide revocation markers.
      values = await this.redis
        .getClient()
        .mget(REDIS_KEYS.revokedSession(claims.sid), REDIS_KEYS.revokedUser(claims.sub));
    } catch {
      throw new AppException(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
    }

    const [revokedSession, revokedUserAt] = values;
    if (revokedSession !== null && revokedSession !== undefined) {
      throw new AppException(ERROR_CODES.ERR_SESSION_REVOKED);
    }

    if (revokedUserAt !== null && revokedUserAt !== undefined) {
      if (revokedUserAt.startsWith('tv:')) {
        const minTokenVersion = Number(revokedUserAt.slice(3));
        if (!Number.isInteger(minTokenVersion) || claims.tv < minTokenVersion) {
          throw new AppException(ERROR_CODES.ERR_SESSION_REVOKED);
        }
        return;
      }

      // Backward compatibility for legacy epoch-second revocation markers.
      const revokedEpochSeconds = Number(revokedUserAt);
      if (!Number.isFinite(revokedEpochSeconds) || revokedEpochSeconds >= claims.iat) {
        throw new AppException(ERROR_CODES.ERR_SESSION_REVOKED);
      }
    }
  }
}
