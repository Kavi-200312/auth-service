import type { Request } from 'express';
import type { RateLimitTierName } from '../constants/auth.constants';

export interface JwtClaims {
  readonly sub: string;
  readonly sid: string;
  readonly jti: string;
  readonly iss: string;
  readonly aud: string;
  readonly roles: readonly string[];
  readonly tv: number;
  readonly iat: number;
  readonly exp: number;
}

export interface AuthenticatedUser {
  readonly id: string;
  readonly sessionId: string;
  readonly tokenId: string;
  readonly roles: readonly string[];
  readonly tokenVersion: number;
  readonly issuedAt: number;
}

export interface ResolvedScope {
  readonly scope: string;
  readonly rank: number;
}

export type EffectivePermissionMap = Record<string, ResolvedScope>;

export interface CookieOptionsConfig {
  readonly httpOnly: boolean;
  readonly secure: boolean;
  readonly sameSite: 'lax' | 'strict' | 'none';
  readonly path: string;
  readonly maxAge: number;
}

export interface RateLimitConfig {
  readonly tier: RateLimitTierName;
  readonly limit: number;
  readonly windowSeconds: number;
  readonly ipLimit?: number;
}

export interface CachedLuaScript {
  readonly source: string;
  readonly sha: string;
}

export interface RequestWithUser extends Request {
  user?: AuthenticatedUser;
  resolvedScopes?: EffectivePermissionMap;
}

export interface ErrorDetail {
  readonly field?: string;
  readonly message: string;
}

export interface ErrorResponseEnvelope {
  readonly error: {
    readonly code: string;
    readonly message: string;
    readonly requestId: string;
    readonly details: readonly ErrorDetail[];
  };
}

export interface MappedExceptionResult {
  readonly status: number;
  readonly body: ErrorResponseEnvelope;
}

export interface MailMessage {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html: string;
}

export interface LivenessResult {
  readonly status: 'ok';
}

export interface HealthProbeResult {
  readonly status: 'ok' | 'error';
  readonly checks: {
    readonly postgres: 'up' | 'down';
    readonly redis: 'up' | 'down';
  };
}
