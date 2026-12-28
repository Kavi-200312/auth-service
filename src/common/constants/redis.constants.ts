import { AUTH_TTL_SECONDS } from './auth.constants';

export const REDIS_PREFIXES = {
  RATE_LIMIT: 'rl:',
  OIDC_STATE: 'oidc:state:',
  REVOKED_SESSION: 'revoked:sid:',
  REVOKED_USER: 'revoked:user:',
  RBAC_EFFECTIVE: 'rbac:effective:',
} as const;

export const REDIS_TTL_SECONDS = {
  OIDC_STATE: AUTH_TTL_SECONDS.OIDC_TXN,
  REVOKED_SESSION: AUTH_TTL_SECONDS.ACCESS_TOKEN,
  REVOKED_USER: AUTH_TTL_SECONDS.ACCESS_TOKEN,
  RBAC_EFFECTIVE: 5 * 60,
} as const;

export const REDIS_KEYS = {
  oidcState: (state: string): string => `${REDIS_PREFIXES.OIDC_STATE}${state}`,
  revokedSession: (sessionId: string): string => `${REDIS_PREFIXES.REVOKED_SESSION}${sessionId}`,
  revokedUser: (userId: string): string => `${REDIS_PREFIXES.REVOKED_USER}${userId}`,
  rbacEffective: (userId: string): string => `${REDIS_PREFIXES.RBAC_EFFECTIVE}${userId}`,
} as const;
