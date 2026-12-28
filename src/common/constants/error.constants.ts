import { HttpStatus } from '@nestjs/common';

export const ERROR_CODES = {
  ERR_VALIDATION_FAILED: 'ERR_VALIDATION_FAILED',
  ERR_LAST_AUTH_METHOD: 'ERR_LAST_AUTH_METHOD',
  ERR_INVALID_TOKEN: 'ERR_INVALID_TOKEN',
  ERR_INVALID_CREDENTIALS: 'ERR_INVALID_CREDENTIALS',
  ERR_UNAUTHORIZED: 'ERR_UNAUTHORIZED',
  ERR_INVALID_REFRESH_TOKEN: 'ERR_INVALID_REFRESH_TOKEN',
  ERR_TOKEN_REUSE_DETECTED: 'ERR_TOKEN_REUSE_DETECTED',
  ERR_SESSION_REVOKED: 'ERR_SESSION_REVOKED',
  ERR_CSRF_INVALID: 'ERR_CSRF_INVALID',
  ERR_FORBIDDEN: 'ERR_FORBIDDEN',
  ERR_ACCOUNT_SUSPENDED: 'ERR_ACCOUNT_SUSPENDED',
  ERR_NOT_FOUND: 'ERR_NOT_FOUND',
  ERR_CONFLICT: 'ERR_CONFLICT',
  ERR_OIDC_EMAIL_UNVERIFIED: 'ERR_OIDC_EMAIL_UNVERIFIED',
  ERR_OIDC_STATE_INVALID: 'ERR_OIDC_STATE_INVALID',
  ERR_RATE_LIMITED: 'ERR_RATE_LIMITED',
  ERR_SERVICE_UNAVAILABLE: 'ERR_SERVICE_UNAVAILABLE',
  ERR_INTERNAL: 'ERR_INTERNAL',
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

export const ERROR_DEFINITIONS: Readonly<
  Record<ErrorCode, { readonly status: HttpStatus; readonly message: string }>
> = {
  [ERROR_CODES.ERR_VALIDATION_FAILED]: {
    status: HttpStatus.BAD_REQUEST,
    message: 'Validation failed',
  },
  [ERROR_CODES.ERR_LAST_AUTH_METHOD]: {
    status: HttpStatus.BAD_REQUEST,
    message: 'Cannot unlink the last authentication method',
  },
  [ERROR_CODES.ERR_INVALID_TOKEN]: {
    status: HttpStatus.BAD_REQUEST,
    message: 'Invalid, expired, or already used token',
  },
  [ERROR_CODES.ERR_INVALID_CREDENTIALS]: {
    status: HttpStatus.UNAUTHORIZED,
    message: 'Invalid email or password',
  },
  [ERROR_CODES.ERR_UNAUTHORIZED]: {
    status: HttpStatus.UNAUTHORIZED,
    message: 'Authentication required',
  },
  [ERROR_CODES.ERR_INVALID_REFRESH_TOKEN]: {
    status: HttpStatus.UNAUTHORIZED,
    message: 'Invalid or expired refresh token',
  },
  [ERROR_CODES.ERR_TOKEN_REUSE_DETECTED]: {
    status: HttpStatus.UNAUTHORIZED,
    message: 'Refresh token reuse detected; session revoked',
  },
  [ERROR_CODES.ERR_SESSION_REVOKED]: {
    status: HttpStatus.UNAUTHORIZED,
    message: 'Session has been revoked',
  },
  [ERROR_CODES.ERR_CSRF_INVALID]: {
    status: HttpStatus.FORBIDDEN,
    message: 'Invalid or missing CSRF token',
  },
  [ERROR_CODES.ERR_FORBIDDEN]: {
    status: HttpStatus.FORBIDDEN,
    message: 'Insufficient permissions',
  },
  [ERROR_CODES.ERR_ACCOUNT_SUSPENDED]: {
    status: HttpStatus.FORBIDDEN,
    message: 'Account is suspended',
  },
  [ERROR_CODES.ERR_NOT_FOUND]: {
    status: HttpStatus.NOT_FOUND,
    message: 'Resource not found',
  },
  [ERROR_CODES.ERR_CONFLICT]: {
    status: HttpStatus.CONFLICT,
    message: 'Resource already exists',
  },
  [ERROR_CODES.ERR_OIDC_EMAIL_UNVERIFIED]: {
    status: HttpStatus.CONFLICT,
    message: 'OIDC email is not verified for existing account linking',
  },
  [ERROR_CODES.ERR_OIDC_STATE_INVALID]: {
    status: HttpStatus.UNAUTHORIZED,
    message: 'Invalid or expired OIDC state',
  },
  [ERROR_CODES.ERR_RATE_LIMITED]: {
    status: HttpStatus.TOO_MANY_REQUESTS,
    message: 'Too many requests',
  },
  [ERROR_CODES.ERR_SERVICE_UNAVAILABLE]: {
    status: HttpStatus.SERVICE_UNAVAILABLE,
    message: 'Service temporarily unavailable',
  },
  [ERROR_CODES.ERR_INTERNAL]: {
    status: HttpStatus.INTERNAL_SERVER_ERROR,
    message: 'Internal server error',
  },
};

export const PRISMA_ERROR_CODES = {
  UNIQUE_CONSTRAINT: 'P2002',
  RECORD_NOT_FOUND: 'P2025',
} as const;
