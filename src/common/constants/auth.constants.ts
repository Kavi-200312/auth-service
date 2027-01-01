export const API_PREFIX = 'api/v1';

export const COOKIE_NAMES = {
  ACCESS_TOKEN: 'access_token',
  REFRESH_TOKEN: 'refresh_token',
  CSRF_TOKEN: 'csrf_token',
  OIDC_TXN: 'oidc_txn',
} as const;

export const COOKIE_PATHS = {
  ROOT: '/',
  AUTH: `/${API_PREFIX}/auth`,
  OIDC: `/${API_PREFIX}/auth/oidc`,
} as const;

export const HEADER_NAMES = {
  AUTHORIZATION: 'authorization',
  BEARER_PREFIX: 'Bearer ',
  CSRF_TOKEN: 'x-csrf-token',
  REQUEST_ID: 'x-request-id',
  ORIGIN: 'origin',
  REFERER: 'referer',
  RETRY_AFTER: 'retry-after',
  RATE_LIMIT_LIMIT: 'x-ratelimit-limit',
  RATE_LIMIT_REMAINING: 'x-ratelimit-remaining',
  RATE_LIMIT_RESET: 'x-ratelimit-reset',
} as const;

export const AUTH_TTL_SECONDS = {
  ACCESS_TOKEN: 15 * 60,
  REFRESH_TOKEN: 7 * 24 * 60 * 60,
  CSRF_TOKEN: 7 * 24 * 60 * 60,
  OIDC_TXN: 5 * 60,
  EMAIL_VERIFY: 24 * 60 * 60,
  PASSWORD_RESET: 60 * 60,
} as const;

export const TOKEN_BYTES = {
  REFRESH: 32,
  CSRF: 32,
  VERIFICATION: 32,
  OIDC: 32,
} as const;

export const ARGON2_OPTIONS = {
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 1,
} as const;

export const JWT_ALGORITHM = 'RS256' as const;

export const USER_STATUS = {
  ACTIVE: 'active',
  SUSPENDED: 'suspended',
} as const;

export type UserStatus = (typeof USER_STATUS)[keyof typeof USER_STATUS];

export const OAUTH_PROVIDER = {
  GOOGLE: 'google',
  GITHUB: 'github',
} as const;

export type OAuthProvider = (typeof OAUTH_PROVIDER)[keyof typeof OAUTH_PROVIDER];

export const VERIFICATION_TOKEN_TYPE = {
  EMAIL_VERIFY: 'email_verify',
  PASSWORD_RESET: 'password_reset',
} as const;

export type VerificationTokenType =
  (typeof VERIFICATION_TOKEN_TYPE)[keyof typeof VERIFICATION_TOKEN_TYPE];

export const SESSION_REVOKE_REASON = {
  LOGOUT: 'logout',
  LOGOUT_ALL: 'logout_all',
  REUSE_DETECTED: 'reuse_detected',
  PASSWORD_RESET: 'password_reset',
  PASSWORD_CHANGE: 'password_change',
  ADMIN_REVOKE: 'admin_revoke',
  USER_SUSPENDED: 'user_suspended',
} as const;

export type SessionRevokeReason =
  (typeof SESSION_REVOKE_REASON)[keyof typeof SESSION_REVOKE_REASON];

export const METADATA_KEYS = {
  IS_PUBLIC: 'auth:is_public',
  REQUIRED_PERMISSIONS: 'auth:required_permissions',
  RATE_LIMIT: 'auth:rate_limit',
  SKIP_RATE_LIMIT: 'auth:skip_rate_limit',
  SKIP_CSRF: 'auth:skip_csrf',
} as const;

export const RATE_LIMIT_TIERS = {
  LOGIN: { name: 'login', limit: 5, ipLimit: 20, windowSeconds: 60 },
  REGISTER: { name: 'register', limit: 5, windowSeconds: 15 * 60 },
  FORGOT_PASSWORD: { name: 'forgot_password', limit: 3, ipLimit: 10, windowSeconds: 15 * 60 },
  RESEND_VERIFICATION: { name: 'resend_verification', limit: 3, ipLimit: 10, windowSeconds: 15 * 60 },
  REFRESH: { name: 'refresh', limit: 30, windowSeconds: 60 },
  OIDC: { name: 'oidc', limit: 15, windowSeconds: 60 },
  DEFAULT: { name: 'default', limit: 120, windowSeconds: 60 },
} as const;

export type RateLimitTierName = (typeof RATE_LIMIT_TIERS)[keyof typeof RATE_LIMIT_TIERS]['name'];

export const HEALTH_CHECK_TIMEOUT_MS = 2000;

export const MAX_REQUEST_ID_LENGTH = 64;
export const SAFE_REQUEST_ID_PATTERN = /^[a-zA-Z0-9._:-]+$/;

export const MAIL_PROVIDERS = {
  MAILPIT: 'mailpit',
  RESEND: 'resend',
  MEMORY: 'memory',
} as const;

export type MailProvider = (typeof MAIL_PROVIDERS)[keyof typeof MAIL_PROVIDERS];
