import { AUTH_TTL_SECONDS, OAUTH_PROVIDER } from '../../common/constants/auth.constants';

export const GOOGLE_ISSUER_URL = 'https://accounts.google.com';
export const GOOGLE_OIDC_SCOPES = 'openid email profile';
export const OIDC_RESPONSE_TYPE = 'code';
export const OIDC_PKCE_METHOD = 'S256';
export const OIDC_ID_TOKEN_ALG = 'RS256';

export const OIDC_TXN_COOKIE_MAX_AGE_MS = AUTH_TTL_SECONDS.OIDC_TXN * 1000;
export const OIDC_TXN_HASH_ALGORITHM = 'sha256';
export const OIDC_HTTP_TIMEOUT_MS = 5000;

export const OIDC_CODE_MAX_LENGTH = 2048;
export const OIDC_STATE_MAX_LENGTH = 256;
export const OIDC_DISPLAY_NAME_MAX_LENGTH = 120;
export const OIDC_DEFAULT_DISPLAY_NAME = 'User';

export const OIDC_PROVIDER_VALUES = [OAUTH_PROVIDER.GOOGLE, OAUTH_PROVIDER.GITHUB] as const;

export const OIDC_SESSION_ISSUER = Symbol('OIDC_SESSION_ISSUER');
