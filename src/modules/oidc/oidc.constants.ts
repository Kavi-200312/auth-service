import { AUTH_TTL_SECONDS, OAUTH_PROVIDER } from '../../common/constants/auth.constants';

export const GOOGLE_ISSUER_URL = 'https://accounts.google.com';
export const GOOGLE_OIDC_SCOPES = 'openid email profile';
export const OIDC_RESPONSE_TYPE = 'code';
export const OIDC_PKCE_METHOD = 'S256';
export const OIDC_ID_TOKEN_ALG = 'RS256';

export const GITHUB_AUTHORIZE_URL = 'https://github.com/login/oauth/authorize';
export const GITHUB_TOKEN_URL = 'https://github.com/login/oauth/access_token';
export const GITHUB_USER_URL = 'https://api.github.com/user';
export const GITHUB_EMAILS_URL = 'https://api.github.com/user/emails';
export const GITHUB_OAUTH_SCOPES = 'read:user user:email';
export const GITHUB_API_VERSION = '2022-11-28';
export const GITHUB_ACCEPT_HEADER = 'application/vnd.github+json';
export const GITHUB_USER_AGENT = 'auth-service';

export const OIDC_TXN_COOKIE_MAX_AGE_MS = AUTH_TTL_SECONDS.OIDC_TXN * 1000;
export const OIDC_TXN_HASH_ALGORITHM = 'sha256';
export const OIDC_HTTP_TIMEOUT_MS = 5000;

export const OIDC_CODE_MAX_LENGTH = 2048;
export const OIDC_STATE_MAX_LENGTH = 256;
export const OIDC_ISSUER_MAX_LENGTH = 512;
export const OIDC_DISPLAY_NAME_MAX_LENGTH = 120;
export const OIDC_DEFAULT_DISPLAY_NAME = 'User';

export const OIDC_PROVIDER_VALUES = [OAUTH_PROVIDER.GOOGLE, OAUTH_PROVIDER.GITHUB] as const;

export const OIDC_SESSION_ISSUER = Symbol('OIDC_SESSION_ISSUER');
export const OAUTH_PROVIDERS = Symbol('OAUTH_PROVIDERS');