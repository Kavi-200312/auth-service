import type { Response } from 'express';
import {
  AUTH_TTL_SECONDS,
  COOKIE_NAMES,
  COOKIE_PATHS,
} from '../../../common/constants/auth.constants';
import type { CookieOptionsConfig } from '../../../common/types/auth.types';
import type { IssuedAuthTokens } from '../auth.types';

function buildCookieOptions(
  path: string,
  maxAgeSeconds: number,
  httpOnly: boolean,
  isProduction: boolean,
): CookieOptionsConfig {
  return {
    httpOnly,
    secure: isProduction,
    sameSite: 'lax',
    path,
    maxAge: maxAgeSeconds * 1000,
  };
}

function buildClearCookieOptions(
  path: string,
  httpOnly: boolean,
  isProduction: boolean,
): Omit<CookieOptionsConfig, 'maxAge'> {
  return {
    httpOnly,
    secure: isProduction,
    sameSite: 'lax',
    path,
  };
}

export function setAuthCookies(
  res: Response,
  tokens: IssuedAuthTokens,
  isProduction: boolean,
): void {
  res.cookie(
    COOKIE_NAMES.ACCESS_TOKEN,
    tokens.accessToken,
    buildCookieOptions(COOKIE_PATHS.ROOT, AUTH_TTL_SECONDS.ACCESS_TOKEN, true, isProduction),
  );
  res.cookie(
    COOKIE_NAMES.REFRESH_TOKEN,
    tokens.refreshToken,
    buildCookieOptions(COOKIE_PATHS.AUTH, AUTH_TTL_SECONDS.REFRESH_TOKEN, true, isProduction),
  );
  setCsrfCookie(res, tokens.csrfToken, isProduction);
}

export function setCsrfCookie(
  res: Response,
  csrfToken: string,
  isProduction: boolean,
): void {
  // csrf_token must be JS-readable so browsers can echo it in X-CSRF-Token.
  res.cookie(
    COOKIE_NAMES.CSRF_TOKEN,
    csrfToken,
    buildCookieOptions(COOKIE_PATHS.ROOT, AUTH_TTL_SECONDS.CSRF_TOKEN, false, isProduction),
  );
}

export function clearAuthCookies(res: Response, isProduction: boolean): void {
  res.clearCookie(
    COOKIE_NAMES.ACCESS_TOKEN,
    buildClearCookieOptions(COOKIE_PATHS.ROOT, true, isProduction),
  );
  res.clearCookie(
    COOKIE_NAMES.REFRESH_TOKEN,
    buildClearCookieOptions(COOKIE_PATHS.AUTH, true, isProduction),
  );
  res.clearCookie(
    COOKIE_NAMES.CSRF_TOKEN,
    buildClearCookieOptions(COOKIE_PATHS.ROOT, false, isProduction),
  );
}
