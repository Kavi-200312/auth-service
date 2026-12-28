import { timingSafeEqual } from 'node:crypto';
import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  COOKIE_NAMES,
  HEADER_NAMES,
  METADATA_KEYS,
} from '../constants/auth.constants';
import { ERROR_CODES } from '../constants/error.constants';
import { AppException } from '../errors/app.exception';
import type { RequestWithUser } from '../types/auth.types';
import { AppConfigService } from '../../config/config.service';

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function parseOrigin(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed === 'null') {
    return undefined;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.origin === 'null') {
      return undefined;
    }
    return parsed.origin;
  } catch {
    return undefined;
  }
}

function readHeaderValue(value: string | string[] | undefined): string | undefined {
  if (typeof value === 'string') {
    return value;
  }
  return undefined;
}

function hasNonEmptyCookie(request: RequestWithUser, name: string): boolean {
  const cookies: unknown = request.cookies;
  if (typeof cookies !== 'object' || cookies === null) {
    return false;
  }
  const value = (cookies as Record<string, unknown>)[name];
  return typeof value === 'string' && value.length > 0;
}

function readCookieString(request: RequestWithUser, name: string): string | undefined {
  const cookies: unknown = request.cookies;
  if (typeof cookies !== 'object' || cookies === null) {
    return undefined;
  }
  const value = (cookies as Record<string, unknown>)[name];
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function isPureBearerRequest(request: RequestWithUser): boolean {
  const authHeader = readHeaderValue(request.headers[HEADER_NAMES.AUTHORIZATION]);
  if (
    typeof authHeader !== 'string' ||
    !authHeader.startsWith(HEADER_NAMES.BEARER_PREFIX) ||
    authHeader.slice(HEADER_NAMES.BEARER_PREFIX.length).trim().length === 0
  ) {
    return false;
  }
  const hasAuthCookie =
    hasNonEmptyCookie(request, COOKIE_NAMES.ACCESS_TOKEN) ||
    hasNonEmptyCookie(request, COOKIE_NAMES.REFRESH_TOKEN);
  return !hasAuthCookie;
}

@Injectable()
export class CsrfGuard implements CanActivate {
  private readonly allowedOrigins: ReadonlySet<string>;

  constructor(
    private readonly reflector: Reflector,
    config: AppConfigService,
  ) {
    const normalized = new Set<string>();
    for (const origin of config.corsAllowedOrigins) {
      normalized.add(parseOrigin(origin) ?? origin.trim());
    }
    this.allowedOrigins = normalized;
  }

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<RequestWithUser>();
    if (!UNSAFE_METHODS.has(request.method.toUpperCase())) {
      return true;
    }

    // Validate Origin/Referer even on @SkipCsrf() routes to block cross-site login/reset posts.
    this.assertAllowedSourceOrigin(request);

    const skipCsrf =
      this.reflector.getAllAndOverride<boolean>(METADATA_KEYS.SKIP_CSRF, [
        context.getHandler(),
        context.getClass(),
      ]) ?? false;

    if (skipCsrf || isPureBearerRequest(request)) {
      return true;
    }

    this.assertDoubleSubmitToken(request);
    return true;
  }

  private assertAllowedSourceOrigin(request: RequestWithUser): void {
    const rawOriginHeader = request.headers[HEADER_NAMES.ORIGIN];
    if (rawOriginHeader !== undefined) {
      const originValue = readHeaderValue(rawOriginHeader);
      const parsedOrigin = originValue !== undefined ? parseOrigin(originValue) : undefined;
      if (parsedOrigin === undefined || !this.allowedOrigins.has(parsedOrigin)) {
        throw new AppException(ERROR_CODES.ERR_CSRF_INVALID, 'Disallowed request origin');
      }
      return;
    }

    const rawRefererHeader = request.headers[HEADER_NAMES.REFERER];
    if (rawRefererHeader !== undefined) {
      const refererValue = readHeaderValue(rawRefererHeader);
      const parsedOrigin = refererValue !== undefined ? parseOrigin(refererValue) : undefined;
      if (parsedOrigin === undefined || !this.allowedOrigins.has(parsedOrigin)) {
        throw new AppException(ERROR_CODES.ERR_CSRF_INVALID, 'Disallowed request referer');
      }
    }
  }

  private assertDoubleSubmitToken(request: RequestWithUser): void {
    const cookieToken = readCookieString(request, COOKIE_NAMES.CSRF_TOKEN);
    const headerToken = readHeaderValue(request.headers[HEADER_NAMES.CSRF_TOKEN]);

    if (
      cookieToken === undefined ||
      headerToken === undefined ||
      headerToken.length === 0
    ) {
      throw new AppException(ERROR_CODES.ERR_CSRF_INVALID);
    }

    const cookieBytes = Buffer.from(cookieToken, 'utf8');
    const headerBytes = Buffer.from(headerToken, 'utf8');

    if (cookieBytes.byteLength !== headerBytes.byteLength) {
      throw new AppException(ERROR_CODES.ERR_CSRF_INVALID);
    }

    if (!timingSafeEqual(cookieBytes, headerBytes)) {
      throw new AppException(ERROR_CODES.ERR_CSRF_INVALID);
    }
  }
}
