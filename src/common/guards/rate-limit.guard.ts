import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { CanActivate, ExecutionContext, Injectable, Logger } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Response } from 'express';
import {
  HEADER_NAMES,
  METADATA_KEYS,
  RATE_LIMIT_TIERS,
} from '../constants/auth.constants';
import { ERROR_CODES } from '../constants/error.constants';
import { REDIS_PREFIXES } from '../constants/redis.constants';
import { AppException } from '../errors/app.exception';
import type { CachedLuaScript, RateLimitConfig, RequestWithUser } from '../types/auth.types';
import { RedisService } from '../../infrastructure/redis/redis.service';

const DEFAULT_RATE_LIMIT: RateLimitConfig = {
  tier: RATE_LIMIT_TIERS.DEFAULT.name,
  limit: RATE_LIMIT_TIERS.DEFAULT.limit,
  windowSeconds: RATE_LIMIT_TIERS.DEFAULT.windowSeconds,
};

function loadSlidingWindowScript(): CachedLuaScript {
  const candidates = [
    resolve(__dirname, '../../infrastructure/redis/lua/sliding-window.lua'),
    resolve(process.cwd(), 'src/infrastructure/redis/lua/sliding-window.lua'),
  ];

  for (const candidate of candidates) {
    try {
      const source = readFileSync(candidate, 'utf8');
      const sha = createHash('sha1').update(source).digest('hex');
      return { source, sha };
    } catch {
      continue;
    }
  }

  throw new Error('Unable to locate sliding-window.lua script');
}

function parseLuaResult(raw: unknown): readonly [number, number, number] {
  if (!Array.isArray(raw) || raw.length < 3) {
    throw new Error('Malformed rate-limit Lua script result');
  }
  const allowed = Number(raw[0]);
  const remaining = Number(raw[1]);
  const resetOrRetryMs = Number(raw[2]);
  if (
    !Number.isFinite(allowed) ||
    !Number.isFinite(remaining) ||
    !Number.isFinite(resetOrRetryMs)
  ) {
    throw new Error('Non-numeric rate-limit Lua script result');
  }
  return [allowed, remaining, resetOrRetryMs];
}

function isNoScriptError(err: unknown): boolean {
  return err instanceof Error && err.message.toUpperCase().includes('NOSCRIPT');
}

function extractClientIp(request: RequestWithUser): string {
  if (typeof request.ip === 'string' && request.ip.trim().length > 0) {
    return request.ip.trim();
  }
  const remote = request.socket?.remoteAddress;
  if (typeof remote === 'string' && remote.trim().length > 0) {
    return remote.trim();
  }
  return 'unknown';
}

function extractNormalizedEmailHash(request: RequestWithUser): string | undefined {
  const body: unknown = request.body;
  if (typeof body !== 'object' || body === null || !('email' in body)) {
    return undefined;
  }
  const rawEmail = body.email;
  if (typeof rawEmail !== 'string') {
    return undefined;
  }
  const normalized = rawEmail.trim().toLowerCase();
  if (normalized.length === 0) {
    return undefined;
  }
  return createHash('sha256').update(normalized).digest('hex');
}

@Injectable()
export class RateLimitGuard implements CanActivate {
  private readonly logger = new Logger(RateLimitGuard.name);
  private cachedScript?: CachedLuaScript;

  constructor(
    private readonly reflector: Reflector,
    private readonly redisService: RedisService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const skipRateLimit =
      this.reflector.getAllAndOverride<boolean>(METADATA_KEYS.SKIP_RATE_LIMIT, [
        context.getHandler(),
        context.getClass(),
      ]) === true;
    if (skipRateLimit) {
      return true;
    }

    const request = context.switchToHttp().getRequest<RequestWithUser>();
    const response = context.switchToHttp().getResponse<Response>();
    const config =
      this.reflector.getAllAndOverride<RateLimitConfig>(METADATA_KEYS.RATE_LIMIT, [
        context.getHandler(),
        context.getClass(),
      ]) ?? DEFAULT_RATE_LIMIT;

    const ip = extractClientIp(request);
    const nowMs = Date.now();
    const windowMs = config.windowSeconds * 1000;
    const isDualKey = config.ipLimit !== undefined;

    if (isDualKey && config.ipLimit !== undefined) {
      const ipKey = `${REDIS_PREFIXES.RATE_LIMIT}${config.tier}:ip:${ip}`;
      const ipOutcome = await this.consumeOrFailClosed(ipKey, nowMs, windowMs, config.ipLimit);
      this.applyHeaders(response, config.ipLimit, ipOutcome[1], nowMs, ipOutcome[2], ipOutcome[0] !== 1);
      if (ipOutcome[0] !== 1) {
        throw new AppException(ERROR_CODES.ERR_RATE_LIMITED);
      }

      const emailHash = extractNormalizedEmailHash(request);
      if (emailHash !== undefined) {
        const acctKey = `${REDIS_PREFIXES.RATE_LIMIT}${config.tier}:acct:${ip}:${emailHash}`;
        const acctOutcome = await this.consumeOrFailClosed(acctKey, nowMs, windowMs, config.limit);
        this.applyHeaders(
          response,
          config.limit,
          acctOutcome[1],
          nowMs,
          acctOutcome[2],
          acctOutcome[0] !== 1,
        );
        if (acctOutcome[0] !== 1) {
          throw new AppException(ERROR_CODES.ERR_RATE_LIMITED);
        }
      }
      return true;
    }

    const singleKey = `${REDIS_PREFIXES.RATE_LIMIT}${config.tier}:ip:${ip}`;
    const outcome = await this.consumeOrFailClosed(singleKey, nowMs, windowMs, config.limit);
    this.applyHeaders(response, config.limit, outcome[1], nowMs, outcome[2], outcome[0] !== 1);
    if (outcome[0] !== 1) {
      throw new AppException(ERROR_CODES.ERR_RATE_LIMITED);
    }
    return true;
  }

  private getScript(): CachedLuaScript {
    if (!this.cachedScript) {
      this.cachedScript = loadSlidingWindowScript();
    }
    return this.cachedScript;
  }

  private async consumeOrFailClosed(
    key: string,
    nowMs: number,
    windowMs: number,
    limit: number,
  ): Promise<readonly [number, number, number]> {
    try {
      const client = this.redisService.getClient();
      const script = this.getScript();
      const nonce = randomUUID();
      let raw: unknown;

      try {
        raw = await client.evalsha(script.sha, 1, key, nowMs, windowMs, limit, nonce);
      } catch (err: unknown) {
        if (!isNoScriptError(err)) {
          throw err;
        }
        // Redis script cache can be evicted on restart or FLUSH; fall back to EVAL once.
        raw = await client.eval(script.source, 1, key, nowMs, windowMs, limit, nonce);
      }

      return parseLuaResult(raw);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      this.logger.warn(`Rate limiter failing closed due to Redis error: ${message}`);
      throw new AppException(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
    }
  }

  private applyHeaders(
    response: Response,
    limit: number,
    remaining: number,
    nowMs: number,
    resetOrRetryMs: number,
    isRejected: boolean,
  ): void {
    const safeRemaining = Math.max(0, Math.floor(remaining));
    const resetEpochSeconds = Math.ceil((nowMs + Math.max(0, resetOrRetryMs)) / 1000);
    response.setHeader(HEADER_NAMES.RATE_LIMIT_LIMIT, String(limit));
    response.setHeader(HEADER_NAMES.RATE_LIMIT_REMAINING, String(safeRemaining));
    response.setHeader(HEADER_NAMES.RATE_LIMIT_RESET, String(resetEpochSeconds));
    if (isRejected) {
      const retryAfterSeconds = Math.max(1, Math.ceil(resetOrRetryMs / 1000));
      response.setHeader(HEADER_NAMES.RETRY_AFTER, String(retryAfterSeconds));
    }
  }
}
