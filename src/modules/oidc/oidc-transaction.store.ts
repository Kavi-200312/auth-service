import { Injectable, Logger } from '@nestjs/common';
import { createHash, timingSafeEqual } from 'crypto';
import type { OAuthProvider } from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { REDIS_KEYS, REDIS_TTL_SECONDS } from '../../common/constants/redis.constants';
import { AppException } from '../../common/errors/app.exception';
import { RedisService } from '../../infrastructure/redis/redis.service';
import { OIDC_TXN_HASH_ALGORITHM } from './oidc.constants';
import { oidcTransactionRecordSchema } from './oidc.dto';
import type { OidcTransactionRecord } from './oidc.types';

@Injectable()
export class OidcTransactionStore {
  private readonly logger = new Logger(OidcTransactionStore.name);

  constructor(private readonly redis: RedisService) {}

  hashTxnToken(rawTxn: string): string {
    return createHash(OIDC_TXN_HASH_ALGORITHM).update(rawTxn, 'utf8').digest('hex');
  }

  async save(
    provider: OAuthProvider,
    state: string,
    nonce: string,
    codeVerifier: string,
    rawTxn: string,
  ): Promise<void> {
    const record: OidcTransactionRecord = {
      provider,
      nonce,
      codeVerifier,
      txnHash: this.hashTxnToken(rawTxn),
      createdAt: Date.now(),
    };

    try {
      await this.redis.setEx(
        REDIS_KEYS.oidcState(state),
        REDIS_TTL_SECONDS.OIDC_STATE,
        JSON.stringify(record),
      );
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      this.logger.error(`Failed to persist OIDC transaction state in Redis: ${reason}`);
      throw new AppException(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
    }
  }

  async consumeAndVerify(
    expectedProvider: OAuthProvider,
    state: string,
    rawTxn: string | undefined,
  ): Promise<OidcTransactionRecord> {
    const raw = await this.consumeAtomic(state);
    if (!raw || !rawTxn) {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }

    const record = this.parseRecord(raw);
    // Reject cross-provider state replay (e.g. Google state sent to GitHub callback).
    if (record.provider !== expectedProvider) {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }

    const ageMs = Date.now() - record.createdAt;
    if (ageMs < 0 || ageMs > REDIS_TTL_SECONDS.OIDC_STATE * 1000) {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }

    const actualBuf = Buffer.from(this.hashTxnToken(rawTxn), 'utf8');
    const expectedBuf = Buffer.from(record.txnHash, 'utf8');
    if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }

    return record;
  }

  private async consumeAtomic(state: string): Promise<string | null> {
    try {
      // GETDEL guarantees single-use state consumption even under concurrent callback replays.
      return await this.redis.getDel(REDIS_KEYS.oidcState(state));
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      this.logger.error(`Failed to consume OIDC transaction state from Redis: ${reason}`);
      throw new AppException(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
    }
  }

  private parseRecord(raw: string): OidcTransactionRecord {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }

    const validated = oidcTransactionRecordSchema.safeParse(parsed);
    if (!validated.success) {
      throw new AppException(ERROR_CODES.ERR_OIDC_STATE_INVALID);
    }
    return validated.data;
  }
}