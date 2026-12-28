import { Injectable, Optional } from '@nestjs/common';
import { AUDIT_ACTIONS } from '../../common/constants/audit.constants';
import { SESSION_REVOKE_REASON, type SessionRevokeReason } from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { SCOPE_CODES } from '../../common/constants/rbac.constants';
import { REDIS_KEYS, REDIS_TTL_SECONDS } from '../../common/constants/redis.constants';
import { AppException } from '../../common/errors/app.exception';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import { RedisService } from '../../infrastructure/redis/redis.service';
import { AuditService } from '../audit/audit.service';
import { SessionsRepository } from './sessions.repository';
import type { SessionListItem, SessionScopeFilter } from './sessions.types';

@Injectable()
export class SessionsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly sessionsRepository: SessionsRepository,
    @Optional() private readonly auditService?: AuditService,
  ) {}

  async listSessions(
    actorId: string,
    currentSessionId: string,
    scopeFilter?: SessionScopeFilter,
  ): Promise<readonly SessionListItem[]> {
    const userFilter = this.resolveAllowedUserIds(actorId, scopeFilter);
    if (userFilter !== null && userFilter.length === 0) {
      return [];
    }

    const rows = await this.sessionsRepository.findActiveSessions(userFilter, new Date());
    return rows.map((row) => ({
      id: row.id,
      userId: row.userId,
      ipAddress: row.ipAddress,
      userAgent: row.userAgent,
      createdAt: row.createdAt,
      lastUsedAt: row.lastUsedAt,
      expiresAt: row.expiresAt,
      isCurrent: row.id === currentSessionId,
    }));
  }

  async revokeSession(
    actorId: string,
    sessionId: string,
    reason: SessionRevokeReason = SESSION_REVOKE_REASON.LOGOUT,
    scopeFilter?: SessionScopeFilter,
  ): Promise<void> {
    const now = new Date();

    // Step 1-4: Verify existence and scope inside tx, then revoke session + refresh token chain.
    const targetUserId = await this.prisma.runInTransaction(async (tx) => {
      const session = await this.sessionsRepository.findActiveSessionById(sessionId, tx);
      if (!session) {
        throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `Session(${sessionId}) not found`);
      }

      if (!this.canAccessUser(actorId, session.userId, scopeFilter)) {
        throw new AppException(ERROR_CODES.ERR_FORBIDDEN);
      }

      await this.sessionsRepository.revokeSessionChain(sessionId, reason, now, tx);
      return session.userId;
    });

    // Step 5: Denylist session ID and emit audit strictly outside the DB transaction.
    await this.redis.setEx(REDIS_KEYS.revokedSession(sessionId), REDIS_TTL_SECONDS.REVOKED_SESSION, '1');
    await this.auditService?.record({
      actorId,
      targetId: targetUserId,
      action: AUDIT_ACTIONS.SESSION_REVOKED,
      metadata: { sessionId, reason },
    });
  }

  private resolveAllowedUserIds(
    actorId: string,
    scopeFilter?: SessionScopeFilter,
  ): readonly string[] | null {
    if (scopeFilter?.targetScope === SCOPE_CODES.ALL) {
      return null;
    }
    if (scopeFilter?.allowedUserIds !== undefined) {
      return scopeFilter.allowedUserIds;
    }
    // Fail safe to caller's own sessions when no wider scope is supplied.
    return [actorId];
  }

  private canAccessUser(
    actorId: string,
    targetUserId: string,
    scopeFilter?: SessionScopeFilter,
  ): boolean {
    if (scopeFilter?.targetScope === SCOPE_CODES.ALL) {
      return true;
    }
    if (scopeFilter?.allowedUserIds !== undefined) {
      return scopeFilter.allowedUserIds.includes(targetUserId);
    }
    return targetUserId === actorId;
  }
}
