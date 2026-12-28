import { Injectable, Optional } from '@nestjs/common';
import * as argon2 from 'argon2';
import { AUDIT_ACTIONS } from '../../common/constants/audit.constants';
import {
  ARGON2_OPTIONS,
  SESSION_REVOKE_REASON,
  USER_STATUS,
} from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { REDIS_KEYS, REDIS_TTL_SECONDS } from '../../common/constants/redis.constants';
import { AppException } from '../../common/errors/app.exception';
import type { AuthenticatedUser, EffectivePermissionMap } from '../../common/types/auth.types';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import { RedisService } from '../../infrastructure/redis/redis.service';
import { AuditService } from '../audit/audit.service';
import { RbacService } from '../rbac/rbac.service';
import { ScopeEvaluatorRegistry } from '../rbac/scope-evaluator.registry';
import type { ChangePasswordDto } from './dto/change-password.dto';
import type { ListUsersDto } from './dto/list-users.dto';
import type { UpdateProfileDto } from './dto/update-profile.dto';
import type { UpdateUserStatusDto } from './dto/update-user-status.dto';
import { UsersRepository } from './users.repository';
import type {
  PaginatedUsersResponse,
  UpdateUserStatusResult,
  UserMeResponse,
  UserSummaryView,
} from './users.types';

function toPublicEffectivePermissions(
  permissions: EffectivePermissionMap,
): EffectivePermissionMap {
  const projected: EffectivePermissionMap = {};
  for (const [code, resolved] of Object.entries(permissions)) {
    projected[code] = { scope: resolved.scope, rank: resolved.rank };
  }
  return projected;
}

@Injectable()
export class UsersService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly usersRepository: UsersRepository,
    private readonly rbacService: RbacService,
    private readonly scopeEvaluatorRegistry: ScopeEvaluatorRegistry,
    @Optional() private readonly auditService?: AuditService,
  ) {}

  async getMe(userId: string): Promise<UserMeResponse> {
    const [profile, effectivePermissions] = await Promise.all([
      this.usersRepository.findProfileById(userId),
      this.rbacService.getEffectivePermissions(userId),
    ]);
    if (!profile) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `User(${userId}) not found`);
    }

    return {
      ...profile,
      effectivePermissions: toPublicEffectivePermissions(effectivePermissions),
    };
  }

  async updateMe(userId: string, dto: UpdateProfileDto): Promise<UserSummaryView> {
    return this.usersRepository.updateDisplayName(userId, dto.displayName);
  }

  async changePassword(user: AuthenticatedUser, dto: ChangePasswordDto): Promise<void> {
    // Step 1: Load current password state
    const state = await this.usersRepository.findPasswordStateById(user.id);
    if (!state) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `User(${user.id}) not found`);
    }

    // Step 2: Verify existing password when account already has one
    if (state.passwordHash !== null) {
      if (!dto.currentPassword) {
        throw new AppException(ERROR_CODES.ERR_VALIDATION_FAILED, 'Current password is required', [
          { field: 'currentPassword', message: 'Current password is required' },
        ]);
      }
      const matches = await argon2.verify(state.passwordHash, dto.currentPassword);
      if (!matches) {
        throw new AppException(ERROR_CODES.ERR_INVALID_CREDENTIALS, 'Current password is incorrect');
      }
    }

    // Step 3: Compute Argon2id hash outside DB transaction
    const newHash = await argon2.hash(dto.newPassword, {
      type: argon2.argon2id,
      memoryCost: ARGON2_OPTIONS.memoryCost,
      timeCost: ARGON2_OPTIONS.timeCost,
      parallelism: ARGON2_OPTIONS.parallelism,
    });
    const now = new Date();

    // Step 4: Atomically update hash, bump token_version, and revoke other sessions
    const revokedSessionIds = await this.prisma.runInTransaction(async (tx) => {
      await this.usersRepository.updatePasswordAndBumpVersion(user.id, newHash, tx);
      return this.usersRepository.revokeOtherActiveSessions(
        user.id,
        user.sessionId,
        SESSION_REVOKE_REASON.PASSWORD_CHANGE,
        now,
        tx,
      );
    });

    // Step 5: Denylist only the revoked other sessions outside tx (keeps caller session active)
    if (revokedSessionIds.length > 0) {
      const pipeline = this.redis.getClient().pipeline();
      for (const sessionId of revokedSessionIds) {
        pipeline.set(
          REDIS_KEYS.revokedSession(sessionId),
          '1',
          'EX',
          REDIS_TTL_SECONDS.REVOKED_SESSION,
        );
      }
      const results = await pipeline.exec();
      if (!results || results.some(([error]) => error !== null)) {
        throw new AppException(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
      }
    }
    await this.auditService?.record({
      actorId: user.id,
      targetId: user.id,
      action: AUDIT_ACTIONS.PASSWORD_CHANGED,
      metadata: { revokedOtherSessions: revokedSessionIds.length },
    });
  }

  async listUsers(
    actorId: string,
    scopeCode: string,
    query: ListUsersDto,
  ): Promise<PaginatedUsersResponse> {
    const allowedUserIds = await this.scopeEvaluatorRegistry.resolveAccessibleUserIds(
      actorId,
      scopeCode,
    );
    const { rows, hasMore } = await this.usersRepository.listUsersKeyset({
      allowedUserIds,
      status: query.status,
      cursor: query.cursor,
      limit: query.limit,
    });

    const lastRow = rows.at(-1);
    return {
      data: rows,
      nextCursor: hasMore && lastRow ? lastRow.id : null,
    };
  }

  async updateUserStatus(
    targetUserId: string,
    dto: UpdateUserStatusDto,
  ): Promise<UpdateUserStatusResult> {
    // Step 1: Determine whether status transition requires full session revocation
    const isSuspending = dto.status === USER_STATUS.SUSPENDED;
    const now = new Date();

    // Step 2-4: Atomically update status (P2025 -> 404) and revoke all sessions when suspending
    const updated = await this.prisma.runInTransaction(async (tx) => {
      const result = await this.usersRepository.updateStatus(
        targetUserId,
        dto.status,
        isSuspending,
        tx,
      );
      if (isSuspending) {
        await this.usersRepository.revokeAllActiveSessions(
          targetUserId,
          SESSION_REVOKE_REASON.USER_SUSPENDED,
          now,
          tx,
        );
      }
      return result;
    });

    // Step 5: Immediately revoke unexpired JWTs via Redis marker and emit audit outside tx
    if (isSuspending) {
      const revokedEpochSeconds = Math.floor(now.getTime() / 1000).toString();
      await this.redis.setEx(
        REDIS_KEYS.revokedUser(targetUserId),
        REDIS_TTL_SECONDS.REVOKED_USER,
        revokedEpochSeconds,
      );
    }
    await this.auditService?.record({
      targetId: targetUserId,
      action: AUDIT_ACTIONS.USER_STATUS_CHANGED,
      metadata: { status: dto.status },
    });

    return updated;
  }
}
