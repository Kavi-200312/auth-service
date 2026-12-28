import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import {
  USER_STATUS,
  type SessionRevokeReason,
  type UserStatus,
} from '../../common/constants/auth.constants';
import { translatePrismaError } from '../../infrastructure/prisma/prisma-error.util';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import type {
  ListUsersQueryInput,
  RevokedSessionIdDbRow,
  UpdateUserStatusResult,
  UserListItemView,
  UserPasswordState,
  UserProfileRecord,
  UserSummaryView,
} from './users.types';

function toUserStatus(status: string): UserStatus {
  return status === USER_STATUS.SUSPENDED ? USER_STATUS.SUSPENDED : USER_STATUS.ACTIVE;
}

@Injectable()
export class UsersRepository {
  constructor(private readonly prisma: PrismaService) {}

  private db(tx?: Prisma.TransactionClient): PrismaService | Prisma.TransactionClient {
    return tx ?? this.prisma;
  }

  async findProfileById(
    userId: string,
    tx?: Prisma.TransactionClient,
  ): Promise<UserProfileRecord | null> {
    const user = await this.db(tx).user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        email: true,
        displayName: true,
        status: true,
        emailVerifiedAt: true,
        passwordHash: true,
        lastLoginAt: true,
        createdAt: true,
        updatedAt: true,
        userRoles: {
          select: { role: { select: { name: true } } },
          orderBy: { role: { name: 'asc' } },
        },
      },
    });

    if (!user) {
      return null;
    }

    return {
      id: user.id,
      email: user.email,
      displayName: user.displayName,
      status: toUserStatus(user.status),
      emailVerified: user.emailVerifiedAt !== null,
      hasPassword: user.passwordHash !== null,
      roles: user.userRoles.map((ur) => ur.role.name),
      lastLoginAt: user.lastLoginAt,
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
    };
  }

  async findPasswordStateById(
    userId: string,
    tx?: Prisma.TransactionClient,
  ): Promise<UserPasswordState | null> {
    const user = await this.db(tx).user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        passwordHash: true,
        tokenVersion: true,
        status: true,
      },
    });
    if (!user) {
      return null;
    }
    return {
      id: user.id,
      passwordHash: user.passwordHash,
      tokenVersion: user.tokenVersion,
      status: toUserStatus(user.status),
    };
  }

  async updateDisplayName(
    userId: string,
    displayName: string,
    tx?: Prisma.TransactionClient,
  ): Promise<UserSummaryView> {
    try {
      const user = await this.db(tx).user.update({
        where: { id: userId },
        data: { displayName },
        select: {
          id: true,
          email: true,
          displayName: true,
          status: true,
          emailVerifiedAt: true,
          lastLoginAt: true,
          createdAt: true,
          updatedAt: true,
        },
      });

      return {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        status: toUserStatus(user.status),
        emailVerified: user.emailVerifiedAt !== null,
        lastLoginAt: user.lastLoginAt,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      };
    } catch (error) {
      throw translatePrismaError(error) ?? error;
    }
  }

  async updatePasswordAndBumpVersion(
    userId: string,
    passwordHash: string,
    tx: Prisma.TransactionClient,
  ): Promise<void> {
    await tx.user.update({
      where: { id: userId },
      data: {
        passwordHash,
        tokenVersion: { increment: 1 },
      },
      select: { id: true },
    });
  }

  async revokeOtherActiveSessions(
    userId: string,
    currentSessionId: string,
    reason: SessionRevokeReason,
    revokedAt: Date,
    tx: Prisma.TransactionClient,
  ): Promise<string[]> {
    await tx.refreshToken.updateMany({
      where: {
        userId,
        sessionId: { not: currentSessionId },
        revokedAt: null,
      },
      data: { revokedAt, revokeReason: reason },
    });

    const revoked = await tx.$queryRaw<RevokedSessionIdDbRow[]>`
      UPDATE sessions
      SET revoked_at = ${revokedAt},
          revoke_reason = ${reason}
      WHERE user_id = ${userId}::uuid
        AND id <> ${currentSessionId}::uuid
        AND revoked_at IS NULL
      RETURNING id
    `;

    return revoked.map((row) => row.id);
  }

  async revokeAllActiveSessions(
    userId: string,
    reason: SessionRevokeReason,
    revokedAt: Date,
    tx: Prisma.TransactionClient,
  ): Promise<void> {
    await tx.refreshToken.updateMany({
      where: { userId, revokedAt: null },
      data: { revokedAt, revokeReason: reason },
    });

    await tx.session.updateMany({
      where: { userId, revokedAt: null },
      data: { revokedAt, revokeReason: reason },
    });
  }

  async updateStatus(
    userId: string,
    status: UserStatus,
    bumpTokenVersion: boolean,
    tx: Prisma.TransactionClient,
  ): Promise<UpdateUserStatusResult> {
    try {
      const updated = await tx.user.update({
        where: { id: userId },
        data: bumpTokenVersion ? { status, tokenVersion: { increment: 1 } } : { status },
        select: {
          id: true,
          status: true,
          tokenVersion: true,
          updatedAt: true,
        },
      });
      return {
        id: updated.id,
        status: toUserStatus(updated.status),
        tokenVersion: updated.tokenVersion,
        updatedAt: updated.updatedAt,
      };
    } catch (error) {
      throw translatePrismaError(error) ?? error;
    }
  }

  async listUsersKeyset(
    input: ListUsersQueryInput,
  ): Promise<{ rows: UserListItemView[]; hasMore: boolean }> {
    if (input.allowedUserIds !== 'ALL' && input.allowedUserIds.length === 0) {
      return { rows: [], hasMore: false };
    }

    const where: Prisma.UserWhereInput = {
      ...(input.status !== undefined ? { status: input.status } : {}),
      ...(input.allowedUserIds !== 'ALL' ? { id: { in: input.allowedUserIds } } : {}),
      ...(input.cursor !== undefined ? { id: { gt: input.cursor } } : {}),
    };

    const fetched = await this.prisma.user.findMany({
      where,
      orderBy: { id: 'asc' },
      take: input.limit + 1,
      select: {
        id: true,
        email: true,
        displayName: true,
        status: true,
        emailVerifiedAt: true,
        lastLoginAt: true,
        createdAt: true,
        updatedAt: true,
        userRoles: {
          select: { role: { select: { name: true } } },
          orderBy: { role: { name: 'asc' } },
        },
      },
    });

    const hasMore = fetched.length > input.limit;
    const pageRows = hasMore ? fetched.slice(0, input.limit) : fetched;

    return {
      hasMore,
      rows: pageRows.map((user) => ({
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        status: toUserStatus(user.status),
        emailVerified: user.emailVerifiedAt !== null,
        lastLoginAt: user.lastLoginAt,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
        roles: user.userRoles.map((ur) => ur.role.name),
      })),
    };
  }
}
