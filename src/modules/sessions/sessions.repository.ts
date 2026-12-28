import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import type { SessionRevokeReason } from '../../common/constants/auth.constants';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import type { CreateSessionInput, SessionRow } from './sessions.types';

const MAX_ACTIVE_SESSIONS_LIMIT = 200;

const SESSION_SELECT = {
  id: true,
  userId: true,
  ipAddress: true,
  userAgent: true,
  createdAt: true,
  lastUsedAt: true,
  expiresAt: true,
  revokedAt: true,
} as const;

@Injectable()
export class SessionsRepository {
  constructor(private readonly prisma: PrismaService) {}

  private client(tx?: Prisma.TransactionClient): PrismaService | Prisma.TransactionClient {
    return tx ?? this.prisma;
  }

  async createSession(
    input: CreateSessionInput,
    tx?: Prisma.TransactionClient,
  ): Promise<SessionRow> {
    return this.client(tx).session.create({
      data: {
        userId: input.userId,
        ipAddress: input.ipAddress,
        userAgent: input.userAgent,
        expiresAt: input.expiresAt,
      },
      select: SESSION_SELECT,
    });
  }

  async findActiveSessions(
    userIds: readonly string[] | null,
    now: Date,
    tx?: Prisma.TransactionClient,
  ): Promise<readonly SessionRow[]> {
    return this.client(tx).session.findMany({
      where: {
        revokedAt: null,
        expiresAt: { gt: now },
        ...(userIds !== null ? { userId: { in: [...userIds] } } : {}),
      },
      select: SESSION_SELECT,
      orderBy: { lastUsedAt: 'desc' },
      take: MAX_ACTIVE_SESSIONS_LIMIT,
    });
  }

  async findActiveSessionById(
    sessionId: string,
    tx?: Prisma.TransactionClient,
  ): Promise<SessionRow | null> {
    return this.client(tx).session.findFirst({
      where: {
        id: sessionId,
        revokedAt: null,
      },
      select: SESSION_SELECT,
    });
  }

  async touchSession(
    sessionId: string,
    now: Date,
    expiresAt: Date,
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    await this.client(tx).session.update({
      where: { id: sessionId },
      data: { lastUsedAt: now, expiresAt },
    });
  }

  async revokeSessionChain(
    sessionId: string,
    reason: SessionRevokeReason,
    now: Date,
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    const db = this.client(tx);
    await db.refreshToken.updateMany({
      where: { sessionId, revokedAt: null },
      data: { revokedAt: now, revokeReason: reason },
    });
    await db.session.updateMany({
      where: { id: sessionId, revokedAt: null },
      data: { revokedAt: now, revokeReason: reason },
    });
  }

  async revokeAllUserSessions(
    userId: string,
    reason: SessionRevokeReason,
    now: Date,
    tx?: Prisma.TransactionClient,
  ): Promise<number> {
    const db = this.client(tx);
    await db.refreshToken.updateMany({
      where: { userId, revokedAt: null },
      data: { revokedAt: now, revokeReason: reason },
    });
    const result = await db.session.updateMany({
      where: { userId, revokedAt: null },
      data: { revokedAt: now, revokeReason: reason },
    });
    return result.count;
  }
}
