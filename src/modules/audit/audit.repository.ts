import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import type {
  AuditLogRecord,
  CreateAuditLogData,
  ListAuditLogsQuery,
} from './audit.types';

const AUDIT_LOG_SELECT = {
  id: true,
  actorId: true,
  targetId: true,
  action: true,
  ipAddress: true,
  userAgent: true,
  requestId: true,
  metadata: true,
  createdAt: true,
} as const;

@Injectable()
export class AuditRepository {
  constructor(private readonly prisma: PrismaService) {}

  async create(data: CreateAuditLogData): Promise<void> {
    await this.prisma.auditLog.create({
      data: {
        actorId: data.actorId,
        targetId: data.targetId,
        action: data.action,
        ipAddress: data.ipAddress,
        userAgent: data.userAgent,
        requestId: data.requestId,
        metadata: data.metadata,
      },
      select: { id: true },
    });
  }

  async findManyKeyset(query: ListAuditLogsQuery): Promise<readonly AuditLogRecord[]> {
    const where: Prisma.AuditLogWhereInput = {};

    if (query.cursor !== undefined) {
      where.id = { lt: query.cursor };
    }
    if (query.action !== undefined) {
      where.action = query.action;
    }

    if (query.allowedUserIds !== undefined) {
      if (query.allowedUserIds.length === 0) {
        return [];
      }
      if (query.actorId !== undefined) {
        if (!query.allowedUserIds.includes(query.actorId)) {
          return [];
        }
        where.actorId = query.actorId;
      } else {
        where.actorId = { in: [...query.allowedUserIds] };
      }
    } else if (query.actorId !== undefined) {
      where.actorId = query.actorId;
    }

    return this.prisma.auditLog.findMany({
      where,
      orderBy: { id: 'desc' },
      take: query.limit + 1,
      select: AUDIT_LOG_SELECT,
    });
  }
}
