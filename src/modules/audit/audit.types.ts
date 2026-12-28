import type { Prisma } from '@prisma/client';
import type { AuditAction } from '../../common/constants/audit.constants';

export interface RecordAuditInput {
  readonly actorId?: string | null;
  readonly targetId?: string | null;
  readonly action: AuditAction;
  readonly ipAddress?: string | null;
  readonly userAgent?: string | null;
  readonly requestId?: string | null;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface CreateAuditLogData {
  readonly actorId: string | null;
  readonly targetId: string | null;
  readonly action: AuditAction;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly requestId: string | null;
  readonly metadata: Prisma.InputJsonValue;
}

export interface ListAuditLogsQuery {
  readonly cursor?: bigint;
  readonly limit: number;
  readonly action?: AuditAction;
  readonly actorId?: string;
  readonly allowedUserIds?: readonly string[];
}

export interface AuditLogRecord {
  readonly id: bigint;
  readonly actorId: string | null;
  readonly targetId: string | null;
  readonly action: string;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly requestId: string | null;
  readonly metadata: Prisma.JsonValue;
  readonly createdAt: Date;
}

export interface AuditLogResponseItem {
  readonly id: string;
  readonly actorId: string | null;
  readonly targetId: string | null;
  readonly action: string;
  readonly ipAddress: string | null;
  readonly userAgent: string | null;
  readonly requestId: string | null;
  readonly metadata: Prisma.JsonValue;
  readonly createdAt: string;
}

export interface PaginatedAuditLogsResponse {
  readonly data: readonly AuditLogResponseItem[];
  readonly nextCursor: string | null;
}
