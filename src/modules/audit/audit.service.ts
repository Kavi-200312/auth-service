import { Injectable, Logger } from '@nestjs/common';
import { AUDIT_COLUMN_LIMITS, AUDIT_MAX_LIMIT } from './audit.constants';
import { sanitizeAuditMetadata, truncateNullable } from './audit-metadata.util';
import { AuditRepository } from './audit.repository';
import type {
  AuditLogRecord,
  AuditLogResponseItem,
  ListAuditLogsQuery,
  PaginatedAuditLogsResponse,
  RecordAuditInput,
} from './audit.types';

function toResponseItem(record: AuditLogRecord): AuditLogResponseItem {
  return {
    id: record.id.toString(),
    actorId: record.actorId,
    targetId: record.targetId,
    action: record.action,
    ipAddress: record.ipAddress,
    userAgent: record.userAgent,
    requestId: record.requestId,
    metadata: record.metadata,
    createdAt: record.createdAt.toISOString(),
  };
}

@Injectable()
export class AuditService {
  private readonly logger = new Logger(AuditService.name);

  constructor(private readonly auditRepository: AuditRepository) {}

  async record(input: RecordAuditInput): Promise<void> {
    const metadata = sanitizeAuditMetadata(input.metadata);
    try {
      await this.auditRepository.create({
        actorId: input.actorId ?? null,
        targetId: input.targetId ?? null,
        action: input.action,
        ipAddress: truncateNullable(input.ipAddress, AUDIT_COLUMN_LIMITS.IP_ADDRESS),
        userAgent: truncateNullable(input.userAgent, AUDIT_COLUMN_LIMITS.USER_AGENT),
        requestId: truncateNullable(input.requestId, AUDIT_COLUMN_LIMITS.REQUEST_ID),
        metadata,
      });
    } catch (err: unknown) {
      // Audit failures must be logged loudly without failing an already-committed auth flow.
      const message = err instanceof Error ? err.message : String(err);
      this.logger.error(
        {
          action: input.action,
          actorId: input.actorId ?? null,
          requestId: input.requestId ?? null,
          err: message,
        },
        'Failed to persist audit log event',
      );
    }
  }

  async list(query: ListAuditLogsQuery): Promise<PaginatedAuditLogsResponse> {
    const boundedLimit = Math.min(Math.max(1, query.limit), AUDIT_MAX_LIMIT);
    const rows = await this.auditRepository.findManyKeyset({
      ...query,
      limit: boundedLimit,
    });

    const hasMore = rows.length > boundedLimit;
    const pageRows = hasMore ? rows.slice(0, boundedLimit) : rows;
    const lastRow = pageRows[pageRows.length - 1];

    return {
      data: pageRows.map(toResponseItem),
      nextCursor: hasMore && lastRow !== undefined ? lastRow.id.toString() : null,
    };
  }
}
