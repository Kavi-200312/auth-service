import { Controller, Get, Query } from '@nestjs/common';
import { ApiBearerAuth, ApiCookieAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { COOKIE_NAMES } from '../../common/constants/auth.constants';
import { PERMISSION_CODES } from '../../common/constants/rbac.constants';
import { RequirePermissions } from '../../common/decorators/require-permissions.decorator';
import { AuditService } from './audit.service';
import type { PaginatedAuditLogsResponse } from './audit.types';
import { ListAuditLogsDto } from './dto/list-audit-logs.dto';

@ApiTags('Audit Logs')
@ApiBearerAuth()
@ApiCookieAuth(COOKIE_NAMES.ACCESS_TOKEN)
@Controller('audit-logs')
export class AuditController {
  constructor(private readonly auditService: AuditService) {}

  @Get()
  @RequirePermissions(PERMISSION_CODES.AUDIT_READ)
  @ApiOperation({ summary: 'List keyset-paginated security audit logs' })
  async listAuditLogs(@Query() query: ListAuditLogsDto): Promise<PaginatedAuditLogsResponse> {
    return this.auditService.list({
      cursor: query.cursor !== undefined ? BigInt(query.cursor) : undefined,
      limit: query.limit,
      action: query.action,
      actorId: query.actorId,
    });
  }
}
