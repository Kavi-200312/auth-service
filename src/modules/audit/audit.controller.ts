import { Controller, Get, Query, Req } from '@nestjs/common';
import { ApiBearerAuth, ApiCookieAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { COOKIE_NAMES } from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { PERMISSION_CODES } from '../../common/constants/rbac.constants';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { RequirePermissions } from '../../common/decorators/require-permissions.decorator';
import { AppException } from '../../common/errors/app.exception';
import type { AuthenticatedUser, RequestWithUser } from '../../common/types/auth.types';
import { ScopeEvaluatorRegistry } from '../rbac/scope-evaluator.registry';
import { AuditService } from './audit.service';
import type { PaginatedAuditLogsResponse } from './audit.types';
import { ListAuditLogsDto } from './dto/list-audit-logs.dto';

@ApiTags('Audit Logs')
@ApiBearerAuth()
@ApiCookieAuth(COOKIE_NAMES.ACCESS_TOKEN)
@Controller('audit-logs')
export class AuditController {
  constructor(
    private readonly auditService: AuditService,
    private readonly scopeEvaluatorRegistry: ScopeEvaluatorRegistry,
  ) {}

  @Get()
  @RequirePermissions(PERMISSION_CODES.AUDIT_READ)
  @ApiOperation({ summary: 'List keyset-paginated security audit logs' })
  async listAuditLogs(
    @CurrentUser() actor: AuthenticatedUser,
    @Req() request: RequestWithUser,
    @Query() query: ListAuditLogsDto,
  ): Promise<PaginatedAuditLogsResponse> {
    const resolvedScope = request.resolvedScopes?.[PERMISSION_CODES.AUDIT_READ];
    if (!resolvedScope) {
      throw new AppException(ERROR_CODES.ERR_FORBIDDEN);
    }

    const accessibleUserIds = await this.scopeEvaluatorRegistry.resolveAccessibleUserIds(
      actor.id,
      resolvedScope.scope,
    );

    return this.auditService.list({
      cursor: query.cursor !== undefined ? BigInt(query.cursor) : undefined,
      limit: query.limit,
      action: query.action,
      actorId: query.actorId,
      allowedUserIds: accessibleUserIds === 'ALL' ? undefined : accessibleUserIds,
    });
  }
}
