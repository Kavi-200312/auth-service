import { Controller, Delete, Get, HttpCode, HttpStatus, Param, Req, Res } from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import type { Response } from 'express';
import { SESSION_REVOKE_REASON } from '../../common/constants/auth.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { PERMISSION_CODES, SCOPE_CODES, type ScopeCode } from '../../common/constants/rbac.constants';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { RequirePermissions } from '../../common/decorators/require-permissions.decorator';
import { AppException } from '../../common/errors/app.exception';
import type { AuthenticatedUser, RequestWithUser } from '../../common/types/auth.types';
import { AppConfigService } from '../../config/config.service';
import { clearAuthCookies } from '../auth/services/cookie.helper';
import { ScopeEvaluatorRegistry } from '../rbac/scope-evaluator.registry';
import { SessionIdParamDto } from './dto/session-params.dto';
import { SessionsService } from './sessions.service';
import type { SessionListItem, SessionScopeFilter } from './sessions.types';

@ApiTags('sessions')
@Controller('sessions')
export class SessionsController {
  constructor(
    private readonly sessionsService: SessionsService,
    private readonly scopeEvaluatorRegistry: ScopeEvaluatorRegistry,
    private readonly config: AppConfigService,
  ) {}

  @Get()
  @RequirePermissions(PERMISSION_CODES.SESSIONS_READ)
  async list(
    @CurrentUser() user: AuthenticatedUser,
    @Req() request: RequestWithUser,
  ): Promise<readonly SessionListItem[]> {
    const scopeFilter = await this.resolveScopeFilter(
      user.id,
      request,
      PERMISSION_CODES.SESSIONS_READ,
    );
    return this.sessionsService.listSessions(user.id, user.sessionId, scopeFilter);
  }

  @Delete(':sessionId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(PERMISSION_CODES.SESSIONS_REVOKE)
  async revoke(
    @CurrentUser() user: AuthenticatedUser,
    @Req() request: RequestWithUser,
    @Res({ passthrough: true }) res: Response,
    @Param() params: SessionIdParamDto,
  ): Promise<void> {
    const scopeFilter = await this.resolveScopeFilter(
      user.id,
      request,
      PERMISSION_CODES.SESSIONS_REVOKE,
    );
    const isCurrentSession = params.sessionId === user.sessionId;
    await this.sessionsService.revokeSession(
      user.id,
      params.sessionId,
      isCurrentSession
        ? SESSION_REVOKE_REASON.LOGOUT
        : SESSION_REVOKE_REASON.ADMIN_REVOKE,
      scopeFilter,
    );
    if (isCurrentSession) {
      clearAuthCookies(res, this.config.isProduction);
    }
  }

  private async resolveScopeFilter(
    actorId: string,
    request: RequestWithUser,
    permissionCode: typeof PERMISSION_CODES.SESSIONS_READ | typeof PERMISSION_CODES.SESSIONS_REVOKE,
  ): Promise<SessionScopeFilter> {
    const resolvedScope = request.resolvedScopes?.[permissionCode];
    if (!resolvedScope) {
      throw new AppException(ERROR_CODES.ERR_FORBIDDEN);
    }

    const allowedUserIds = await this.scopeEvaluatorRegistry.resolveAccessibleUserIds(
      actorId,
      resolvedScope.scope,
    );
    if (allowedUserIds === 'ALL') {
      return { targetScope: SCOPE_CODES.ALL };
    }
    return {
      targetScope: resolvedScope.scope as ScopeCode,
      allowedUserIds,
    };
  }
}
