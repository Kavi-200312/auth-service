import { Controller, Delete, Get, HttpCode, HttpStatus, Param } from '@nestjs/common';
import { ApiTags } from '@nestjs/swagger';
import { SESSION_REVOKE_REASON } from '../../common/constants/auth.constants';
import { PERMISSION_CODES } from '../../common/constants/rbac.constants';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { RequirePermissions } from '../../common/decorators/require-permissions.decorator';
import type { AuthenticatedUser } from '../../common/types/auth.types';
import { SessionIdParamDto } from './dto/session-params.dto';
import { SessionsService } from './sessions.service';
import type { SessionListItem } from './sessions.types';

@ApiTags('sessions')
@Controller('sessions')
export class SessionsController {
  constructor(private readonly sessionsService: SessionsService) {}

  @Get()
  @RequirePermissions(PERMISSION_CODES.SESSIONS_READ)
  list(@CurrentUser() user: AuthenticatedUser): Promise<readonly SessionListItem[]> {
    return this.sessionsService.listSessions(user.id, user.sessionId);
  }

  @Delete(':sessionId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @RequirePermissions(PERMISSION_CODES.SESSIONS_REVOKE)
  async revoke(
    @CurrentUser() user: AuthenticatedUser,
    @Param() params: SessionIdParamDto,
  ): Promise<void> {
    await this.sessionsService.revokeSession(
      user.id,
      params.sessionId,
      params.sessionId === user.sessionId
        ? SESSION_REVOKE_REASON.LOGOUT
        : SESSION_REVOKE_REASON.ADMIN_REVOKE,
    );
  }
}
