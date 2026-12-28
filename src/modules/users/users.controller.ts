import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  Query,
  Req,
} from '@nestjs/common';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { PERMISSION_CODES } from '../../common/constants/rbac.constants';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { RequirePermissions } from '../../common/decorators/require-permissions.decorator';
import { AppException } from '../../common/errors/app.exception';
import type { AuthenticatedUser, RequestWithUser } from '../../common/types/auth.types';
import { ChangePasswordDto } from './dto/change-password.dto';
import { ListUsersDto } from './dto/list-users.dto';
import { UpdateProfileDto } from './dto/update-profile.dto';
import { UpdateUserStatusDto } from './dto/update-user-status.dto';
import { UsersService } from './users.service';
import type {
  PaginatedUsersResponse,
  UpdateUserStatusResult,
  UserMeResponse,
  UserSummaryView,
} from './users.types';

@Controller('users')
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  @Get('me')
  getMe(@CurrentUser() user: AuthenticatedUser): Promise<UserMeResponse> {
    return this.usersService.getMe(user.id);
  }

  @Patch('me')
  updateMe(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: UpdateProfileDto,
  ): Promise<UserSummaryView> {
    return this.usersService.updateMe(user.id, dto);
  }

  @Post('me/password')
  @HttpCode(HttpStatus.NO_CONTENT)
  changePassword(
    @CurrentUser() user: AuthenticatedUser,
    @Body() dto: ChangePasswordDto,
  ): Promise<void> {
    return this.usersService.changePassword(user, dto);
  }

  @Get()
  @RequirePermissions(PERMISSION_CODES.USERS_READ)
  listUsers(
    @CurrentUser() actor: AuthenticatedUser,
    @Req() request: RequestWithUser,
    @Query() query: ListUsersDto,
  ): Promise<PaginatedUsersResponse> {
    const resolvedScope = request.resolvedScopes?.[PERMISSION_CODES.USERS_READ];
    if (!resolvedScope) {
      throw new AppException(ERROR_CODES.ERR_FORBIDDEN);
    }
    return this.usersService.listUsers(actor.id, resolvedScope.scope, query);
  }

  @Patch(':id/status')
  @RequirePermissions(PERMISSION_CODES.USERS_WRITE)
  updateUserStatus(
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: UpdateUserStatusDto,
    @CurrentUser() actor: AuthenticatedUser,
  ): Promise<UpdateUserStatusResult> {
    return this.usersService.updateUserStatus(id, dto, actor.id);
  }
}
