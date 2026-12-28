import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Put,
} from '@nestjs/common';
import { PERMISSION_CODES } from '../../common/constants/rbac.constants';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { RequirePermissions } from '../../common/decorators/require-permissions.decorator';
import type { AuthenticatedUser } from '../../common/types/auth.types';
import { CreateRoleDto } from './dto/create-role.dto';
import { CreateScopeDto } from './dto/create-scope.dto';
import { CreateTeamDto } from './dto/create-team.dto';
import { EvaluatePolicyDto } from './dto/evaluate-policy.dto';
import { SetRolePermissionsDto } from './dto/set-role-permissions.dto';
import { SetTeamMembersDto } from './dto/set-team-members.dto';
import { SetUserRolesDto } from './dto/set-user-roles.dto';
import { RbacService } from './rbac.service';
import type {
  PolicyEvaluationResult,
  RoleWithGrantsView,
  ScopeView,
  SetRolePermissionsResult,
  SetTeamMembersResult,
  SetUserRolesResult,
  TeamView,
} from './rbac.types';

@Controller('rbac')
@RequirePermissions(PERMISSION_CODES.ROLES_MANAGE)
export class RbacController {
  constructor(private readonly rbacService: RbacService) {}

  @Get('scopes')
  listScopes(): Promise<ScopeView[]> {
    return this.rbacService.listScopes();
  }

  @Post('scopes')
  createScope(
    @Body() dto: CreateScopeDto,
    @CurrentUser() actor: AuthenticatedUser,
  ): Promise<ScopeView> {
    return this.rbacService.createScope(dto, actor.id);
  }

  @Get('roles')
  listRoles(): Promise<RoleWithGrantsView[]> {
    return this.rbacService.listRoles();
  }

  @Post('roles')
  createRole(
    @Body() dto: CreateRoleDto,
    @CurrentUser() actor: AuthenticatedUser,
  ): Promise<RoleWithGrantsView> {
    return this.rbacService.createRole(dto, actor.id);
  }

  @Put('roles/:id/permissions')
  setRolePermissions(
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: SetRolePermissionsDto,
    @CurrentUser() actor: AuthenticatedUser,
  ): Promise<SetRolePermissionsResult> {
    return this.rbacService.setRolePermissions(id, dto, actor.id);
  }

  @Put('users/:id/roles')
  setUserRoles(
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: SetUserRolesDto,
    @CurrentUser() actor: AuthenticatedUser,
  ): Promise<SetUserRolesResult> {
    return this.rbacService.setUserRoles(id, dto, actor.id);
  }

  @Get('teams')
  listTeams(): Promise<TeamView[]> {
    return this.rbacService.listTeams();
  }

  @Post('teams')
  createTeam(
    @Body() dto: CreateTeamDto,
    @CurrentUser() actor: AuthenticatedUser,
  ): Promise<TeamView> {
    return this.rbacService.createTeam(dto, actor.id);
  }

  @Put('teams/:id/members')
  setTeamMembers(
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: SetTeamMembersDto,
    @CurrentUser() actor: AuthenticatedUser,
  ): Promise<SetTeamMembersResult> {
    return this.rbacService.setTeamMembers(id, dto, actor.id);
  }

  @Post('evaluate')
  @HttpCode(HttpStatus.OK)
  evaluatePolicy(@Body() dto: EvaluatePolicyDto): Promise<PolicyEvaluationResult> {
    return this.rbacService.evaluatePolicy(dto);
  }
}
