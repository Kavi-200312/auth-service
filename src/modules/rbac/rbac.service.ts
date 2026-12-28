import { Injectable, Optional } from '@nestjs/common';
import { AUDIT_ACTIONS } from '../../common/constants/audit.constants';
import { ERROR_CODES } from '../../common/constants/error.constants';
import { PERMISSION_EFFECT } from '../../common/constants/rbac.constants';
import { REDIS_KEYS, REDIS_TTL_SECONDS } from '../../common/constants/redis.constants';
import { AppException } from '../../common/errors/app.exception';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import { RedisService } from '../../infrastructure/redis/redis.service';
import { AuditService } from '../audit/audit.service';
import type { CreateRoleDto } from './dto/create-role.dto';
import type { CreateScopeDto } from './dto/create-scope.dto';
import type { CreateTeamDto } from './dto/create-team.dto';
import type { EvaluatePolicyDto } from './dto/evaluate-policy.dto';
import type { SetRolePermissionsDto } from './dto/set-role-permissions.dto';
import type { SetTeamMembersDto } from './dto/set-team-members.dto';
import type { SetUserRolesDto } from './dto/set-user-roles.dto';
import { resolveEffectivePermissions } from './permission-resolver';
import {
  EVALUATION_MODE,
  EVALUATION_REASON,
  RBAC_CACHE_INVALIDATION_BATCH_SIZE,
} from './rbac.constants';
import { RbacRepository } from './rbac.repository';
import type {
  IdCodeRecord,
  PolicyEvaluationResult,
  RbacEffectivePermissionMap,
  ResolvedRolePermissionEntry,
  RoleGrantInput,
  RoleWithGrantsView,
  ScopeView,
  SetRolePermissionsResult,
  SetTeamMembersResult,
  SetUserRolesResult,
  TeamView,
} from './rbac.types';
import { ScopeEvaluatorRegistry } from './scope-evaluator.registry';

function parseCachedPermissionMap(raw: string): RbacEffectivePermissionMap | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    return parsed as RbacEffectivePermissionMap;
  } catch {
    return null;
  }
}

function buildRolePermissionEntries(
  roleId: string,
  grants: readonly RoleGrantInput[],
  permissions: readonly IdCodeRecord[],
  scopes: readonly IdCodeRecord[],
): ResolvedRolePermissionEntry[] {
  const permissionIdByCode = new Map(permissions.map((p) => [p.code, p.id]));
  const scopeIdByCode = new Map(scopes.map((s) => [s.code, s.id]));
  const seenPermissions = new Set<string>();
  const entries: ResolvedRolePermissionEntry[] = [];

  for (const grant of grants) {
    if (seenPermissions.has(grant.permissionCode)) {
      throw new AppException(
        ERROR_CODES.ERR_VALIDATION_FAILED,
        `Duplicate permission(${grant.permissionCode}) in role grants`,
      );
    }
    seenPermissions.add(grant.permissionCode);

    const permissionId = permissionIdByCode.get(grant.permissionCode);
    if (!permissionId) {
      throw new AppException(
        ERROR_CODES.ERR_NOT_FOUND,
        `Permission(${grant.permissionCode}) not found`,
      );
    }

    const scopeId = scopeIdByCode.get(grant.scopeCode);
    if (!scopeId) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `Scope(${grant.scopeCode}) not found`);
    }

    entries.push({ roleId, permissionId, effect: grant.effect, scopeId });
  }

  return entries;
}

@Injectable()
export class RbacService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly redis: RedisService,
    private readonly rbacRepository: RbacRepository,
    private readonly scopeEvaluatorRegistry: ScopeEvaluatorRegistry,
    @Optional() private readonly auditService?: AuditService,
  ) {}

  async getEffectivePermissions(userId: string): Promise<RbacEffectivePermissionMap> {
    const cacheKey = REDIS_KEYS.rbacEffective(userId);
    let cached: string | null;
    try {
      cached = await this.redis.get(cacheKey);
    } catch {
      throw new AppException(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
    }

    if (cached !== null) {
      const parsed = parseCachedPermissionMap(cached);
      if (parsed !== null) {
        return parsed;
      }
    }

    const grants = await this.rbacRepository.findRawRoleGrantsByUserId(userId);
    const effective = resolveEffectivePermissions(grants);

    try {
      await this.redis.setEx(cacheKey, REDIS_TTL_SECONDS.RBAC_EFFECTIVE, JSON.stringify(effective));
    } catch {
      throw new AppException(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
    }

    return effective;
  }

  async invalidateUserCache(userId: string): Promise<void> {
    await this.redis.del(REDIS_KEYS.rbacEffective(userId));
  }

  async invalidateUsersCache(userIds: readonly string[]): Promise<void> {
    if (userIds.length === 0) {
      return;
    }
    const client = this.redis.getClient();
    for (let i = 0; i < userIds.length; i += RBAC_CACHE_INVALIDATION_BATCH_SIZE) {
      const batch = userIds.slice(i, i + RBAC_CACHE_INVALIDATION_BATCH_SIZE);
      const pipeline = client.pipeline();
      for (const userId of batch) {
        pipeline.unlink(REDIS_KEYS.rbacEffective(userId));
      }
      const results = await pipeline.exec();
      if (!results || results.some(([error]) => error !== null)) {
        throw new AppException(ERROR_CODES.ERR_SERVICE_UNAVAILABLE);
      }
    }
  }

  async listScopes(): Promise<ScopeView[]> {
    return this.rbacRepository.listScopes();
  }

  async createScope(dto: CreateScopeDto, actorId?: string): Promise<ScopeView> {
    const scope = await this.rbacRepository.createScope({
      code: dto.code,
      rank: dto.rank,
      description: dto.description,
    });
    await this.auditService?.record({
      actorId: actorId ?? null,
      action: AUDIT_ACTIONS.SCOPE_CREATED,
      metadata: { code: scope.code, rank: scope.rank },
    });
    return scope;
  }

  async listRoles(): Promise<RoleWithGrantsView[]> {
    return this.rbacRepository.listRolesWithGrants();
  }

  async createRole(dto: CreateRoleDto, actorId?: string): Promise<RoleWithGrantsView> {
    // Step 1: Collect unique referenced permission and scope codes
    const permissionCodes = Array.from(new Set(dto.grants.map((g) => g.permissionCode)));
    const scopeCodes = Array.from(new Set(dto.grants.map((g) => g.scopeCode)));

    // Step 2: Validate domain references in batched queries
    const [permissions, scopes] = await Promise.all([
      this.rbacRepository.findPermissionsByCodes(permissionCodes),
      this.rbacRepository.findScopesByCodes(scopeCodes),
    ]);

    // Step 3 & 4: Atomically create role and initial grants in one short transaction
    const role = await this.prisma.runInTransaction(async (tx) => {
      const roleId = await this.rbacRepository.createRole(
        { name: dto.name, description: dto.description },
        tx,
      );
      const entries = buildRolePermissionEntries(roleId, dto.grants, permissions, scopes);
      if (entries.length > 0) {
        await this.rbacRepository.replaceRolePermissions(roleId, entries, tx);
      }
      return this.rbacRepository.findRoleWithGrantsById(roleId, tx);
    });

    // Step 5: Emit audit outside tx and return created role
    if (!role) {
      throw new AppException(ERROR_CODES.ERR_INTERNAL);
    }
    await this.auditService?.record({
      actorId: actorId ?? null,
      targetId: role.id,
      action: AUDIT_ACTIONS.ROLE_CREATED,
      metadata: { name: role.name },
    });
    return role;
  }

  async setRolePermissions(
    roleId: string,
    dto: SetRolePermissionsDto,
    actorId?: string,
  ): Promise<SetRolePermissionsResult> {
    // Step 1: Verify target role exists and collect referenced codes
    const existingRoleId = await this.rbacRepository.findRoleIdById(roleId);
    if (!existingRoleId) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `Role(${roleId}) not found`);
    }
    const permissionCodes = Array.from(new Set(dto.grants.map((g) => g.permissionCode)));
    const scopeCodes = Array.from(new Set(dto.grants.map((g) => g.scopeCode)));

    // Step 2: Validate permission/scope references in batched queries
    const [permissions, scopes] = await Promise.all([
      this.rbacRepository.findPermissionsByCodes(permissionCodes),
      this.rbacRepository.findScopesByCodes(scopeCodes),
    ]);

    // Step 3: Prepare typed persistence payload (pure transformation)
    const entries = buildRolePermissionEntries(roleId, dto.grants, permissions, scopes);

    // Step 4: Atomically replace grants and snapshot affected users inside short transaction
    const { role, affectedUserIds } = await this.prisma.runInTransaction(async (tx) => {
      await this.rbacRepository.replaceRolePermissions(roleId, entries, tx);
      const userIds = await this.rbacRepository.findUserIdsByRoleId(roleId, tx);
      const updatedRole = await this.rbacRepository.findRoleWithGrantsById(roleId, tx);
      return { role: updatedRole, affectedUserIds: userIds };
    });

    if (!role) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `Role(${roleId}) not found`);
    }

    // Step 5: Invalidate Redis cache and emit audit strictly outside the DB transaction
    await this.invalidateUsersCache(affectedUserIds);
    await this.auditService?.record({
      actorId: actorId ?? null,
      targetId: roleId,
      action: AUDIT_ACTIONS.ROLE_PERMISSIONS_UPDATED,
      metadata: { invalidatedUsers: affectedUserIds.length },
    });

    return { role, invalidatedUsers: affectedUserIds.length };
  }

  async setUserRoles(
    userId: string,
    dto: SetUserRolesDto,
    assignedBy: string,
  ): Promise<SetUserRolesResult> {
    // Step 1 & 2: Deduplicate IDs and validate target user and all requested roles exist
    const uniqueRoleIds = Array.from(new Set(dto.roleIds));
    const [exists, existingRoleIds] = await Promise.all([
      this.rbacRepository.userExists(userId),
      this.rbacRepository.findExistingRoleIds(uniqueRoleIds),
    ]);
    if (!exists) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `User(${userId}) not found`);
    }
    if (existingRoleIds.length !== uniqueRoleIds.length) {
      const found = new Set(existingRoleIds);
      const missingId = uniqueRoleIds.find((id) => !found.has(id));
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `Role(${missingId}) not found`);
    }

    // Step 3 & 4: Atomically replace user role assignments
    await this.prisma.runInTransaction(async (tx) => {
      await this.rbacRepository.replaceUserRoles(userId, uniqueRoleIds, assignedBy, tx);
    });

    // Step 5: Invalidate user's effective permission cache and emit audit strictly outside tx
    await this.invalidateUserCache(userId);
    await this.auditService?.record({
      actorId: assignedBy,
      targetId: userId,
      action: AUDIT_ACTIONS.USER_ROLES_UPDATED,
      metadata: { roleCount: uniqueRoleIds.length },
    });

    return { userId, roleIds: uniqueRoleIds };
  }

  async listTeams(): Promise<TeamView[]> {
    return this.rbacRepository.listTeamsWithMemberCount();
  }

  async createTeam(dto: CreateTeamDto, actorId?: string): Promise<TeamView> {
    const team = await this.rbacRepository.createTeam({
      name: dto.name,
      description: dto.description,
    });
    await this.auditService?.record({
      actorId: actorId ?? null,
      targetId: team.id,
      action: AUDIT_ACTIONS.TEAM_CREATED,
      metadata: { name: team.name },
    });
    return team;
  }

  async setTeamMembers(
    teamId: string,
    dto: SetTeamMembersDto,
    actorId?: string,
  ): Promise<SetTeamMembersResult> {
    // Step 1 & 2: Deduplicate IDs and validate team and all requested users exist
    const uniqueUserIds = Array.from(new Set(dto.userIds));
    const [existingTeamId, existingUserIds] = await Promise.all([
      this.rbacRepository.findTeamIdById(teamId),
      this.rbacRepository.findExistingUserIds(uniqueUserIds),
    ]);
    if (!existingTeamId) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `Team(${teamId}) not found`);
    }
    if (existingUserIds.length !== uniqueUserIds.length) {
      const found = new Set(existingUserIds);
      const missingId = uniqueUserIds.find((id) => !found.has(id));
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `User(${missingId}) not found`);
    }

    // Step 3 & 4: Atomically replace team memberships
    await this.prisma.runInTransaction(async (tx) => {
      await this.rbacRepository.replaceTeamMembers(teamId, uniqueUserIds, tx);
    });

    // Step 5: Team membership is queried live (not cached in rbac:effective:*); emit audit outside tx
    await this.auditService?.record({
      actorId: actorId ?? null,
      targetId: teamId,
      action: AUDIT_ACTIONS.TEAM_MEMBERS_UPDATED,
      metadata: { memberCount: uniqueUserIds.length },
    });
    return { teamId, userIds: uniqueUserIds };
  }

  async evaluatePolicy(dto: EvaluatePolicyDto): Promise<PolicyEvaluationResult> {
    const exists = await this.rbacRepository.userExists(dto.userId);
    if (!exists) {
      throw new AppException(ERROR_CODES.ERR_NOT_FOUND, `User(${dto.userId}) not found`);
    }

    const grants = await this.rbacRepository.findRawRoleGrantsByUserId(dto.userId);
    const effective = resolveEffectivePermissions(grants);
    const resolved = Object.prototype.hasOwnProperty.call(effective, dto.permissionCode)
      ? effective[dto.permissionCode]
      : undefined;

    if (!resolved) {
      const explicitlyDenied = grants.some(
        (grant) =>
          grant.permissionCode === dto.permissionCode && grant.effect === PERMISSION_EFFECT.DENY,
      );
      return {
        allowed: false,
        scope: null,
        rank: null,
        matchedRole: null,
        evaluationMode: EVALUATION_MODE.BUILT_IN,
        reason: explicitlyDenied ? EVALUATION_REASON.EXPLICIT_DENY : EVALUATION_REASON.NO_GRANT,
      };
    }

    if (!dto.targetUserId) {
      const hasEvaluator = this.scopeEvaluatorRegistry.has(resolved.scope);
      return {
        allowed: true,
        scope: resolved.scope,
        rank: resolved.rank,
        matchedRole: resolved.matchedRole,
        evaluationMode: hasEvaluator ? EVALUATION_MODE.BUILT_IN : EVALUATION_MODE.EXTERNAL,
        reason: hasEvaluator
          ? EVALUATION_REASON.GRANTED
          : EVALUATION_REASON.EXTERNAL_SCOPE_DEFERRED,
      };
    }

    const evaluation = await this.scopeEvaluatorRegistry.evaluate(resolved.scope, {
      actorId: dto.userId,
      targetUserId: dto.targetUserId,
    });

    return {
      allowed: evaluation.allowed,
      scope: resolved.scope,
      rank: resolved.rank,
      matchedRole: resolved.matchedRole,
      evaluationMode: evaluation.evaluationMode,
      reason: evaluation.reason,
    };
  }
}
