import { Injectable } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PERMISSION_EFFECT, type PermissionEffect } from '../../common/constants/rbac.constants';
import { translatePrismaError } from '../../infrastructure/prisma/prisma-error.util';
import { PrismaService } from '../../infrastructure/prisma/prisma.service';
import type {
  CreateRoleInput,
  CreateScopeInput,
  CreateTeamInput,
  IdCodeRecord,
  RawRoleGrant,
  RawRoleGrantDbRow,
  ResolvedRolePermissionEntry,
  RoleWithGrantsView,
  ScopeView,
  SharedTeamExistsDbRow,
  TeamPeerUserIdDbRow,
  TeamView,
} from './rbac.types';

function toPermissionEffect(effect: string): PermissionEffect {
  return effect === PERMISSION_EFFECT.DENY ? PERMISSION_EFFECT.DENY : PERMISSION_EFFECT.ALLOW;
}

@Injectable()
export class RbacRepository {
  constructor(private readonly prisma: PrismaService) {}

  private db(tx?: Prisma.TransactionClient): PrismaService | Prisma.TransactionClient {
    return tx ?? this.prisma;
  }

  async findRawRoleGrantsByUserId(
    userId: string,
    tx?: Prisma.TransactionClient,
  ): Promise<RawRoleGrant[]> {
    // Matches reference query #3 in docs/04-database-schema.sql for single-roundtrip RBAC loading.
    const rows = await this.db(tx).$queryRaw<RawRoleGrantDbRow[]>`
      SELECT r.name AS role_name,
             p.code AS permission_code,
             rp.effect,
             s.code AS scope_code,
             s.rank AS scope_rank
      FROM user_roles ur
      JOIN roles r ON r.id = ur.role_id
      JOIN role_permissions rp ON rp.role_id = r.id
      JOIN permissions p ON p.id = rp.permission_id
      JOIN scopes s ON s.id = rp.scope_id
      WHERE ur.user_id = ${userId}::uuid
    `;

    return rows.map((row) => ({
      roleName: row.role_name,
      permissionCode: row.permission_code,
      effect: toPermissionEffect(row.effect),
      scopeCode: row.scope_code,
      scopeRank: Number(row.scope_rank),
    }));
  }

  async findTeamPeerUserIds(actorId: string, tx?: Prisma.TransactionClient): Promise<string[]> {
    // Matches reference query #4 in docs/04-database-schema.sql.
    const rows = await this.db(tx).$queryRaw<TeamPeerUserIdDbRow[]>`
      SELECT DISTINCT tm_peer.user_id
      FROM team_members tm_actor
      JOIN team_members tm_peer ON tm_peer.team_id = tm_actor.team_id
      WHERE tm_actor.user_id = ${actorId}::uuid
    `;
    return rows.map((row) => row.user_id);
  }

  async hasSharedTeam(
    actorId: string,
    targetUserId: string,
    tx?: Prisma.TransactionClient,
  ): Promise<boolean> {
    const rows = await this.db(tx).$queryRaw<SharedTeamExistsDbRow[]>`
      SELECT EXISTS (
        SELECT 1
        FROM team_members tm_actor
        JOIN team_members tm_peer ON tm_peer.team_id = tm_actor.team_id
        WHERE tm_actor.user_id = ${actorId}::uuid
          AND tm_peer.user_id = ${targetUserId}::uuid
      ) AS shared
    `;
    return rows[0]?.shared === true;
  }

  async listScopes(): Promise<ScopeView[]> {
    return this.prisma.scope.findMany({
      orderBy: { rank: 'asc' },
      select: {
        id: true,
        code: true,
        rank: true,
        description: true,
        isSystem: true,
        createdAt: true,
      },
    });
  }

  async createScope(input: CreateScopeInput, tx?: Prisma.TransactionClient): Promise<ScopeView> {
    try {
      return await this.db(tx).scope.create({
        data: {
          code: input.code,
          rank: input.rank,
          description: input.description,
        },
        select: {
          id: true,
          code: true,
          rank: true,
          description: true,
          isSystem: true,
          createdAt: true,
        },
      });
    } catch (error) {
      throw translatePrismaError(error) ?? error;
    }
  }

  async findScopesByCodes(
    codes: readonly string[],
    tx?: Prisma.TransactionClient,
  ): Promise<IdCodeRecord[]> {
    if (codes.length === 0) {
      return [];
    }
    return this.db(tx).scope.findMany({
      where: { code: { in: [...codes] } },
      select: { id: true, code: true },
    });
  }

  async findPermissionsByCodes(
    codes: readonly string[],
    tx?: Prisma.TransactionClient,
  ): Promise<IdCodeRecord[]> {
    if (codes.length === 0) {
      return [];
    }
    return this.db(tx).permission.findMany({
      where: { code: { in: [...codes] } },
      select: { id: true, code: true },
    });
  }

  async listRolesWithGrants(): Promise<RoleWithGrantsView[]> {
    const roles = await this.prisma.role.findMany({
      orderBy: { name: 'asc' },
      select: {
        id: true,
        name: true,
        description: true,
        isSystem: true,
        createdAt: true,
        updatedAt: true,
        rolePermissions: {
          select: {
            effect: true,
            permission: { select: { code: true } },
            scope: { select: { code: true, rank: true } },
          },
          orderBy: { permission: { code: 'asc' } },
        },
      },
    });

    return roles.map((role) => ({
      id: role.id,
      name: role.name,
      description: role.description,
      isSystem: role.isSystem,
      createdAt: role.createdAt,
      updatedAt: role.updatedAt,
      grants: role.rolePermissions.map((rp) => ({
        permissionCode: rp.permission.code,
        effect: toPermissionEffect(rp.effect),
        scopeCode: rp.scope.code,
        rank: rp.scope.rank,
      })),
    }));
  }

  async findRoleWithGrantsById(
    roleId: string,
    tx?: Prisma.TransactionClient,
  ): Promise<RoleWithGrantsView | null> {
    const role = await this.db(tx).role.findUnique({
      where: { id: roleId },
      select: {
        id: true,
        name: true,
        description: true,
        isSystem: true,
        createdAt: true,
        updatedAt: true,
        rolePermissions: {
          select: {
            effect: true,
            permission: { select: { code: true } },
            scope: { select: { code: true, rank: true } },
          },
          orderBy: { permission: { code: 'asc' } },
        },
      },
    });

    if (!role) {
      return null;
    }

    return {
      id: role.id,
      name: role.name,
      description: role.description,
      isSystem: role.isSystem,
      createdAt: role.createdAt,
      updatedAt: role.updatedAt,
      grants: role.rolePermissions.map((rp) => ({
        permissionCode: rp.permission.code,
        effect: toPermissionEffect(rp.effect),
        scopeCode: rp.scope.code,
        rank: rp.scope.rank,
      })),
    };
  }

  async findRoleIdById(roleId: string, tx?: Prisma.TransactionClient): Promise<string | null> {
    const role = await this.db(tx).role.findUnique({
      where: { id: roleId },
      select: { id: true },
    });
    return role?.id ?? null;
  }

  async findExistingRoleIds(
    roleIds: readonly string[],
    tx?: Prisma.TransactionClient,
  ): Promise<string[]> {
    if (roleIds.length === 0) {
      return [];
    }
    const rows = await this.db(tx).role.findMany({
      where: { id: { in: [...roleIds] } },
      select: { id: true },
    });
    return rows.map((row) => row.id);
  }

  async createRole(input: CreateRoleInput, tx?: Prisma.TransactionClient): Promise<string> {
    try {
      const created = await this.db(tx).role.create({
        data: {
          name: input.name,
          description: input.description,
        },
        select: { id: true },
      });
      return created.id;
    } catch (error) {
      throw translatePrismaError(error) ?? error;
    }
  }

  async replaceRolePermissions(
    roleId: string,
    entries: readonly ResolvedRolePermissionEntry[],
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    const client = this.db(tx);
    await client.rolePermission.deleteMany({ where: { roleId } });
    if (entries.length > 0) {
      await client.rolePermission.createMany({
        data: entries.map((entry) => ({
          roleId: entry.roleId,
          permissionId: entry.permissionId,
          effect: entry.effect,
          scopeId: entry.scopeId,
        })),
      });
    }
  }

  async findUserIdsByRoleId(roleId: string, tx?: Prisma.TransactionClient): Promise<string[]> {
    const rows = await this.db(tx).userRole.findMany({
      where: { roleId },
      select: { userId: true },
    });
    return rows.map((row) => row.userId);
  }

  async userExists(userId: string, tx?: Prisma.TransactionClient): Promise<boolean> {
    const row = await this.db(tx).user.findUnique({
      where: { id: userId },
      select: { id: true },
    });
    return row !== null;
  }

  async findExistingUserIds(
    userIds: readonly string[],
    tx?: Prisma.TransactionClient,
  ): Promise<string[]> {
    if (userIds.length === 0) {
      return [];
    }
    const rows = await this.db(tx).user.findMany({
      where: { id: { in: [...userIds] } },
      select: { id: true },
    });
    return rows.map((row) => row.id);
  }

  async replaceUserRoles(
    userId: string,
    roleIds: readonly string[],
    assignedBy: string,
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    const client = this.db(tx);
    await client.userRole.deleteMany({ where: { userId } });
    if (roleIds.length > 0) {
      await client.userRole.createMany({
        data: roleIds.map((roleId) => ({
          userId,
          roleId,
          assignedBy,
        })),
      });
    }
  }

  async listTeamsWithMemberCount(): Promise<TeamView[]> {
    const teams = await this.prisma.team.findMany({
      orderBy: { name: 'asc' },
      select: {
        id: true,
        name: true,
        description: true,
        createdAt: true,
        updatedAt: true,
        _count: { select: { members: true } },
      },
    });

    return teams.map((team) => ({
      id: team.id,
      name: team.name,
      description: team.description,
      memberCount: team._count.members,
      createdAt: team.createdAt,
      updatedAt: team.updatedAt,
    }));
  }

  async findTeamIdById(teamId: string, tx?: Prisma.TransactionClient): Promise<string | null> {
    const team = await this.db(tx).team.findUnique({
      where: { id: teamId },
      select: { id: true },
    });
    return team?.id ?? null;
  }

  async createTeam(input: CreateTeamInput, tx?: Prisma.TransactionClient): Promise<TeamView> {
    try {
      const team = await this.db(tx).team.create({
        data: {
          name: input.name,
          description: input.description,
        },
        select: {
          id: true,
          name: true,
          description: true,
          createdAt: true,
          updatedAt: true,
        },
      });
      return { ...team, memberCount: 0 };
    } catch (error) {
      throw translatePrismaError(error) ?? error;
    }
  }

  async replaceTeamMembers(
    teamId: string,
    userIds: readonly string[],
    tx?: Prisma.TransactionClient,
  ): Promise<void> {
    const client = this.db(tx);
    await client.teamMember.deleteMany({ where: { teamId } });
    if (userIds.length > 0) {
      await client.teamMember.createMany({
        data: userIds.map((userId) => ({
          teamId,
          userId,
        })),
      });
    }
  }
}
