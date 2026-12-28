import { PrismaClient } from '@prisma/client';
import {
  PERMISSION_CODES,
  PERMISSION_EFFECT,
  ROLE_NAMES,
  SCOPE_CODES,
} from '../src/common/constants/rbac.constants';

const SEED_SCOPES = [
  {
    code: SCOPE_CODES.OWN,
    rank: 10,
    description: "Access limited to the caller's own records",
    isSystem: true,
  },
  {
    code: SCOPE_CODES.TEAM,
    rank: 20,
    description: 'Access limited to members sharing a team',
    isSystem: true,
  },
  {
    code: SCOPE_CODES.ALL,
    rank: 100,
    description: 'Unrestricted access across all records',
    isSystem: true,
  },
] as const;

const SEED_ROLES = [
  {
    name: ROLE_NAMES.USER,
    description: 'Standard authenticated account (own scope)',
    isSystem: true,
  },
  {
    name: ROLE_NAMES.MANAGER,
    description: 'Team-scoped visibility over users, sessions & audit',
    isSystem: true,
  },
  {
    name: ROLE_NAMES.ADMIN,
    description: 'Full RBAC, scope, team, user, session & audit admin',
    isSystem: true,
  },
] as const;

const SEED_PERMISSIONS = [
  { code: PERMISSION_CODES.USERS_READ, description: 'View user profiles and list users' },
  { code: PERMISSION_CODES.USERS_WRITE, description: 'Suspend/activate users and modify accounts' },
  { code: PERMISSION_CODES.SESSIONS_READ, description: 'View active sessions' },
  { code: PERMISSION_CODES.SESSIONS_REVOKE, description: 'Revoke sessions' },
  {
    code: PERMISSION_CODES.ROLES_MANAGE,
    description: 'Manage scopes, teams, roles, permissions, and user role grants',
  },
  { code: PERMISSION_CODES.AUDIT_READ, description: 'Read security audit logs' },
] as const;

const ROLE_PERMISSION_GRANTS = [
  {
    roleName: ROLE_NAMES.USER,
    scopeCode: SCOPE_CODES.OWN,
    permissions: [
      PERMISSION_CODES.USERS_READ,
      PERMISSION_CODES.SESSIONS_READ,
      PERMISSION_CODES.SESSIONS_REVOKE,
    ],
  },
  {
    roleName: ROLE_NAMES.MANAGER,
    scopeCode: SCOPE_CODES.TEAM,
    permissions: [
      PERMISSION_CODES.USERS_READ,
      PERMISSION_CODES.SESSIONS_READ,
      PERMISSION_CODES.SESSIONS_REVOKE,
      PERMISSION_CODES.AUDIT_READ,
    ],
  },
  {
    roleName: ROLE_NAMES.ADMIN,
    scopeCode: SCOPE_CODES.ALL,
    permissions: [
      PERMISSION_CODES.USERS_READ,
      PERMISSION_CODES.USERS_WRITE,
      PERMISSION_CODES.SESSIONS_READ,
      PERMISSION_CODES.SESSIONS_REVOKE,
      PERMISSION_CODES.ROLES_MANAGE,
      PERMISSION_CODES.AUDIT_READ,
    ],
  },
] as const;

async function main(): Promise<void> {
  const prisma = new PrismaClient();

  try {
    await prisma.$transaction(async (tx) => {
      const scopeIds = new Map<string, string>();
      for (const scope of SEED_SCOPES) {
        const record = await tx.scope.upsert({
          where: { code: scope.code },
          update: {},
          create: scope,
        });
        scopeIds.set(record.code, record.id);
      }

      const roleIds = new Map<string, string>();
      for (const role of SEED_ROLES) {
        const record = await tx.role.upsert({
          where: { name: role.name },
          update: {},
          create: role,
        });
        roleIds.set(record.name, record.id);
      }

      const permissionIds = new Map<string, string>();
      for (const permission of SEED_PERMISSIONS) {
        const record = await tx.permission.upsert({
          where: { code: permission.code },
          update: {},
          create: permission,
        });
        permissionIds.set(record.code, record.id);
      }

      for (const grant of ROLE_PERMISSION_GRANTS) {
        const roleId = roleIds.get(grant.roleName);
        const scopeId = scopeIds.get(grant.scopeCode);
        if (!roleId || !scopeId) {
          throw new Error(`Missing seeded role or scope for ${grant.roleName}:${grant.scopeCode}`);
        }

        for (const permissionCode of grant.permissions) {
          const permissionId = permissionIds.get(permissionCode);
          if (!permissionId) {
            throw new Error(`Missing seeded permission: ${permissionCode}`);
          }

          await tx.rolePermission.upsert({
            where: {
              roleId_permissionId: { roleId, permissionId },
            },
            update: {},
            create: {
              roleId,
              permissionId,
              effect: PERMISSION_EFFECT.ALLOW,
              scopeId,
            },
          });
        }
      }
    });
  } finally {
    await prisma.$disconnect();
  }
}

main().catch((err: unknown) => {
  process.stderr.write(`Seed failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
