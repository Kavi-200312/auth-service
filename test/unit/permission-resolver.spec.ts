import { PERMISSION_CODES, PERMISSION_EFFECT, ROLE_NAMES, SCOPE_CODES } from '@/common/constants/rbac.constants';
import { resolveEffectivePermissions } from '@/modules/rbac/permission-resolver';
import type { RawRoleGrant } from '@/modules/rbac/rbac.types';

describe('resolveEffectivePermissions', () => {
  it('returns an empty map when no grants exist (default deny)', () => {
    expect(resolveEffectivePermissions([])).toEqual({});
  });

  it('resolves a single allow grant with matchedRole metadata', () => {
    const grants: RawRoleGrant[] = [
      {
        roleName: ROLE_NAMES.USER,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.OWN,
        scopeRank: 10,
      },
    ];

    expect(resolveEffectivePermissions(grants)).toEqual({
      [PERMISSION_CODES.USERS_READ]: {
        scope: SCOPE_CODES.OWN,
        rank: 10,
        matchedRole: ROLE_NAMES.USER,
      },
    });
  });

  it('widens scope to highest scopeRank across multiple roles regardless of order', () => {
    const userFirst: RawRoleGrant[] = [
      {
        roleName: ROLE_NAMES.USER,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.OWN,
        scopeRank: 10,
      },
      {
        roleName: ROLE_NAMES.MANAGER,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
    ];

    const managerFirst: RawRoleGrant[] = [...userFirst].reverse();

    const expected = {
      [PERMISSION_CODES.USERS_READ]: {
        scope: SCOPE_CODES.TEAM,
        rank: 20,
        matchedRole: ROLE_NAMES.MANAGER,
      },
    };

    expect(resolveEffectivePermissions(userFirst)).toEqual(expected);
    expect(resolveEffectivePermissions(managerFirst)).toEqual(expected);
  });

  it('lets explicit deny beat all allow grants regardless of rank or ordering', () => {
    const denyAfterAllow: RawRoleGrant[] = [
      {
        roleName: ROLE_NAMES.MANAGER,
        permissionCode: PERMISSION_CODES.AUDIT_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
      {
        roleName: ROLE_NAMES.ADMIN,
        permissionCode: PERMISSION_CODES.AUDIT_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.ALL,
        scopeRank: 100,
      },
      {
        roleName: 'restricted_auditor',
        permissionCode: PERMISSION_CODES.AUDIT_READ,
        effect: PERMISSION_EFFECT.DENY,
        scopeCode: SCOPE_CODES.OWN,
        scopeRank: 10,
      },
      {
        roleName: ROLE_NAMES.MANAGER,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
    ];

    const denyBeforeAllow: RawRoleGrant[] = [...denyAfterAllow].reverse();

    const expected = {
      [PERMISSION_CODES.USERS_READ]: {
        scope: SCOPE_CODES.TEAM,
        rank: 20,
        matchedRole: ROLE_NAMES.MANAGER,
      },
    };

    expect(resolveEffectivePermissions(denyAfterAllow)).toEqual(expected);
    expect(resolveEffectivePermissions(denyBeforeAllow)).toEqual(expected);
  });

  it('supports custom dynamic scopes ordered purely by numeric rank', () => {
    const teamVsDept: RawRoleGrant[] = [
      {
        roleName: ROLE_NAMES.MANAGER,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
      {
        roleName: 'dept_head',
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: 'department',
        scopeRank: 30,
      },
    ];

    expect(resolveEffectivePermissions(teamVsDept)).toEqual({
      [PERMISSION_CODES.USERS_READ]: {
        scope: 'department',
        rank: 30,
        matchedRole: 'dept_head',
      },
    });

    const deptVsAll: RawRoleGrant[] = [
      ...teamVsDept,
      {
        roleName: ROLE_NAMES.ADMIN,
        permissionCode: PERMISSION_CODES.USERS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.ALL,
        scopeRank: 100,
      },
    ];

    expect(resolveEffectivePermissions(deptVsAll)).toEqual({
      [PERMISSION_CODES.USERS_READ]: {
        scope: SCOPE_CODES.ALL,
        rank: 100,
        matchedRole: ROLE_NAMES.ADMIN,
      },
    });
  });

  it('handles zero-rank-collision distinct permissions independently', () => {
    const grants: RawRoleGrant[] = [
      {
        roleName: ROLE_NAMES.USER,
        permissionCode: PERMISSION_CODES.SESSIONS_REVOKE,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.OWN,
        scopeRank: 10,
      },
      {
        roleName: ROLE_NAMES.MANAGER,
        permissionCode: PERMISSION_CODES.SESSIONS_READ,
        effect: PERMISSION_EFFECT.ALLOW,
        scopeCode: SCOPE_CODES.TEAM,
        scopeRank: 20,
      },
    ];

    expect(resolveEffectivePermissions(grants)).toEqual({
      [PERMISSION_CODES.SESSIONS_REVOKE]: {
        scope: SCOPE_CODES.OWN,
        rank: 10,
        matchedRole: ROLE_NAMES.USER,
      },
      [PERMISSION_CODES.SESSIONS_READ]: {
        scope: SCOPE_CODES.TEAM,
        rank: 20,
        matchedRole: ROLE_NAMES.MANAGER,
      },
    });
  });
});
