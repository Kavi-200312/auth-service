import { PERMISSION_EFFECT } from '../../common/constants/rbac.constants';
import type {
  RawRoleGrant,
  RbacEffectivePermission,
  RbacEffectivePermissionMap,
} from './rbac.types';

/**
 * Pure multi-role RBAC resolver enforcing 4 deterministic rules:
 * 1. Default deny (no matching grant => omitted from map).
 * 2. Explicit `deny` on a permission code blocks it regardless of any `allow` grants.
 * 3. Widest `allow` scope by highest `scopeRank` wins (no hardcoded scope names).
 * 4. Returns effective permission map with matched role metadata for audit/debugging.
 */
export function resolveEffectivePermissions(
  grants: readonly RawRoleGrant[],
): RbacEffectivePermissionMap {
  const deniedPermissions = new Set<string>();
  const allowedByPermission = new Map<string, RbacEffectivePermission>();

  for (const grant of grants) {
    if (grant.effect === PERMISSION_EFFECT.DENY) {
      deniedPermissions.add(grant.permissionCode);
      allowedByPermission.delete(grant.permissionCode);
      continue;
    }

    if (deniedPermissions.has(grant.permissionCode)) {
      continue;
    }

    const current = allowedByPermission.get(grant.permissionCode);
    if (!current || grant.scopeRank > current.rank) {
      allowedByPermission.set(grant.permissionCode, {
        scope: grant.scopeCode,
        rank: grant.scopeRank,
        matchedRole: grant.roleName,
      });
    }
  }

  return Object.fromEntries(allowedByPermission);
}
