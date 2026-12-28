import type { PermissionEffect } from '../../common/constants/rbac.constants';
import type { ResolvedScope } from '../../common/types/auth.types';
import type { EvaluationMode, EvaluationReason } from './rbac.constants';

export interface RawRoleGrant {
  readonly roleName: string;
  readonly permissionCode: string;
  readonly effect: PermissionEffect;
  readonly scopeCode: string;
  readonly scopeRank: number;
}

export interface RawRoleGrantDbRow {
  readonly role_name: string;
  readonly permission_code: string;
  readonly effect: PermissionEffect;
  readonly scope_code: string;
  readonly scope_rank: number;
}

export interface TeamPeerUserIdDbRow {
  readonly user_id: string;
}

export interface SharedTeamExistsDbRow {
  readonly shared: boolean;
}

export interface RbacEffectivePermission extends ResolvedScope {
  readonly matchedRole: string;
}

export type RbacEffectivePermissionMap = Record<string, RbacEffectivePermission>;

export interface ScopeEvaluationContext {
  readonly actorId: string;
  readonly targetUserId: string;
}

export interface ScopeEvaluationResult {
  readonly allowed: boolean;
  readonly evaluationMode: EvaluationMode;
  readonly reason: EvaluationReason;
}

export type AccessibleUserIdsResult = string[] | 'ALL';

export interface ScopeEvaluator {
  readonly scopeCode: string;
  evaluate(context: ScopeEvaluationContext): Promise<boolean>;
  resolveAccessibleUserIds(actorId: string): Promise<AccessibleUserIdsResult>;
}

export interface PolicyEvaluationResult {
  readonly allowed: boolean;
  readonly scope: string | null;
  readonly rank: number | null;
  readonly matchedRole: string | null;
  readonly evaluationMode: EvaluationMode;
  readonly reason: EvaluationReason;
}

export interface ScopeView {
  readonly id: string;
  readonly code: string;
  readonly rank: number;
  readonly description: string;
  readonly isSystem: boolean;
  readonly createdAt: Date;
}

export interface RoleGrantView {
  readonly permissionCode: string;
  readonly effect: PermissionEffect;
  readonly scopeCode: string;
  readonly rank: number;
}

export interface RoleWithGrantsView {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly isSystem: boolean;
  readonly createdAt: Date;
  readonly updatedAt: Date;
  readonly grants: readonly RoleGrantView[];
}

export interface TeamView {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly memberCount: number;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface RoleGrantInput {
  readonly permissionCode: string;
  readonly effect: PermissionEffect;
  readonly scopeCode: string;
}

export interface ResolvedRolePermissionEntry {
  readonly roleId: string;
  readonly permissionId: string;
  readonly effect: PermissionEffect;
  readonly scopeId: string;
}

export interface SetRolePermissionsResult {
  readonly role: RoleWithGrantsView;
  readonly invalidatedUsers: number;
}

export interface SetUserRolesResult {
  readonly userId: string;
  readonly roleIds: readonly string[];
}

export interface SetTeamMembersResult {
  readonly teamId: string;
  readonly userIds: readonly string[];
}

export interface CreateScopeInput {
  readonly code: string;
  readonly rank: number;
  readonly description: string;
}

export interface CreateRoleInput {
  readonly name: string;
  readonly description: string;
}

export interface CreateTeamInput {
  readonly name: string;
  readonly description: string;
}

export interface PolicyEvaluationInput {
  readonly userId: string;
  readonly permissionCode: string;
  readonly targetUserId?: string;
}

export interface IdCodeRecord {
  readonly id: string;
  readonly code: string;
}
