import type { UserStatus } from '../../common/constants/auth.constants';
import type { EffectivePermissionMap } from '../../common/types/auth.types';
import type { AccessibleUserIdsResult } from '../rbac/rbac.types';

export interface UserSummaryView {
  readonly id: string;
  readonly email: string;
  readonly displayName: string;
  readonly status: UserStatus;
  readonly emailVerified: boolean;
  readonly lastLoginAt: Date | null;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface UserProfileRecord extends UserSummaryView {
  readonly hasPassword: boolean;
  readonly roles: readonly string[];
}

export interface UserMeResponse extends UserProfileRecord {
  readonly effectivePermissions: EffectivePermissionMap;
}

export interface UserPasswordState {
  readonly id: string;
  readonly passwordHash: string | null;
  readonly tokenVersion: number;
  readonly status: UserStatus;
}

export interface UserListItemView extends UserSummaryView {
  readonly roles: readonly string[];
}

export interface ListUsersQueryInput {
  readonly allowedUserIds: AccessibleUserIdsResult;
  readonly status?: UserStatus;
  readonly cursor?: string;
  readonly limit: number;
}

export interface PaginatedUsersResponse {
  readonly data: readonly UserListItemView[];
  readonly nextCursor: string | null;
}

export interface UpdateUserStatusResult {
  readonly id: string;
  readonly status: UserStatus;
  readonly tokenVersion: number;
  readonly updatedAt: Date;
}

export interface RevokedSessionIdDbRow {
  readonly id: string;
}
